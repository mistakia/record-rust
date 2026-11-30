//! The peer: an open data directory with its indexes, the identity and its
//! identity library, and every library the node holds, loaded as oplogs.
//! Chapter 7 operations (`operations.rs`) read and write through it under one
//! lock, so writes are serialised as record-node serialises them, and every
//! append updates the query index and the pin index before it returns.
//!
//! The identity's own libraries, links, pins and profile are derived from the
//! identity library on every call, never stored beside it (§4.8). A node
//! with a network config keeps its peer key and each library's paused
//! state; the node attaches its running swarm, which `GET /peers` and the
//! settings' addresses read, and the replication engine above it, which the
//! state notifies of every open, append, pause and unlink and which
//! publishes progress, topic peers and verified announcements on the board.

pub mod census;
pub(crate) mod json;
pub(crate) mod operations;
pub(crate) mod replica;
mod views;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use ipld_core::ipld::Ipld;
use rand::Rng;
use record_core::access_control::{derive_library, LibraryType, IDENTITY_LIBRARY_NAME};
use record_core::error::{ErrorCode, ProtocolError};
use record_core::identity_library::{identity_library_state, least_entry, IdentityLibraryState};
use record_core::identity_record::{IdentityOperation, IdentityRecord};
use record_core::oplog::{Oplog, VerifiedEntry};
use record_core::signing::RecordIdentity;
use serde_json::{json, Value};
use tokio::sync::broadcast;

use crate::config::PeerConfig;
use crate::index::{entry_pins, Indexes};
use crate::net::NetworkHandle;
use crate::replication::{Board, Notice, Replication};
use crate::store::{DataDir, DataPaths, StoreError};

pub use json::{ipld_to_json, json_to_ipld};
pub use operations::{LabelChange, TrackQuery};

/// The initial discriminators of the listens and labels libraries (§3.6.1).
pub const LISTENS_LIBRARY_NAME: &str = "listens";
pub const LABELS_LIBRARY_NAME: &str = "labels";
const DISCRIMINATOR_ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
const DISCRIMINATOR_LENGTH: usize = 26;

/// A refused or failed peer operation, mapped to chapter 7's error codes by
/// the API.
#[derive(Debug)]
pub enum PeerError {
    NotFound(String),
    Conflict(String),
    Forbidden(String),
    CapabilityExpired(String),
    CapabilityRevoked(String),
    Invalid(String),
    /// A protocol rule the request broke: 400 with the rule as detail.
    Protocol(ProtocolError),
    Internal(String),
}

impl std::fmt::Display for PeerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotFound(message)
            | Self::Conflict(message)
            | Self::Forbidden(message)
            | Self::CapabilityExpired(message)
            | Self::CapabilityRevoked(message)
            | Self::Invalid(message)
            | Self::Internal(message) => formatter.write_str(message),
            Self::Protocol(error) => formatter.write_str(&error.message),
        }
    }
}

impl From<StoreError> for PeerError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Protocol(error) => Self::Protocol(error),
            other => Self::Internal(other.to_string()),
        }
    }
}

impl From<rusqlite::Error> for PeerError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Internal(error.to_string())
    }
}

pub type PeerResult<T> = Result<T, PeerError>;

/// A write the identity cannot make, as chapter 7 answers it.
pub fn write_refusal(error: ProtocolError) -> PeerError {
    match error.code {
        ErrorCode::CapabilityExpired => PeerError::CapabilityExpired(error.message),
        ErrorCode::CapabilityRevoked => PeerError::CapabilityRevoked(error.message),
        ErrorCode::CapabilityDenied | ErrorCode::UnauthorisedWriter => PeerError::Forbidden(error.message),
        _ => PeerError::Protocol(error),
    }
}

fn store_write_refusal(error: StoreError) -> PeerError {
    match error {
        StoreError::Protocol(error) => write_refusal(error),
        other => PeerError::Internal(other.to_string()),
    }
}

/// Why the peer did not open.
#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    /// Another live node holds the data directory (§8.4.6).
    #[error("{0}")]
    Locked(String),
    #[error("{0}")]
    Failed(String),
}

impl From<StoreError> for OpenError {
    fn from(error: StoreError) -> Self {
        match error {
            StoreError::Locked(_) => Self::Locked(error.to_string()),
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<PeerError> for OpenError {
    fn from(error: PeerError) -> Self {
        Self::Failed(error.to_string())
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|since| since.as_millis() as u64)
        .unwrap_or_default()
}

/// The libp2p peer id a secp256k1 public key names: the identity multihash
/// of its marshaled form, base58btc. A node with the network off reports its
/// identity's, as record-node does.
pub fn secp256k1_peer_id(public_key_hex: &str) -> String {
    let public_key = hex::decode(public_key_hex).unwrap_or_default();
    let mut marshaled = vec![0x08, 0x02, 0x12, public_key.len() as u8];
    marshaled.extend_from_slice(&public_key);
    let mut multihash = vec![0x00, marshaled.len() as u8];
    multihash.extend_from_slice(&marshaled);
    bs58::encode(multihash).into_string()
}

/// An own library: recorded by the identity library, its AC chain open and
/// listing the identity key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OwnLibrary {
    pub address: String,
    pub library_type: LibraryType,
    pub retired: bool,
}

pub(crate) struct State {
    pub(crate) store: DataDir,
    pub(crate) indexes: Indexes,
    pub(crate) identity_address: String,
    pub(crate) libraries: BTreeMap<String, Oplog>,
    /// The libraries paused by `/disconnect`, kept while a network is
    /// configured; `None` with the network off, where nothing replicates.
    pub(crate) paused: Option<BTreeSet<String>>,
    pub(crate) peer_id: String,
    /// The replication engine's notices, once it runs.
    pub(crate) notices: Option<tokio::sync::mpsc::UnboundedSender<Notice>>,
    pub(crate) board: Arc<Board>,
}

pub struct Peer {
    config: PeerConfig,
    state: Mutex<State>,
    events: broadcast::Sender<Value>,
    network: OnceLock<Arc<NetworkHandle>>,
    replication: OnceLock<Arc<Replication>>,
}

impl Peer {
    /// Lock and open the data directory, read or create the identity, open
    /// every library it holds, and bring the identity's own libraries to
    /// what §4.8.3 requires.
    pub fn open(config: PeerConfig) -> Result<Self, OpenError> {
        let paths = DataPaths::new(&config.data_dir, config.index_dir.clone());
        let mut store = DataDir::open(paths)?;
        let indexes = Indexes::open(&store.paths().index_dir)?;
        let created = store.identity().is_none();
        let public_key = store.identity_or_create()?.public_key_hex();
        let peer_id = match &config.network {
            Some(_) => store.peer_key_or_create()?.peer_id().to_string(),
            None => secp256k1_peer_id(&public_key),
        };
        let identity_address = derive_library(&public_key, LibraryType::Identity, IDENTITY_LIBRARY_NAME)
            .map_err(|error| OpenError::Failed(error.message))?
            .address;
        let mut state = State {
            store,
            indexes,
            identity_address,
            libraries: BTreeMap::new(),
            paused: config.network.as_ref().map(|_| BTreeSet::new()),
            peer_id,
            notices: None,
            board: Arc::new(Board::default()),
        };
        for address in state.store.libraries.load().heads.keys() {
            if let Err(error) = state.open_library(address) {
                eprintln!("record-node: library {address} did not open: {error}");
            }
        }
        state.open_identity(created)?;
        state.finish_pending_unlinks()?;
        let (events, _) = broadcast::channel(1024);
        Ok(Self {
            config,
            state: Mutex::new(state),
            events,
            network: OnceLock::new(),
            replication: OnceLock::new(),
        })
    }

    /// The libp2p peer key, when the network is configured.
    pub fn peer_keypair(&self) -> Option<libp2p::identity::Keypair> {
        self.lock().store.peer_key().map(|key| key.keypair().clone())
    }

    /// The directory the node's blocks live in.
    pub fn blocks_dir(&self) -> PathBuf {
        self.lock().store.paths().blocks()
    }

    /// Attach the running swarm; the first attached stays.
    pub fn attach_network(&self, network: Arc<NetworkHandle>) {
        let _ = self.network.set(network);
    }

    pub fn network(&self) -> Option<&Arc<NetworkHandle>> {
        self.network.get()
    }

    /// Attach the running replication engine; the first attached stays.
    pub fn attach_replication(&self, replication: Arc<Replication>) {
        let _ = self.replication.set(replication);
    }

    pub fn replication(&self) -> Option<&Arc<Replication>> {
        self.replication.get()
    }

    pub fn board(&self) -> Arc<Board> {
        Arc::clone(&self.lock().board)
    }

    pub fn config(&self) -> &PeerConfig {
        &self.config
    }

    pub(crate) fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Every event the node emits (7-http-api.yaml, x-websocket-events).
    pub fn subscribe(&self) -> broadcast::Receiver<Value> {
        self.events.subscribe()
    }

    pub(crate) fn emit(&self, event_type: &str, payload: Value) {
        let _ = self.events.send(json!({ "type": event_type, "payload": payload }));
    }

    pub fn settings(&self) -> Value {
        let state = self.lock();
        let mut settings = serde_json::Map::new();
        settings.insert("peer_id".into(), Value::from(state.peer_id.clone()));
        let addresses = self
            .network()
            .map(|network| {
                network
                    .addresses()
                    .iter()
                    .map(|address| Value::from(address.to_string()))
                    .collect()
            })
            .unwrap_or_default();
        settings.insert("addresses".into(), Value::Array(addresses));
        settings.insert("version".into(), Value::from(env!("CARGO_PKG_VERSION")));
        if let Some(network) = &self.config.network {
            settings.insert("network_mode".into(), Value::from(network.mode.as_str()));
        }
        Value::Object(settings)
    }

    /// The connected libp2p peers, each with the libraries its last
    /// announcement named whose chain resolved (§5.3.4 step 5).
    pub fn peers(&self) -> Value {
        let Some(network) = self.network() else {
            return Value::Array(Vec::new());
        };
        let board = self.board();
        network
            .peers()
            .into_iter()
            .map(|peer| {
                json!({
                    "peer_id": peer.peer_id.to_string(),
                    "multiaddrs": peer.multiaddrs.iter().map(ToString::to_string).collect::<Vec<_>>(),
                    "connected_at_ms": peer.connected_at_ms,
                    "library_addresses": board.announced_by(&peer.peer_id.to_string()),
                })
            })
            .collect()
    }
}

impl State {
    pub(crate) fn identity(&self) -> PeerResult<&RecordIdentity> {
        self.store
            .identity()
            .ok_or_else(|| PeerError::Internal("the node has no identity".to_owned()))
    }

    pub(crate) fn public_key(&self) -> String {
        self.store
            .identity()
            .map(RecordIdentity::public_key_hex)
            .unwrap_or_default()
    }

    /// Open a library from its chain in the blockstore and its persisted
    /// heads, through the entry-block cache, then bring its index rows and
    /// pins up to it. Opening an open library changes nothing.
    pub(crate) fn open_library(&mut self, address: &str) -> PeerResult<()> {
        if self.libraries.contains_key(address) {
            return Ok(());
        }
        let chain = self.store.resolve_chain(address)?;
        let heads = match self.store.libraries.heads(address) {
            Some(heads) => heads,
            None => {
                self.store.libraries.save_heads(address, Some(&[]))?;
                Vec::new()
            }
        };
        let (oplog, _, _) = self.indexes.query.load_oplog(&self.store.blocks, chain, &heads)?;
        self.indexes.query.catch_up(&self.store.blocks, &oplog)?;
        // Item 6 by the library's policy, as a merge decides it: an
        // `index_only` blob a request cached whole is never pinned here.
        let policy = self.blob_policy_of(address, oplog.chain().is_writer(&self.public_key()));
        self.indexes
            .pins
            .pin_library(&self.store.blocks, &oplog, |entry| self.keeps(&policy, address, entry))?;
        self.libraries.insert(address.to_owned(), oplog);
        self.notify(Notice::Opened(address.to_owned()));
        Ok(())
    }

    /// Store a library's chain under the identity key and open it.
    pub(crate) fn create_library(&mut self, name: &str, library_type: LibraryType) -> PeerResult<String> {
        let chain = derive_library(&self.public_key(), library_type, name).map_err(PeerError::Protocol)?;
        self.store.put_chain(&chain)?;
        self.open_library(&chain.address)?;
        Ok(chain.address)
    }

    /// Sign and append a local operation, then bring the library's index
    /// rows and pin set up to it.
    pub(crate) fn append(&mut self, address: &str, payload: Ipld) -> PeerResult<VerifiedEntry> {
        let State {
            store,
            indexes,
            libraries,
            ..
        } = self;
        let oplog = libraries
            .get_mut(address)
            .ok_or_else(|| PeerError::NotFound(format!("library not open: {address}")))?;
        let identity = store
            .identity()
            .ok_or_else(|| PeerError::Internal("the node has no identity".to_owned()))?;
        let (entry, _) = store.append(oplog, payload, identity).map_err(store_write_refusal)?;
        indexes.query.catch_up(&store.blocks, oplog)?;
        let policy = self.blob_policy(address);
        let keeps = self.keeps(&policy, address, &entry);
        let State { store, indexes, .. } = self;
        let mut set = indexes.pins.load_set(address)?.unwrap_or_default();
        indexes.pins.begin(address)?;
        let added = indexes
            .pins
            .pin_into(&store.blocks, &mut set, entry_pins(&store.blocks, &entry, |_| keeps))?;
        indexes.pins.record(address, &added)?;
        indexes.pins.settle(address)?;
        self.notify(Notice::HeadsChanged(address.to_owned()));
        Ok(entry)
    }

    pub(crate) fn identity_oplog(&self) -> PeerResult<&Oplog> {
        self.libraries
            .get(&self.identity_address)
            .ok_or_else(|| PeerError::Internal("the identity library is not open".to_owned()))
    }

    pub(crate) fn identity_state(&self) -> PeerResult<IdentityLibraryState> {
        Ok(identity_library_state(self.identity_oplog()?))
    }

    pub(crate) fn append_identity(&mut self, operation: IdentityOperation) -> PeerResult<VerifiedEntry> {
        let address = self.identity_address.clone();
        self.append(&address, operation.to_payload())
    }

    /// The identity's own libraries, in address order.
    pub(crate) fn own_libraries(&self) -> PeerResult<Vec<OwnLibrary>> {
        let public_key = self.public_key();
        Ok(self
            .identity_state()?
            .libraries
            .into_iter()
            .filter_map(|(address, claimed)| {
                let oplog = self.libraries.get(&address)?;
                oplog.chain().is_writer(&public_key).then(|| OwnLibrary {
                    library_type: oplog.chain().library_type(),
                    address,
                    retired: claimed.retired,
                })
            })
            .collect())
    }

    pub(crate) fn find_own(&self, address: &str) -> PeerResult<Option<OwnLibrary>> {
        Ok(self
            .own_libraries()?
            .into_iter()
            .find(|library| library.address == address))
    }

    fn active_own(&self, library_type: LibraryType) -> PeerResult<Vec<OwnLibrary>> {
        Ok(self
            .own_libraries()?
            .into_iter()
            .filter(|library| library.library_type == library_type && !library.retired)
            .collect())
    }

    /// The default write target: the only active own recordstore.
    pub(crate) fn default_write_target(&self) -> PeerResult<Option<String>> {
        let active = self.active_own(LibraryType::Recordstore)?;
        Ok((active.len() == 1).then(|| active[0].address.clone()))
    }

    /// The identity's default import target: the active own recordstore
    /// whose library PUT is least under §4.4.2 order.
    pub(crate) fn default_own_library(&self) -> PeerResult<Option<String>> {
        let recorded = self.identity_state()?.libraries;
        let oplog = self.identity_oplog()?;
        let by_put: BTreeMap<String, String> = self
            .active_own(LibraryType::Recordstore)?
            .into_iter()
            .filter_map(|library| Some((recorded.get(&library.address)?.first_put.clone(), library.address)))
            .collect();
        let least = least_entry(by_put.keys().filter_map(|hash| oplog.entry(hash)));
        Ok(least.and_then(|entry| by_put.get(entry.hash()).cloned()))
    }

    pub(crate) fn listens_library(&self) -> PeerResult<Option<String>> {
        Ok(self
            .active_own(LibraryType::Listens)?
            .into_iter()
            .next()
            .map(|library| library.address))
    }

    pub(crate) fn labels_library(&self) -> PeerResult<Option<String>> {
        Ok(self
            .active_own(LibraryType::Labels)?
            .into_iter()
            .next()
            .map(|library| library.address))
    }

    pub(crate) fn linked_addresses(&self) -> PeerResult<Vec<String>> {
        Ok(self.identity_state()?.links.into_keys().collect())
    }

    /// The own recordstores and every link: the libraries the node shows.
    pub(crate) fn visible_addresses(&self) -> PeerResult<Vec<String>> {
        let mut addresses = self.own_recordstore_addresses()?;
        addresses.extend(self.linked_addresses()?);
        Ok(addresses)
    }

    pub(crate) fn own_recordstore_addresses(&self) -> PeerResult<Vec<String>> {
        Ok(self
            .own_libraries()?
            .into_iter()
            .filter(|library| library.library_type == LibraryType::Recordstore)
            .map(|library| library.address)
            .collect())
    }

    /// Every own recordstore and labels library, active and retired, plus
    /// the given libraries or, with none, every link.
    pub(crate) fn default_label_libraries(&self, scope: Option<&[String]>) -> PeerResult<Vec<String>> {
        let mut libraries: Vec<String> = self
            .own_libraries()?
            .into_iter()
            .filter(|library| matches!(library.library_type, LibraryType::Recordstore | LibraryType::Labels))
            .map(|library| library.address)
            .collect();
        let extra = match scope {
            Some(scope) => scope.to_vec(),
            None => self.linked_addresses()?,
        };
        for address in extra {
            if !libraries.contains(&address) {
                libraries.push(address);
            }
        }
        Ok(libraries)
    }

    pub(crate) fn listens_addresses(&self) -> PeerResult<Vec<String>> {
        Ok(self
            .own_libraries()?
            .into_iter()
            .filter(|library| library.library_type == LibraryType::Listens)
            .map(|library| library.address)
            .collect())
    }

    fn fresh_discriminator(&self, library_type: LibraryType, initial: Option<&str>) -> PeerResult<String> {
        let recorded = self.identity_state()?.libraries;
        let public_key = self.public_key();
        let free = |discriminator: &str| {
            derive_library(&public_key, library_type, discriminator)
                .map(|chain| !recorded.contains_key(&chain.address))
                .unwrap_or(false)
        };
        if let Some(initial) = initial.filter(|initial| free(initial)) {
            return Ok(initial.to_owned());
        }
        let mut random = rand::thread_rng();
        loop {
            let discriminator: String = (0..DISCRIMINATOR_LENGTH)
                .map(|_| DISCRIMINATOR_ALPHABET[random.gen_range(0..DISCRIMINATOR_ALPHABET.len())] as char)
                .collect();
            if free(&discriminator) {
                return Ok(discriminator);
            }
        }
    }

    /// Create a library under the identity key and record it in the
    /// identity library (§4.8.3).
    pub(crate) fn create_recorded_library(
        &mut self,
        library_type: LibraryType,
        discriminator: &str,
    ) -> PeerResult<String> {
        let chain = derive_library(&self.public_key(), library_type, discriminator).map_err(PeerError::Protocol)?;
        if self.identity_state()?.libraries.contains_key(&chain.address) {
            return Err(PeerError::Conflict(format!(
                "the identity already records {}",
                chain.address
            )));
        }
        let address = self.create_library(discriminator, library_type)?;
        self.append_identity(IdentityOperation::put(IdentityRecord::Library {
            timestamp: now_ms(),
            address: address.clone(),
        }))?;
        Ok(address)
    }

    pub(crate) fn create_own_recordstore(&mut self) -> PeerResult<String> {
        let discriminator = self.fresh_discriminator(LibraryType::Recordstore, None)?;
        self.create_recorded_library(LibraryType::Recordstore, &discriminator)
    }

    pub(crate) fn ensure_listens_library(&mut self) -> PeerResult<String> {
        if let Some(address) = self.listens_library()? {
            return Ok(address);
        }
        let discriminator = self.fresh_discriminator(LibraryType::Listens, Some(LISTENS_LIBRARY_NAME))?;
        self.create_recorded_library(LibraryType::Listens, &discriminator)
    }

    /// Open the identity library for the current key. Every identity has a
    /// listens and a labels library under their initial discriminators; one
    /// the identity library does not record yet is created and recorded. A
    /// new identity also gets a first recordstore (§3.6.1).
    pub(crate) fn open_identity(&mut self, created: bool) -> PeerResult<()> {
        let public_key = self.public_key();
        self.identity_address = self.create_library(IDENTITY_LIBRARY_NAME, LibraryType::Identity)?;
        let recorded = self.identity_state()?.libraries;
        for (name, library_type) in [
            (LISTENS_LIBRARY_NAME, LibraryType::Listens),
            (LABELS_LIBRARY_NAME, LibraryType::Labels),
        ] {
            let address = derive_library(&public_key, library_type, name)
                .map_err(PeerError::Protocol)?
                .address;
            if recorded.contains_key(&address) {
                self.create_library(name, library_type)?;
            } else {
                self.create_recorded_library(library_type, name)?;
            }
        }
        if created {
            self.create_own_recordstore()?;
        }
        self.sync_identity()
    }

    /// Open every library the identity library records or links that is not
    /// open yet; one whose chain is not stored stays closed.
    pub(crate) fn sync_identity(&mut self) -> PeerResult<()> {
        let state = self.identity_state()?;
        for address in state.libraries.keys().chain(state.links.keys()) {
            if !self.libraries.contains_key(address) {
                self.try_open_library(address)?;
            }
        }
        Ok(())
    }

    /// Open a library, leaving it closed when its chain is not available.
    pub(crate) fn try_open_library(&mut self, address: &str) -> PeerResult<()> {
        match self.open_library(address) {
            Ok(()) => Ok(()),
            Err(PeerError::Protocol(_)) => {
                self.notify(Notice::Wanted(address.to_owned()));
                Ok(())
            }
            Err(error) => Err(error),
        }
    }

    /// Finish unlinks a stop cut short (§4.6).
    fn finish_pending_unlinks(&mut self) -> PeerResult<()> {
        for address in self.store.libraries.load().unlinking {
            self.try_open_library(&address)?;
            self.unlink_address(&address)?;
        }
        Ok(())
    }

    /// Unlink a library: its link DEL when linked, then drop the replica.
    pub(crate) fn unlink_address(&mut self, address: &str) -> PeerResult<()> {
        self.store.libraries.set_unlinking(address, true)?;
        if self.identity_state()?.links.contains_key(address) {
            self.append_identity(IdentityOperation::Del {
                key: record_core::records::compute_log_id(address),
                record_type: record_core::identity_record::IdentityRecordType::Link,
                timestamp: now_ms(),
            })?;
        }
        self.libraries.remove(address);
        self.notify(Notice::Unlinked(address.to_owned()));
        self.indexes.query.remove_library(address)?;
        self.indexes.pins.clear(address)?;
        self.store.libraries.save_heads(address, None)?;
        self.store.libraries.save_policy(address, None)?;
        self.store.libraries.set_unlinking(address, false)?;
        if let Some(paused) = &mut self.paused {
            paused.remove(address);
        }
        Ok(())
    }
}
