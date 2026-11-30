//! The node's data directory in record-node's on-disk formats, so either
//! implementation opens a directory the other wrote: `blocks/` (blockstore-fs
//! NextToLast sharding), `datastore/` (datastore-fs, with the libp2p keychain's
//! peer key at `pkcs8/self`), `identity.key`, `libraries.json`,
//! `access-tokens.json`, and the SQLite exclusive lock on `lock` (§8.4.6).
//! The derived pin and query indexes live in `index_dir` (`crate::index`).
//!
//! [`DataDir::open`] takes the lock before anything else in the directory is
//! read, refuses a directory whose peer key or identity key does not read, and
//! removes the Helia pin directories older record-node versions left.

pub mod access_tokens;
pub mod blockstore;
pub mod datastore;
mod fs;
pub mod identity_key;
pub mod library;
pub mod library_state;
pub mod lock;
pub mod peer_key;
mod retired_pins;
pub mod unixfs;

use std::io;
use std::path::{Path, PathBuf};

use record_core::error::ProtocolError;
use record_core::signing::RecordIdentity;

pub use access_tokens::{AccessToken, AccessTokenStore, AccessTokenSummary};
pub use blockstore::Blockstore;
pub use datastore::Datastore;
pub use library_state::{LibraryState, LibraryStateStore, ReplicationMode, StoredPolicy};
pub use lock::DataDirLock;
pub use peer_key::PeerKey;

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// Another live process holds the directory (§8.4.6); the CLI exits 75.
    #[error("the data directory {0} is locked by another running node")]
    Locked(PathBuf),
    #[error("the peer key at {path} is unreadable: {reason}")]
    PeerKey { path: PathBuf, reason: String },
    #[error("the identity key at {path} is unreadable: {reason}")]
    IdentityKey { path: PathBuf, reason: String },
    #[error("{path} is malformed: {reason}")]
    Malformed { path: PathBuf, reason: String },
    #[error("block {cid}: {reason}")]
    Block { cid: String, reason: String },
    #[error("{path}: {source}")]
    Io { path: PathBuf, source: io::Error },
    #[error(transparent)]
    Protocol(#[from] ProtocolError),
    #[error(transparent)]
    Sqlite(#[from] rusqlite::Error),
}

pub type StoreResult<T> = Result<T, StoreError>;

/// Attaches the path an I/O error happened on.
pub fn io_at(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_owned(),
        source,
    }
}

/// Where each file of a data directory lives. `index_dir` defaults to the
/// data directory and holds only derived indexes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataPaths {
    pub data_dir: PathBuf,
    pub index_dir: PathBuf,
}

impl DataPaths {
    pub fn new(data_dir: impl Into<PathBuf>, index_dir: Option<PathBuf>) -> Self {
        let data_dir = data_dir.into();
        let index_dir = index_dir.unwrap_or_else(|| data_dir.clone());
        Self { data_dir, index_dir }
    }

    pub fn blocks(&self) -> PathBuf {
        self.data_dir.join("blocks")
    }

    pub fn datastore(&self) -> PathBuf {
        self.data_dir.join("datastore")
    }

    pub fn identity_key(&self) -> PathBuf {
        self.data_dir.join("identity.key")
    }

    pub fn libraries(&self) -> PathBuf {
        self.data_dir.join("libraries.json")
    }

    pub fn access_tokens(&self) -> PathBuf {
        self.data_dir.join("access-tokens.json")
    }

    pub fn lock(&self) -> PathBuf {
        self.data_dir.join(lock::LOCK_FILE_NAME)
    }

    pub fn census(&self) -> PathBuf {
        self.data_dir.join("census")
    }
}

/// An open data directory. Dropping it stops the retired-pin removal and
/// releases the lock last.
pub struct DataDir {
    paths: DataPaths,
    pub blocks: Blockstore,
    pub datastore: Datastore,
    pub libraries: LibraryStateStore,
    pub access_tokens: AccessTokenStore,
    peer_key: Option<PeerKey>,
    identity: Option<RecordIdentity>,
    retired_pins: retired_pins::RetiredPinRemoval,
    // Declared last, so it drops after everything that reads the directory.
    _lock: DataDirLock,
}

impl DataDir {
    /// Lock the directory, creating it when missing, then read its keys. A
    /// present peer key or identity key that does not read refuses the open:
    /// replacing it would silently give the node a new peer id or identity.
    pub fn open(paths: DataPaths) -> StoreResult<Self> {
        let lock = DataDirLock::acquire(&paths.data_dir)?;
        std::fs::create_dir_all(&paths.index_dir).map_err(io_at(&paths.index_dir))?;
        let blocks = Blockstore::open(paths.blocks())?;
        let datastore = Datastore::open(paths.datastore())?;
        let peer_key = PeerKey::load(&datastore)?;
        let identity = identity_key::load(&paths.identity_key())?;
        let libraries = LibraryStateStore::open(paths.libraries())?;
        let access_tokens = AccessTokenStore::new(paths.access_tokens());
        let retired_pins = retired_pins::RetiredPinRemoval::start(paths.datastore());
        Ok(Self {
            paths,
            blocks,
            datastore,
            libraries,
            access_tokens,
            peer_key,
            identity,
            retired_pins,
            _lock: lock,
        })
    }

    pub fn paths(&self) -> &DataPaths {
        &self.paths
    }

    /// The libp2p peer key, when the directory has one. A node with the
    /// network off never needs one, as record-node writes none then.
    pub fn peer_key(&self) -> Option<&PeerKey> {
        self.peer_key.as_ref()
    }

    /// The peer key, generated and persisted in the keychain format on first
    /// use.
    pub fn peer_key_or_create(&mut self) -> StoreResult<&PeerKey> {
        if self.peer_key.is_none() {
            self.peer_key = Some(PeerKey::create(&self.datastore)?);
        }
        Ok(self.peer_key.as_ref().expect("set above"))
    }

    /// The node identity (§3.3), when `identity.key` exists.
    pub fn identity(&self) -> Option<&RecordIdentity> {
        self.identity.as_ref()
    }

    /// Persist a generated or imported identity key, replacing any other.
    pub fn set_identity_key(&mut self, private_key: &[u8]) -> StoreResult<&RecordIdentity> {
        let identity = identity_key::save(&self.paths.identity_key(), private_key)?;
        self.identity = Some(identity);
        Ok(self.identity.as_ref().expect("set above"))
    }

    /// Generate and persist an identity key when the directory has none.
    pub fn identity_or_create(&mut self) -> StoreResult<&RecordIdentity> {
        if self.identity.is_none() {
            let private_key = identity_key::generate();
            self.set_identity_key(&private_key)?;
        }
        Ok(self.identity.as_ref().expect("set above"))
    }

    /// Wait for the retired-pin removal to finish; for tests and tools that
    /// need the directory settled. A node lets it run in the background.
    pub fn wait_retired_pin_removal(&mut self) {
        self.retired_pins.wait();
    }
}
