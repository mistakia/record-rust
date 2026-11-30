//! Replication (§5.3, §5.4, §4.6.1): one engine task above the swarm,
//! driving it through the [`NetworkHandle`]. It holds a replicator per open
//! library (heads exchange, bounded traversal, merge after the next-closure
//! lands), the `RECORD` announcements, the loading of linked libraries
//! whose chain is not stored, the content payloads merges name, and the
//! blob keeper for what each library's policy keeps.
//!
//! The peer tells the engine what changed through [`Notice`]s sent under
//! its lock (an open, an append, a pause, an unlink, a policy change); the
//! engine merges under the same lock on the blocking pool, and publishes
//! what the API reads (progress, topic peers, verified announcements and
//! profiles) on the shared [`Board`]. Every task the engine starts is
//! aborted at stop, so none outlives the node's hold on its data directory.

pub mod announcements;
pub mod blobs;
pub mod content;
pub mod heads;
pub mod library;
pub mod messages;
pub mod traversal;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use record_core::entry::HashedEntry;
use record_core::identity_record::ProfileRecord;
use record_core::message::{decode_announcement, encode_heads_batches};
use record_core::oplog::compare_current_state;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use tokio::task::{JoinHandle, JoinSet};

use self::announcements::{Announcer, Verified};
use self::blobs::BlobKeeper;
use self::content::{BlockCache, OnDemand};
use self::library::{LibraryReplicator, Phase};
use self::traversal::Settled;
use crate::net::{GossipEvent, NetworkHandle};
use crate::peer::replica::Replicated;
use crate::peer::Peer;
use crate::store::unixfs::parse_any_cid;

/// Exactly the six ASCII bytes 52 45 43 4f 52 44 (§5.3.1).
pub const RECORD_TOPIC: &str = "RECORD";

/// What changed in the peer, sent under its lock.
#[derive(Clone, Debug)]
pub enum Notice {
    /// A library opened.
    Opened(String),
    /// A wanted library did not open: its chain is not stored.
    Wanted(String),
    /// A local append changed a library's heads.
    HeadsChanged(String),
    Paused(String),
    Resumed(String),
    Unlinked(String),
    PolicyChanged(String),
}

/// A library's replication progress as the API reports it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Progress {
    pub progress: usize,
    pub total: usize,
    pub running: bool,
}

/// What the engine publishes for the API to read. Its locks are leaves:
/// taken briefly, never while waiting on the peer lock.
#[derive(Default)]
pub struct Board {
    progress: RwLock<HashMap<String, Progress>>,
    topics: RwLock<HashMap<String, BTreeSet<String>>>,
    /// Each peer's verified announced libraries, in announcement order.
    announced: RwLock<HashMap<String, Vec<String>>>,
    /// Each identity's latest verified profile, by key (§5.3.4 step 4).
    profiles: RwLock<HashMap<String, (HashedEntry, ProfileRecord)>>,
    /// The single write-list key of each verified announced library.
    owners: RwLock<HashMap<String, String>>,
    /// Who hears of each library an announcement verified (the census).
    library_listeners: Mutex<Vec<mpsc::UnboundedSender<String>>>,
}

fn read<T>(lock: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    lock.read().unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn write<T>(lock: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    lock.write().unwrap_or_else(|poisoned| poisoned.into_inner())
}

impl Board {
    /// Each library address an announcement verifies from now on.
    pub fn verified_libraries(&self) -> mpsc::UnboundedReceiver<String> {
        let (sender, receiver) = mpsc::unbounded_channel();
        self.library_listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(sender);
        receiver
    }

    fn library_verified(&self, address: &str) {
        self.library_listeners
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .retain(|listener| listener.send(address.to_owned()).is_ok());
    }

    pub fn progress(&self, address: &str) -> Option<Progress> {
        read(&self.progress).get(address).copied()
    }

    /// The remote peers subscribed to a topic, sorted.
    pub fn topic_peers(&self, topic: &str) -> Vec<String> {
        read(&self.topics)
            .get(topic)
            .map(|peers| peers.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn announced_by(&self, peer_id: &str) -> Vec<String> {
        read(&self.announced).get(peer_id).cloned().unwrap_or_default()
    }

    pub fn profile(&self, key: &str) -> Option<(HashedEntry, ProfileRecord)> {
        read(&self.profiles).get(key).cloned()
    }

    pub fn owner(&self, address: &str) -> Option<String> {
        read(&self.owners).get(address).cloned()
    }
}

/// The tunables the engine runs with (record-node's peer config).
#[derive(Clone, Debug)]
pub struct Tunables {
    pub concurrency: usize,
    pub traversal_timeout: Duration,
    pub heads_interval: Duration,
    pub announce_interval: Duration,
    pub blob_timeout: Duration,
}

/// The running engine, as the node holds it.
pub struct Replication {
    notices: mpsc::UnboundedSender<Notice>,
    stop: mpsc::UnboundedSender<()>,
    on_demand: OnDemand,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Replication {
    /// Start the engine over a running network; the peer notifies it from
    /// now on.
    pub fn start(peer: Arc<Peer>, network: Arc<NetworkHandle>) -> Arc<Self> {
        let config = peer.config();
        let tunables = Tunables {
            concurrency: config.traversal_concurrency.max(1) as usize,
            traversal_timeout: Duration::from_millis(config.traversal_timeout_ms),
            heads_interval: Duration::from_millis(config.heads_interval_ms),
            announce_interval: Duration::from_millis(config.announce_interval_ms),
            blob_timeout: Duration::from_millis(config.blob_fetch_timeout_ms),
        };
        let on_demand = OnDemand {
            network: Arc::clone(&network),
            cache: BlockCache::open(config.audio_cache_max_bytes, &peer),
            budget: Duration::from_millis(config.audio_fetch_timeout_ms),
        };
        let (notices, notice_receiver) = mpsc::unbounded_channel();
        let (stop, stop_receiver) = mpsc::unbounded_channel();
        let gossip = network.gossip();
        let board = peer.board();
        peer.lock().notices = Some(notices.clone());
        let engine = Engine {
            peer,
            network,
            board,
            tunables: tunables.clone(),
            libraries: HashMap::new(),
            announcer: Announcer::new(tunables.announce_interval),
            loading: HashSet::new(),
            blobs: BlobKeeper::new(tunables.concurrency),
            tasks: JoinSet::new(),
        };
        let task = tokio::spawn(engine.run(gossip, notice_receiver, stop_receiver));
        Arc::new(Self {
            notices,
            stop,
            on_demand,
            task: Mutex::new(Some(task)),
        })
    }

    pub fn notify(&self, notice: Notice) {
        let _ = self.notices.send(notice);
    }

    pub fn on_demand(&self) -> &OnDemand {
        &self.on_demand
    }

    /// Stop the engine and abort every fetch it started.
    pub async fn stop(&self) {
        let _ = self.stop.send(());
        let task = self.task.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        if let Some(mut task) = task {
            if tokio::time::timeout(Duration::from_secs(2), &mut task).await.is_err() {
                task.abort();
            }
        }
    }
}

/// A finished task's result.
enum Done {
    Entry {
        address: String,
        hash: String,
        bytes: Option<Vec<u8>>,
    },
    Content {
        address: String,
        hash: String,
        arrived: bool,
    },
    Verified(Verified),
    Loaded {
        address: String,
        resolved: bool,
    },
    Blob {
        cid: String,
        stored: bool,
    },
}

struct Engine {
    peer: Arc<Peer>,
    network: Arc<NetworkHandle>,
    board: Arc<Board>,
    tunables: Tunables,
    libraries: HashMap<String, LibraryReplicator>,
    announcer: Announcer,
    loading: HashSet<String>,
    blobs: BlobKeeper,
    tasks: JoinSet<Done>,
}

impl Engine {
    async fn run(
        mut self,
        gossip: Option<mpsc::UnboundedReceiver<GossipEvent>>,
        mut notices: mpsc::UnboundedReceiver<Notice>,
        mut stop: mpsc::UnboundedReceiver<()>,
    ) {
        let Some(mut gossip) = gossip else {
            tracing::warn!("the network's gossip stream was already taken; replication is off");
            return;
        };
        self.start_up();
        loop {
            self.tick().await;
            let deadline = self.deadline();
            let sleep = async {
                match deadline {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            tokio::select! {
                biased;
                _ = stop.recv() => break,
                notice = notices.recv() => match notice {
                    Some(notice) => self.on_notice(notice).await,
                    None => break,
                },
                event = gossip.recv() => match event {
                    Some(event) => self.on_gossip(event),
                    None => break,
                },
                Some(done) = self.tasks.join_next(), if !self.tasks.is_empty() => {
                    if let Ok(done) = done {
                        self.on_done(done).await;
                    }
                }
                _ = sleep => {}
            }
            // Joins that arrived together batch into one announcement.
            while let Ok(event) = gossip.try_recv() {
                self.on_gossip(event);
            }
        }
        self.tasks.shutdown().await;
    }

    fn start_up(&mut self) {
        self.network.subscribe(RECORD_TOPIC);
        self.announcer.announce_self();
        let (open, unopened, pins) = {
            let state = self.peer.lock();
            (
                state.libraries.keys().cloned().collect::<Vec<_>>(),
                state.unopened_links(),
                state.unheld_pins(),
            )
        };
        for address in open {
            self.replicate(&address);
        }
        for address in unopened {
            self.load(&address);
        }
        for cid in pins {
            self.blobs.want(&cid, None, true);
        }
    }

    /// The earliest moment something scheduled falls due.
    fn deadline(&self) -> Option<Instant> {
        self.libraries
            .values()
            .filter_map(|library| library.publisher.deadline())
            .chain(self.blobs.deadline())
            .min()
    }

    fn emit(&self, event_type: &str, payload: Value) {
        self.peer.emit(event_type, payload);
    }

    fn emit_all(&self, events: Vec<(&'static str, Value)>) {
        for (event_type, payload) in events {
            self.emit(event_type, payload);
        }
    }

    /// Start replicating an open library: subscribe its topic and publish
    /// heads; a library already replicating is unchanged.
    fn replicate(&mut self, address: &str) {
        if self.libraries.contains_key(address) {
            return;
        }
        let (chain, paused, kept) = {
            let mut state = self.peer.lock();
            let Some(oplog) = state.libraries.get(address) else {
                return;
            };
            let chain = oplog.chain().clone();
            let paused = state.is_paused(address);
            (chain, paused, state.keep_library_blobs(address))
        };
        let mut library =
            LibraryReplicator::new(chain, self.tunables.concurrency, self.tunables.heads_interval, paused);
        library.publisher.trigger(Instant::now());
        self.network.subscribe(address);
        self.libraries.insert(address.to_owned(), library);
        self.loading.remove(address);
        if let Ok(kept) = kept {
            self.want_blobs(address, kept);
        }
        // A peer subscribed before this node was listening counts as joined.
        for peer_id in self.network.subscribers(address) {
            write(&self.board.topics)
                .entry(address.to_owned())
                .or_default()
                .insert(peer_id.to_string());
        }
    }

    fn want_blobs(&mut self, address: &str, replicated: Replicated) {
        for cid in replicated.wanted_blobs {
            self.blobs.want(&cid, Some(address), false);
        }
    }

    /// Fetch a library's chain from peers, then open and replicate it
    /// unless it is no longer wanted. A failure leaves it to the next
    /// `RECORD` peer join.
    fn load(&mut self, address: &str) {
        if self.loading.contains(address) || self.libraries.contains_key(address) {
            return;
        }
        self.loading.insert(address.to_owned());
        let peer = Arc::clone(&self.peer);
        let network = Arc::clone(&self.network);
        let address = address.to_owned();
        let timeout = self.tunables.traversal_timeout;
        self.tasks.spawn(async move {
            let resolved = content::resolve_chain(&peer, &network, &address, timeout)
                .await
                .is_some();
            Done::Loaded { address, resolved }
        });
    }

    async fn on_notice(&mut self, notice: Notice) {
        match notice {
            Notice::Opened(address) => self.replicate(&address),
            Notice::Wanted(address) => self.load(&address),
            Notice::HeadsChanged(address) => {
                if let Some(library) = self.libraries.get_mut(&address) {
                    if library.is_running() {
                        library.publisher.trigger(Instant::now());
                    }
                }
                if address == self.peer.lock().identity_address {
                    self.sync_pins();
                }
            }
            Notice::Paused(address) => {
                if let Some(library) = self.libraries.get_mut(&address) {
                    library.phase = Phase::Paused;
                    library.publisher.pause();
                    library.traversal.pause();
                }
                self.publish_progress(&address);
            }
            Notice::Resumed(address) => self.resume(&address),
            Notice::Unlinked(address) => {
                if self.libraries.remove(&address).is_some() {
                    self.network.unsubscribe(&address);
                }
                self.loading.remove(&address);
                self.blobs.forget_library(&address);
                write(&self.board.progress).remove(&address);
            }
            Notice::PolicyChanged(address) => {
                self.blobs.forget_library(&address);
                let kept = self.peer.lock().keep_library_blobs(&address);
                if let Ok(kept) = kept {
                    self.want_blobs(&address, kept);
                }
            }
        }
    }

    /// Re-enter the traversal at the unresolved entries, then the heads
    /// held while paused, before publishing heads (§5.4.4).
    fn resume(&mut self, address: &str) {
        let Some(library) = self.libraries.get_mut(address) else {
            let open = self.peer.lock().libraries.contains_key(address);
            if open {
                self.replicate(address);
            } else {
                self.load(address);
            }
            return;
        };
        if library.phase == Phase::Paused {
            library.phase = Phase::Running;
            let state = self.peer.lock();
            let oplog = state.libraries.get(address);
            let is_landed = |hash: &str| oplog.is_some_and(|oplog| oplog.contains(hash));
            library.traversal.resume(is_landed);
            let deferred = std::mem::take(&mut library.deferred);
            library.traversal.enqueue(deferred, is_landed);
            drop(state);
            library.publisher.resume();
            library.publisher.trigger(Instant::now());
        }
        self.retry_content(address);
        self.blobs.retry();
    }

    fn sync_pins(&mut self) {
        let pins = self.peer.lock().unheld_pins();
        for cid in pins {
            self.blobs.want(&cid, None, true);
        }
    }

    fn on_gossip(&mut self, event: GossipEvent) {
        match event {
            GossipEvent::Message { topic, from, data } if topic == RECORD_TOPIC => self.on_announcement(from, &data),
            GossipEvent::Message { topic, from, data } => {
                let Some(library) = self.libraries.get_mut(&topic) else {
                    return;
                };
                let Some(heads) = library.receiver.receive(from, &data) else {
                    return;
                };
                match library.phase {
                    Phase::Running => {
                        let state = self.peer.lock();
                        let oplog = state.libraries.get(&topic);
                        library
                            .traversal
                            .enqueue(heads, |hash| oplog.is_some_and(|oplog| oplog.contains(hash)));
                    }
                    Phase::Paused => library.deferred.extend(heads),
                }
            }
            GossipEvent::Joined { topic, peer_id } => {
                write(&self.board.topics)
                    .entry(topic.clone())
                    .or_default()
                    .insert(peer_id.to_string());
                if topic == RECORD_TOPIC {
                    self.announcer.peer_joined(peer_id, Instant::now());
                    let peer_count = self.board.topic_peers(RECORD_TOPIC).len();
                    self.emit(
                        "peer:joined",
                        json!({ "peer_id": peer_id.to_string(), "peer_count": peer_count }),
                    );
                    let unopened = self.peer.lock().unopened_links();
                    for address in unopened {
                        self.load(&address);
                    }
                } else if let Some(library) = self.libraries.get_mut(&topic) {
                    if library.is_running() {
                        library.publisher.trigger(Instant::now());
                        self.emit(
                            "library:peer-joined",
                            json!({ "library_address": topic, "peer_id": peer_id.to_string() }),
                        );
                        self.retry_content(&topic);
                        self.blobs.retry();
                    }
                }
            }
            GossipEvent::Left { topic, peer_id } => {
                if let Some(peers) = write(&self.board.topics).get_mut(&topic) {
                    peers.remove(&peer_id.to_string());
                }
                if topic == RECORD_TOPIC {
                    write(&self.board.announced).remove(&peer_id.to_string());
                    let peer_count = self.board.topic_peers(RECORD_TOPIC).len();
                    self.emit(
                        "peer:left",
                        json!({ "peer_id": peer_id.to_string(), "peer_count": peer_count }),
                    );
                } else if let Some(library) = self.libraries.get_mut(&topic) {
                    library.receiver.forget(&peer_id);
                    if library.is_running() {
                        self.emit(
                            "library:peer-left",
                            json!({ "library_address": topic, "peer_id": peer_id.to_string() }),
                        );
                    }
                }
            }
        }
    }

    /// §5.3.4: parse, then verify each library in the background; the
    /// peer's earlier verified set stands until this one is done.
    fn on_announcement(&mut self, from: PeerId, data: &[u8]) {
        let Some(announcement) = decode_announcement(data) else {
            return;
        };
        let peer = Arc::clone(&self.peer);
        let network = Arc::clone(&self.network);
        let timeout = self.tunables.traversal_timeout;
        self.tasks.spawn(async move {
            Done::Verified(
                announcements::verify(
                    &peer,
                    &network,
                    from,
                    announcement.libraries,
                    announcement.profiles,
                    timeout,
                )
                .await,
            )
        });
    }

    async fn on_done(&mut self, done: Done) {
        match done {
            Done::Entry { address, hash, bytes } => self.on_entry(&address, &hash, bytes),
            Done::Content { address, hash, arrived } => self.on_content(&address, &hash, arrived).await,
            Done::Verified(verified) => self.on_verified(verified),
            Done::Loaded { address, resolved } => {
                self.loading.remove(&address);
                if !resolved {
                    return;
                }
                let library = {
                    let mut state = self.peer.lock();
                    if !state.wants_library(&address) || state.try_open_library(&address).is_err() {
                        return;
                    }
                    state.describe_library(&address).ok().flatten()
                };
                self.replicate(&address);
                if let Some(library) = library {
                    self.emit("library:loaded", json!({ "library": library }));
                }
            }
            Done::Blob { cid, stored } => {
                let Some(job) = self.blobs.finished(&cid, stored, Instant::now()) else {
                    return;
                };
                let libraries: Vec<String> = job.libraries.into_iter().collect();
                let peer = Arc::clone(&self.peer);
                let landed =
                    tokio::task::spawn_blocking(move || peer.lock().land_blob(&cid, &libraries, job.pinned)).await;
                if let Ok(Ok(events)) = landed {
                    self.emit_all(events);
                }
            }
        }
    }

    fn on_entry(&mut self, address: &str, hash: &str, bytes: Option<Vec<u8>>) {
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        let Settled::Land(bytes) = library.traversal.settle(hash, bytes) else {
            return;
        };
        let state = self.peer.lock();
        let oplog = state.libraries.get(address);
        let is_landed = |hash: &str| oplog.is_some_and(|oplog| oplog.contains(hash));
        match library.verify_fetched(hash, bytes) {
            Some((fetched, children)) => {
                library.traversal.landed(hash, children, is_landed);
                library.merges.add(fetched);
            }
            None => library.traversal.reject(hash),
        }
    }

    fn on_verified(&mut self, verified: Verified) {
        let mut addresses = Vec::new();
        for (address, library) in &verified.libraries {
            if let [owner] = library.chain.write_list() {
                write(&self.board.owners).insert(address.clone(), owner.clone());
            }
            self.board.library_verified(address);
            addresses.push(address.clone());
        }
        write(&self.board.announced).insert(verified.from.to_string(), addresses);
        let own_key = self.peer.lock().public_key();
        let mut changed = Vec::new();
        for (hashed, record) in verified.profiles {
            let key = hashed.entry.key.clone();
            if key == own_key {
                continue;
            }
            let mut profiles = write(&self.board.profiles);
            let newer = profiles
                .get(&key)
                .is_none_or(|(kept, _)| compare_current_state(&hashed, kept) == std::cmp::Ordering::Greater);
            if newer {
                profiles.insert(key.clone(), (hashed, record));
                changed.push(key);
            }
        }
        // A linked owner's newer profile brings its avatar (§4.6.1).
        if changed.is_empty() {
            return;
        }
        let avatars: Vec<(String, String)> = {
            let state = self.peer.lock();
            state
                .linked_addresses()
                .unwrap_or_default()
                .into_iter()
                .filter(|address| self.board.owner(address).is_some_and(|owner| changed.contains(&owner)))
                .filter_map(|address| {
                    let avatar = state.owner_avatar(&address)?;
                    (!state.has_blob(&avatar)).then_some((address, avatar))
                })
                .collect()
        };
        for (address, avatar) in avatars {
            self.blobs.want(&avatar, Some(&address), false);
        }
    }

    async fn on_content(&mut self, address: &str, hash: &str, arrived: bool) {
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        library.fetching_content.remove(hash);
        if !arrived || !library.is_running() {
            return;
        }
        let Some(_) = library.missing_content.remove(hash) else {
            return;
        };
        let peer = Arc::clone(&self.peer);
        let (owned_address, hashes) = (address.to_owned(), vec![hash.to_owned()]);
        let replicated =
            tokio::task::spawn_blocking(move || peer.lock().content_arrived(&owned_address, &hashes)).await;
        if let Ok(Ok(replicated)) = replicated {
            self.emit_all(replicated.events);
            let kept = self.peer.lock().keep_library_blobs(address);
            if let Ok(kept) = kept {
                self.want_blobs(address, kept);
            }
        }
    }

    /// Fetch the content payloads no peer had served, again.
    fn retry_content(&mut self, address: &str) {
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        if !library.is_running() {
            return;
        }
        let waiting: Vec<(String, String)> = library
            .missing_content
            .iter()
            .filter(|(hash, _)| !library.fetching_content.contains(*hash))
            .map(|(hash, cid)| (hash.clone(), cid.clone()))
            .collect();
        for (hash, cid) in waiting {
            library.fetching_content.insert(hash.clone());
            let network = Arc::clone(&self.network);
            let address = address.to_owned();
            let timeout = self.tunables.traversal_timeout;
            self.tasks.spawn(async move {
                let arrived = match parse_any_cid(&cid) {
                    Some(cid) => network.fetch_block(cid, timeout).await.is_some(),
                    None => false,
                };
                Done::Content { address, hash, arrived }
            });
        }
    }

    fn publish_progress(&mut self, address: &str) {
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        let progress = self
            .peer
            .lock()
            .libraries
            .get(address)
            .map(|oplog| oplog.len())
            .unwrap_or_default();
        let total = progress + library.traversal.outstanding() + library.merges.pending();
        write(&self.board.progress).insert(
            address.to_owned(),
            Progress {
                progress,
                total,
                running: library.is_running(),
            },
        );
        if library.is_running() && library.reported != Some((progress, total)) {
            library.reported = Some((progress, total));
            self.peer.emit(
                "library:replicate-progress",
                json!({ "library_address": address, "progress": progress, "total": total }),
            );
        }
    }

    /// Everything due now: heads messages, fetches, merges, the
    /// announcement, and blob fetches.
    async fn tick(&mut self) {
        let now = Instant::now();
        let addresses: Vec<String> = self.libraries.keys().cloned().collect();
        for address in addresses {
            self.tick_library(&address, now).await;
        }
        if self.announcer.take_due(now) {
            let announcement = {
                let state = self.peer.lock();
                if self.peer.config().announce {
                    messages::build_announcement(&state, &self.board)
                } else {
                    None
                }
            };
            if let Some(data) = announcement {
                self.network.publish(RECORD_TOPIC, data);
            }
        }
        let started = {
            let state = self.peer.lock();
            self.blobs.next(now, |library| state.is_paused(library))
        };
        for job in started {
            let peer = Arc::clone(&self.peer);
            let network = Arc::clone(&self.network);
            let deadline = Instant::now() + self.tunables.blob_timeout;
            self.tasks.spawn(async move {
                let stored = content::fetch_file(&peer, &network, &job.cid, deadline).await;
                Done::Blob { cid: job.cid, stored }
            });
        }
    }

    async fn tick_library(&mut self, address: &str, now: Instant) {
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        if library.publisher.take_due(now) {
            let heads: Vec<String> = self
                .peer
                .lock()
                .libraries
                .get(address)
                .map(|oplog| oplog.heads().iter().cloned().collect())
                .unwrap_or_default();
            for data in encode_heads_batches(&heads) {
                self.network.publish(address, data);
            }
        }
        if !library.is_running() {
            return;
        }
        let (fetches, batch) = {
            let state = self.peer.lock();
            let oplog = state.libraries.get(address);
            let is_landed = |hash: &str| oplog.is_some_and(|oplog| oplog.contains(hash));
            (library.traversal.next(is_landed), library.merges.take_ready(is_landed))
        };
        for hash in fetches {
            let Some(cid) = parse_any_cid(&hash) else {
                library.traversal.settle(&hash, None);
                continue;
            };
            let network = Arc::clone(&self.network);
            let owned_address = address.to_owned();
            let timeout = self.tunables.traversal_timeout;
            self.tasks.spawn(async move {
                let bytes = network.fetch_block(cid, timeout).await;
                Done::Entry {
                    address: owned_address,
                    hash,
                    bytes,
                }
            });
        }
        if !batch.is_empty() {
            self.merge(address, batch).await;
        }
        self.publish_progress(address);
    }

    /// Merge one ready batch behind the library's queue (§5.4.3).
    async fn merge(&mut self, address: &str, batch: Vec<traversal::Fetched>) {
        let peer = Arc::clone(&self.peer);
        let owned_address = address.to_owned();
        let blocks: Vec<Vec<u8>> = batch.iter().map(|entry| entry.bytes.clone()).collect();
        let merged = tokio::task::spawn_blocking(move || peer.lock().merge_replicated(&owned_address, &blocks)).await;
        let replicated = match merged {
            Ok(Ok(replicated)) => replicated,
            Ok(Err(error)) => {
                tracing::warn!(%address, %error, "replication merge failed");
                Replicated::default()
            }
            Err(error) => {
                tracing::warn!(%address, %error, "replication merge did not run");
                Replicated::default()
            }
        };
        let Some(library) = self.libraries.get_mut(address) else {
            return;
        };
        {
            let state = self.peer.lock();
            let oplog = state.libraries.get(address);
            library
                .merges
                .merged(&batch, |hash| oplog.is_some_and(|oplog| oplog.contains(hash)));
        }
        if replicated.merged.is_empty() {
            return;
        }
        library.publisher.trigger(Instant::now());
        for (hash, cid) in &replicated.missing_content {
            library.missing_content.insert(hash.clone(), cid.clone());
        }
        self.emit(
            "library:replicated",
            json!({ "library_address": address, "length": replicated.length, "heads": replicated.heads }),
        );
        let Replicated {
            events, wanted_blobs, ..
        } = replicated;
        self.emit_all(events);
        for cid in wanted_blobs {
            self.blobs.want(&cid, Some(address), false);
        }
        self.retry_content(address);
        if address == self.peer.lock().identity_address {
            self.sync_pins();
        }
    }
}
