//! The swarm's event loop and the [`NetworkHandle`] the rest of the node
//! drives it through. One task owns the swarm; the handle sends it commands
//! and reads the connection table and addresses it publishes.
//!
//! Per mode (§5.6, record-node 908a4fb `addresses_for`):
//! - `public` listens on `listen` and advertises `announce_addresses`, or,
//!   with none, its listen addresses and a circuit reservation on the first
//!   relay it identifies (js-libp2p's bare `/p2p-circuit` listen);
//! - `relayed` listens only on its relay's circuit and advertises only that,
//!   kept by the reservation keeper (a 10 s check, a forced fresh reservation
//!   every 90 min), and turns its DHT to server mode once it holds it;
//! - `masked` listens on nothing and advertises nothing.
//!
//! Gossipsub (§5.3, §5.4) runs through the same handle: subscribe,
//! unsubscribe and publish are commands, and every message, topic join and
//! topic leave goes to the one consumer that took [`NetworkHandle::gossip`].
//! A peer leaves every topic when its last connection closes, which
//! gossipsub does not report as an unsubscription.
//!
//! Discovery (§5.2): the DHT on `/ipfs/kad/1.0.0` learns each identified
//! peer that serves it at the addresses identify reports (a masked node
//! keeps only public ones, as js's `removePrivateAddressesMapper`), and
//! bootstraps once it knows one; a peer kad or mDNS discovers is dialed
//! when it is not connected, as record-node's `dial_discovered`. The
//! mainline rendezvous (`rendezvous.rs`) runs beside the swarm when
//! configured, announcing only a verified address's port: one configured
//! in `announce_addresses`, one AutoNAT confirmed, or one UPnP mapped.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use anyhow::{anyhow, Result};
use futures::StreamExt;
use libp2p::core::transport::ListenerId;
use libp2p::core::ConnectedPoint;
use libp2p::identity::Keypair;
use libp2p::multiaddr::Protocol;
use libp2p::swarm::dial_opts::{DialOpts, PeerCondition};
use libp2p::swarm::{ConnectionId, SwarmEvent};
use libp2p::{autonat, gossipsub, identify, kad, mdns, relay, upnp, Multiaddr, PeerId, Swarm};
use record_core::Cid;
use tokio::sync::{broadcast, mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::{NetworkConfig, NetworkMode};
use crate::net::behaviour::{build_behaviour, Behaviour, BehaviourEvent, Parts};
use crate::net::blockstore::{verify_block, NetworkBlockstore};
use crate::net::gate::{is_circuit, is_private, last_peer_id, Gate};
use crate::net::rendezvous::Rendezvous;
use crate::net::transport::build_transport;
use crate::peer::now_ms;
use crate::store::Blockstore;

/// How often a relayed node checks it still holds its circuit address.
pub const RESERVATION_CHECK: Duration = Duration::from_secs(10);

/// The relay grants a 2 h reservation and refreshes it before expiry, but a
/// refresh that fails without dropping the relay connection can leave a
/// stale circuit address that nothing notices (record-node saw one
/// 2026-10-10), so a relayed node takes a fresh reservation on this clock
/// whatever it believes it holds.
pub const RESERVATION_REFRESH: Duration = Duration::from_secs(90 * 60);

/// How long a shutdown waits for connections to close.
pub const SHUTDOWN_DRAIN: Duration = Duration::from_secs(3);

/// A connected peer as `GET /peers` lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectedPeer {
    pub peer_id: PeerId,
    pub multiaddrs: Vec<Multiaddr>,
    pub connected_at_ms: u64,
}

/// What the swarm saw, for the census and later the replication engine.
#[derive(Clone, Debug)]
pub enum NetworkEvent {
    ConnectionOpened {
        peer_id: PeerId,
        address: Multiaddr,
    },
    /// `remaining` is the peer's other open connections.
    ConnectionClosed {
        peer_id: PeerId,
        remaining: u32,
    },
    Identified {
        peer_id: PeerId,
        agent_version: String,
    },
}

/// What gossipsub delivered: a message from its signer, or a remote peer
/// joining or leaving a topic.
#[derive(Clone, Debug)]
pub enum GossipEvent {
    Message { topic: String, from: PeerId, data: Vec<u8> },
    Joined { topic: String, peer_id: PeerId },
    Left { topic: String, peer_id: PeerId },
}

#[derive(Default)]
struct Published {
    connections: HashMap<PeerId, BTreeMap<ConnectionId, (Multiaddr, u64)>>,
    listen: Vec<Multiaddr>,
    external: Vec<Multiaddr>,
    /// Addresses known reachable from outside: configured, AutoNAT
    /// confirmed or UPnP mapped.
    verified: Vec<Multiaddr>,
    /// Each topic's remote subscribers.
    topics: HashMap<String, BTreeSet<PeerId>>,
}

type BlockReply = oneshot::Sender<Option<Vec<u8>>>;

enum Command {
    Dial {
        address: Multiaddr,
        reply: oneshot::Sender<Result<PeerId, String>>,
    },
    FetchBlock {
        cid: Cid,
        deadline: Instant,
        reply: BlockReply,
    },
    Subscribe {
        topic: String,
    },
    Unsubscribe {
        topic: String,
    },
    Publish {
        topic: String,
        data: Vec<u8>,
    },
    Shutdown,
}

/// What the rendezvous reads from and asks of the swarm.
#[derive(Clone)]
pub struct SwarmView {
    commands: mpsc::UnboundedSender<Command>,
    published: Arc<RwLock<Published>>,
    changes: watch::Receiver<u64>,
}

impl SwarmView {
    fn read(&self) -> std::sync::RwLockReadGuard<'_, Published> {
        self.published.read().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Every address this node listens on, advertises or knows reachable.
    pub fn own_addresses(&self) -> Vec<Multiaddr> {
        let published = self.read();
        published
            .listen
            .iter()
            .chain(&published.external)
            .chain(&published.verified)
            .cloned()
            .collect()
    }

    pub fn verified_addresses(&self) -> Vec<Multiaddr> {
        self.read().verified.clone()
    }

    /// The remote address of every open connection.
    pub fn connected_addresses(&self) -> Vec<Multiaddr> {
        self.read()
            .connections
            .values()
            .flat_map(|connections| connections.values().map(|(address, _)| address.clone()))
            .collect()
    }

    /// A change counter, bumped whenever the node's addresses change.
    pub fn address_changes(&self) -> watch::Receiver<u64> {
        self.changes.clone()
    }

    /// Dial an address, its outcome unwatched.
    pub fn dial(&self, address: Multiaddr) {
        let (reply, _) = oneshot::channel();
        let _ = self.commands.send(Command::Dial { address, reply });
    }
}

pub struct NetworkHandle {
    peer_id: PeerId,
    blocks: Arc<Blockstore>,
    mode: NetworkMode,
    announce_addresses: Vec<Multiaddr>,
    commands: mpsc::UnboundedSender<Command>,
    published: Arc<RwLock<Published>>,
    events: broadcast::Sender<NetworkEvent>,
    gossip: Mutex<Option<mpsc::UnboundedReceiver<GossipEvent>>>,
    rendezvous: Option<Rendezvous>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl NetworkHandle {
    /// The mainline rendezvous, when configured.
    pub fn rendezvous(&self) -> Option<&Rendezvous> {
        self.rendezvous.as_ref()
    }

    pub fn peer_id(&self) -> PeerId {
        self.peer_id
    }

    /// Every connected peer, its connections' remote addresses and its
    /// earliest connection's open time.
    pub fn peers(&self) -> Vec<ConnectedPeer> {
        let published = self.published.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut peers: Vec<ConnectedPeer> = published
            .connections
            .iter()
            .filter(|(_, connections)| !connections.is_empty())
            .map(|(peer_id, connections)| ConnectedPeer {
                peer_id: *peer_id,
                multiaddrs: connections.values().map(|(address, _)| address.clone()).collect(),
                connected_at_ms: connections.values().map(|(_, at)| *at).min().unwrap_or_default(),
            })
            .collect();
        peers.sort_by_key(|peer| (peer.connected_at_ms, peer.peer_id));
        peers
    }

    /// The addresses this node advertises, each ending in its `/p2p` id, as
    /// js-libp2p's `getMultiaddrs` lists them.
    pub fn addresses(&self) -> Vec<Multiaddr> {
        let published = self.published.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        let candidates: Vec<Multiaddr> = match self.mode {
            NetworkMode::Masked => Vec::new(),
            NetworkMode::Relayed => published
                .listen
                .iter()
                .chain(&published.external)
                .filter(|address| is_circuit(address))
                .cloned()
                .collect(),
            NetworkMode::Public if !self.announce_addresses.is_empty() => self
                .announce_addresses
                .iter()
                .chain(published.external.iter().filter(|address| is_circuit(address)))
                .cloned()
                .collect(),
            NetworkMode::Public => published.listen.iter().chain(&published.external).cloned().collect(),
        };
        let mut addresses: Vec<Multiaddr> = Vec::new();
        for address in candidates {
            let address = with_peer_id(address, self.peer_id);
            if !addresses.contains(&address) {
                addresses.push(address);
            }
        }
        addresses
    }

    pub fn events(&self) -> broadcast::Receiver<NetworkEvent> {
        self.events.subscribe()
    }

    /// The gossip event stream; the first caller takes it.
    pub fn gossip(&self) -> Option<mpsc::UnboundedReceiver<GossipEvent>> {
        self.gossip
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }

    pub fn subscribe(&self, topic: &str) {
        let _ = self.commands.send(Command::Subscribe {
            topic: topic.to_owned(),
        });
    }

    pub fn unsubscribe(&self, topic: &str) {
        let _ = self.commands.send(Command::Unsubscribe {
            topic: topic.to_owned(),
        });
    }

    /// Publish on a topic, to every subscribed peer (flood publish); with
    /// none the message goes nowhere, as js's `allowPublishToZeroTopicPeers`.
    pub fn publish(&self, topic: &str, data: Vec<u8>) {
        let _ = self.commands.send(Command::Publish {
            topic: topic.to_owned(),
            data,
        });
    }

    /// The remote peers subscribed to a topic.
    pub fn subscribers(&self, topic: &str) -> Vec<PeerId> {
        let published = self.published.read().unwrap_or_else(|poisoned| poisoned.into_inner());
        published
            .topics
            .get(topic)
            .map(|peers| peers.iter().copied().collect())
            .unwrap_or_default()
    }

    /// Dial an address; the remote peer id once a connection is up.
    pub async fn dial(&self, address: Multiaddr) -> Result<PeerId, String> {
        let (reply, answer) = oneshot::channel();
        self.commands
            .send(Command::Dial { address, reply })
            .map_err(|_| "the network has stopped".to_owned())?;
        answer.await.map_err(|_| "the network has stopped".to_owned())?
    }

    /// Fetch a block from connected peers over bitswap; `None` when no peer
    /// sent it within `timeout`. A block returned is stored, its bytes
    /// verified against its CID, so a read right after finds it (bitswap's
    /// own write lands a moment after its answer).
    pub async fn fetch_block(&self, cid: Cid, timeout: Duration) -> Option<Vec<u8>> {
        let (reply, answer) = oneshot::channel();
        let deadline = Instant::now() + timeout;
        self.commands.send(Command::FetchBlock { cid, deadline, reply }).ok()?;
        let bytes = answer.await.ok().flatten()?;
        let blocks = Arc::clone(&self.blocks);
        tokio::task::spawn_blocking(move || {
            verify_block(&cid, &bytes).ok()?;
            blocks.put_cid(&cid, &bytes).ok()?;
            Some(bytes)
        })
        .await
        .ok()
        .flatten()
    }

    /// Stop the swarm: stop listening, close every connection and wait for
    /// them to close, for at most [`SHUTDOWN_DRAIN`].
    pub async fn shutdown(&self) {
        if let Some(rendezvous) = &self.rendezvous {
            rendezvous.stop();
        }
        let _ = self.commands.send(Command::Shutdown);
        let task = self.task.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take();
        if let Some(mut task) = task {
            if tokio::time::timeout(SHUTDOWN_DRAIN + Duration::from_millis(250), &mut task)
                .await
                .is_err()
            {
                task.abort();
            }
        }
    }
}

fn with_peer_id(address: Multiaddr, peer_id: PeerId) -> Multiaddr {
    match address.iter().last() {
        Some(Protocol::P2p(_)) => address,
        _ => address.with(Protocol::P2p(peer_id)),
    }
}

/// Start the swarm for this network config, with the node's peer key and
/// block store.
pub fn start(config: &NetworkConfig, keypair: Keypair, blocks: Arc<Blockstore>) -> Result<NetworkHandle> {
    let peer_id = keypair.public().to_peer_id();
    let gate = Arc::new(Gate::from_config(config)?);
    let (relay_transport, relay_client) = relay::client::new(peer_id);
    let transport = build_transport(&keypair, relay_transport, config, Arc::clone(&gate))?;
    let behaviour = build_behaviour(
        config,
        Parts {
            keypair: keypair.clone(),
            relay_client,
            gate,
            blockstore: Arc::new(NetworkBlockstore::new(Arc::clone(&blocks))),
        },
    )?;
    let swarm_config = libp2p::swarm::Config::with_tokio_executor()
        // Connections stay open while idle, as js-libp2p keeps them.
        .with_idle_connection_timeout(Duration::from_secs(u64::MAX));
    let mut swarm = Swarm::new(transport, behaviour, peer_id, swarm_config);

    let announce_addresses = parse_addresses(&config.announce_addresses, "announce_addresses")?;
    let mut relay_circuit = None;
    match config.mode {
        NetworkMode::Masked => {}
        NetworkMode::Relayed => {
            let relay_address = config
                .relay_address
                .as_deref()
                .ok_or_else(|| anyhow!("relayed mode needs network.relay_address"))?;
            let relay: Multiaddr = relay_address
                .parse()
                .map_err(|error| anyhow!("network.relay_address: {error}"))?;
            let relay_peer_id =
                last_peer_id(&relay).ok_or_else(|| anyhow!("network.relay_address names no /p2p peer id"))?;
            relay_circuit = Some((relay_peer_id, relay.with(Protocol::P2pCircuit)));
        }
        NetworkMode::Public => {
            for address in parse_addresses(&config.listen, "listen")? {
                swarm
                    .listen_on(address.clone())
                    .map_err(|error| anyhow!("network.listen {address}: {error}"))?;
            }
            for address in &announce_addresses {
                swarm.add_external_address(address.clone());
            }
        }
    }

    let (commands, receiver) = mpsc::unbounded_channel();
    let published = Arc::new(RwLock::new(Published {
        // Configured announce addresses are reachable by the operator's word.
        verified: announce_addresses.clone(),
        ..Published::default()
    }));
    let (address_changes, changes) = watch::channel(0u64);
    let (events, _) = broadcast::channel(1024);
    let (gossip_events, gossip) = mpsc::unbounded_channel();
    let bootstrap = parse_addresses(&config.bootstrap, "bootstrap")?;
    let mut driver = Driver {
        swarm,
        mode: config.mode,
        reserve_on_relays: config.mode == NetworkMode::Public && announce_addresses.is_empty(),
        published: Arc::clone(&published),
        events: events.clone(),
        gossip: gossip_events,
        dials: HashMap::new(),
        fetches: HashMap::new(),
        relay_circuit,
        circuit_listener: None,
        public_reservation: None,
        kad_bootstrapped: false,
        address_changes,
    };
    let rendezvous = match (&config.mainline_rendezvous, config.mode) {
        (Some(rendezvous), NetworkMode::Public) => Some(Rendezvous::start(
            rendezvous,
            SwarmView {
                commands: commands.clone(),
                published: Arc::clone(&published),
                changes,
            },
        )?),
        _ => None,
    };
    let task = tokio::spawn(async move {
        driver.keep_relay_reservation();
        for address in bootstrap {
            if let Err(error) = driver.swarm.dial(address.clone()) {
                tracing::warn!(%address, %error, "bootstrap dial refused");
            }
        }
        driver.run(receiver).await;
    });
    Ok(NetworkHandle {
        peer_id,
        blocks,
        mode: config.mode,
        announce_addresses,
        commands,
        published,
        events,
        gossip: Mutex::new(Some(gossip)),
        rendezvous,
        task: Mutex::new(Some(task)),
    })
}

fn parse_addresses(list: &[String], field: &str) -> Result<Vec<Multiaddr>> {
    list.iter()
        .map(|text| {
            text.parse()
                .map_err(|error| anyhow!("network.{field} holds an invalid multiaddr {text}: {error}"))
        })
        .collect()
}

struct CircuitListener {
    id: ListenerId,
    listened_at: Instant,
    reserved_at: Option<Instant>,
}

struct Driver {
    swarm: Swarm<Behaviour>,
    mode: NetworkMode,
    /// `public` with no announce addresses: reserve a circuit on the first
    /// relay identified, so the node is reachable while it is not directly.
    reserve_on_relays: bool,
    published: Arc<RwLock<Published>>,
    events: broadcast::Sender<NetworkEvent>,
    gossip: mpsc::UnboundedSender<GossipEvent>,
    dials: HashMap<ConnectionId, oneshot::Sender<Result<PeerId, String>>>,
    fetches: HashMap<beetswap::QueryId, (Instant, BlockReply)>,
    /// A relayed node's relay and the circuit address it listens on.
    relay_circuit: Option<(PeerId, Multiaddr)>,
    circuit_listener: Option<CircuitListener>,
    /// A public node's reservation: its listener and the relay.
    public_reservation: Option<(ListenerId, PeerId)>,
    /// Whether the DHT has run its first bootstrap; later ones are kad's
    /// own periodic and new-peer bootstraps.
    kad_bootstrapped: bool,
    address_changes: watch::Sender<u64>,
}

impl Driver {
    async fn run(&mut self, mut commands: mpsc::UnboundedReceiver<Command>) {
        let mut keeper = tokio::time::interval(RESERVATION_CHECK);
        keeper.tick().await;
        let mut sweep = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                event = self.swarm.select_next_some() => self.on_swarm_event(event),
                command = commands.recv() => match command {
                    Some(Command::Dial { address, reply }) => self.dial(address, reply),
                    Some(Command::FetchBlock { cid, deadline, reply }) => {
                        let query = self.swarm.behaviour_mut().bitswap.get(&cid);
                        self.fetches.insert(query, (deadline, reply));
                    }
                    Some(Command::Subscribe { topic }) => {
                        if let Err(error) = self.swarm.behaviour_mut().gossipsub.subscribe(&gossipsub::IdentTopic::new(topic)) {
                            tracing::warn!(%error, "gossipsub subscribe refused");
                        }
                    }
                    Some(Command::Unsubscribe { topic }) => {
                        self.swarm.behaviour_mut().gossipsub.unsubscribe(&gossipsub::IdentTopic::new(topic));
                    }
                    Some(Command::Publish { topic, data }) => {
                        match self.swarm.behaviour_mut().gossipsub.publish(gossipsub::IdentTopic::new(topic.clone()), data) {
                            Ok(_) | Err(gossipsub::PublishError::NoPeersSubscribedToTopic) => {}
                            Err(error) => tracing::debug!(%topic, %error, "gossipsub publish failed"),
                        }
                    }
                    Some(Command::Shutdown) | None => break,
                },
                _ = keeper.tick() => self.keep_relay_reservation(),
                _ = sweep.tick() => self.expire_fetches(),
            }
        }
        self.drain().await;
    }

    fn dial(&mut self, address: Multiaddr, reply: oneshot::Sender<Result<PeerId, String>>) {
        let options = match last_peer_id(&address) {
            Some(peer_id) => DialOpts::peer_id(peer_id).addresses(vec![address]).build(),
            None => DialOpts::unknown_peer_id().address(address).build(),
        };
        let connection = options.connection_id();
        match self.swarm.dial(options) {
            Ok(()) => {
                self.dials.insert(connection, reply);
            }
            Err(error) => {
                let _ = reply.send(Err(error.to_string()));
            }
        }
    }

    fn expire_fetches(&mut self) {
        let now = Instant::now();
        let expired: Vec<beetswap::QueryId> = self
            .fetches
            .iter()
            .filter(|(_, (deadline, reply))| *deadline <= now || reply.is_closed())
            .map(|(query, _)| *query)
            .collect();
        for query in expired {
            self.swarm.behaviour_mut().bitswap.cancel(query);
            if let Some((_, reply)) = self.fetches.remove(&query) {
                let _ = reply.send(None);
            }
        }
    }

    /// Stop listening, close every connection, and keep polling until they
    /// have closed or [`SHUTDOWN_DRAIN`] has passed.
    async fn drain(&mut self) {
        let listeners: Vec<ListenerId> = self
            .circuit_listener
            .take()
            .map(|listener| listener.id)
            .into_iter()
            .collect();
        for id in listeners {
            self.swarm.remove_listener(id);
        }
        let connected: Vec<PeerId> = self.swarm.connected_peers().copied().collect();
        for peer_id in connected {
            let _ = self.swarm.disconnect_peer_id(peer_id);
        }
        let deadline = tokio::time::Instant::now() + SHUTDOWN_DRAIN;
        while self.swarm.connected_peers().next().is_some() {
            match tokio::time::timeout_at(deadline, self.swarm.select_next_some()).await {
                Ok(event) => self.on_swarm_event(event),
                Err(_) => break,
            }
        }
    }

    fn publish(&self, change: impl FnOnce(&mut Published)) {
        change(&mut self.published.write().unwrap_or_else(|poisoned| poisoned.into_inner()));
    }

    /// Publish a change to the node's addresses and tell the watchers.
    fn publish_addresses(&self, change: impl FnOnce(&mut Published)) {
        self.publish(change);
        self.address_changes.send_modify(|version| *version += 1);
    }

    fn on_swarm_event(&mut self, event: SwarmEvent<BehaviourEvent>) {
        match event {
            SwarmEvent::NewListenAddr { address, listener_id } => {
                if self.reserve_on_relays && !is_circuit(&address) {
                    // The relay server's reservations carry this node's
                    // external addresses; a public node's are its listens.
                    self.swarm.add_external_address(address.clone());
                }
                tracing::info!(%address, ?listener_id, "listening");
                self.publish_addresses(|published| {
                    if !published.listen.contains(&address) {
                        published.listen.push(address);
                    }
                });
            }
            SwarmEvent::ExpiredListenAddr { address, .. } => {
                if self.reserve_on_relays {
                    self.swarm.remove_external_address(&address);
                }
                self.publish_addresses(|published| published.listen.retain(|known| *known != address));
            }
            SwarmEvent::ListenerClosed {
                listener_id, reason, ..
            } => {
                if let Err(error) = reason {
                    tracing::warn!(?listener_id, %error, "listener closed");
                }
                if self.circuit_listener.as_ref().map(|listener| listener.id) == Some(listener_id) {
                    self.circuit_listener = None;
                }
                if self.public_reservation.map(|(id, _)| id) == Some(listener_id) {
                    self.public_reservation = None;
                }
            }
            SwarmEvent::ExternalAddrConfirmed { address } => {
                if self.mode == NetworkMode::Relayed && is_circuit(&address) {
                    // A peer adds a DHT server with the addresses identify
                    // shows it first, so a relayed node serves only once its
                    // circuit address exists, or it stays unfindable.
                    if let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() {
                        kad.set_mode(Some(kad::Mode::Server));
                    }
                }
                self.publish_addresses(|published| {
                    if !published.external.contains(&address) {
                        published.external.push(address);
                    }
                });
            }
            SwarmEvent::ExternalAddrExpired { address } => {
                self.publish_addresses(|published| published.external.retain(|known| *known != address));
            }
            SwarmEvent::ConnectionEstablished {
                peer_id,
                connection_id,
                endpoint,
                ..
            } => {
                let address = remote_address(&endpoint);
                let opened = now_ms();
                self.publish(|published| {
                    published
                        .connections
                        .entry(peer_id)
                        .or_default()
                        .insert(connection_id, (address.clone(), opened));
                });
                if let Some(reply) = self.dials.remove(&connection_id) {
                    let _ = reply.send(Ok(peer_id));
                }
                let _ = self.events.send(NetworkEvent::ConnectionOpened { peer_id, address });
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                connection_id,
                num_established,
                ..
            } => {
                let mut left = Vec::new();
                self.publish(|published| {
                    if let Some(connections) = published.connections.get_mut(&peer_id) {
                        connections.remove(&connection_id);
                        if connections.is_empty() {
                            published.connections.remove(&peer_id);
                        }
                    }
                    if num_established == 0 {
                        for (topic, peers) in &mut published.topics {
                            if peers.remove(&peer_id) {
                                left.push(topic.clone());
                            }
                        }
                    }
                });
                for topic in left {
                    let _ = self.gossip.send(GossipEvent::Left { topic, peer_id });
                }
                let _ = self.events.send(NetworkEvent::ConnectionClosed {
                    peer_id,
                    remaining: num_established,
                });
            }
            SwarmEvent::OutgoingConnectionError {
                connection_id, error, ..
            } => {
                tracing::debug!(%error, "dial failed");
                if let Some(reply) = self.dials.remove(&connection_id) {
                    let _ = reply.send(Err(error.to_string()));
                }
            }
            SwarmEvent::Behaviour(event) => self.on_behaviour_event(event),
            _ => {}
        }
    }

    fn on_behaviour_event(&mut self, event: BehaviourEvent) {
        match event {
            BehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                connection_id,
            }) => {
                if self.reserve_on_relays
                    && self.public_reservation.is_none()
                    && info.protocols.contains(&relay::HOP_PROTOCOL_NAME)
                {
                    self.reserve_on(peer_id, connection_id, &info.listen_addrs);
                }
                if info.protocols.contains(&kad::PROTOCOL_NAME) {
                    self.learn_dht_peer(peer_id, &info.listen_addrs);
                }
                let _ = self.events.send(NetworkEvent::Identified {
                    peer_id,
                    agent_version: info.agent_version,
                });
            }
            BehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted {
                relay_peer_id,
                renewal,
                ..
            }) => {
                tracing::info!(%relay_peer_id, renewal, "relay reservation accepted");
                if let (Some((relay, _)), Some(listener)) = (&self.relay_circuit, self.circuit_listener.as_mut()) {
                    if *relay == relay_peer_id && !renewal {
                        listener.reserved_at = Some(Instant::now());
                    }
                }
            }
            BehaviourEvent::Gossipsub(gossipsub::Event::Message { message, .. }) => {
                let local = *self.swarm.local_peer_id();
                if let Some(from) = message.source.filter(|source| *source != local) {
                    let _ = self.gossip.send(GossipEvent::Message {
                        topic: message.topic.into_string(),
                        from,
                        data: message.data,
                    });
                }
            }
            BehaviourEvent::Gossipsub(gossipsub::Event::Subscribed { peer_id, topic, .. }) => {
                let topic = topic.into_string();
                let mut joined = false;
                self.publish(|published| joined = published.topics.entry(topic.clone()).or_default().insert(peer_id));
                if joined {
                    let _ = self.gossip.send(GossipEvent::Joined { topic, peer_id });
                }
            }
            BehaviourEvent::Gossipsub(gossipsub::Event::Unsubscribed { peer_id, topic }) => {
                let topic = topic.into_string();
                let mut left = false;
                self.publish(|published| {
                    left = published
                        .topics
                        .get_mut(&topic)
                        .is_some_and(|peers| peers.remove(&peer_id));
                });
                if left {
                    let _ = self.gossip.send(GossipEvent::Left { topic, peer_id });
                }
            }
            BehaviourEvent::Kad(kad::Event::RoutingUpdated { peer, addresses, .. }) => {
                self.dial_discovered(peer, addresses.into_vec());
            }
            BehaviourEvent::Kad(kad::Event::OutboundQueryProgressed {
                result: kad::QueryResult::GetClosestPeers(Ok(found)),
                ..
            }) => {
                for info in found.peers {
                    self.dial_discovered(info.peer_id, info.addrs);
                }
            }
            BehaviourEvent::Autonat(autonat::Event::StatusChanged { old, new }) => {
                if let autonat::NatStatus::Public(address) = old {
                    self.unverify(&address);
                }
                if let autonat::NatStatus::Public(address) = new {
                    self.verify(address);
                }
            }
            BehaviourEvent::Upnp(upnp::Event::NewExternalAddr { external_addr, .. }) => self.verify(external_addr),
            BehaviourEvent::Upnp(upnp::Event::ExpiredExternalAddr { external_addr, .. }) => {
                self.unverify(&external_addr);
            }
            BehaviourEvent::Mdns(mdns::Event::Discovered(found)) => {
                let mut by_peer: HashMap<PeerId, Vec<Multiaddr>> = HashMap::new();
                for (peer_id, address) in found {
                    by_peer.entry(peer_id).or_default().push(address);
                }
                for (peer_id, addresses) in by_peer {
                    self.dial_discovered(peer_id, addresses);
                }
            }
            BehaviourEvent::Bitswap(beetswap::Event::GetQueryResponse { query_id, data }) => {
                if let Some((_, reply)) = self.fetches.remove(&query_id) {
                    let _ = reply.send(Some(data));
                }
            }
            BehaviourEvent::Bitswap(beetswap::Event::GetQueryError { query_id, error }) => {
                tracing::debug!(%error, "bitswap fetch failed");
                if let Some((_, reply)) = self.fetches.remove(&query_id) {
                    let _ = reply.send(None);
                }
            }
            _ => {}
        }
    }

    /// An identified peer serving the DHT: into the routing table at the
    /// addresses it listens on, and the first one starts the bootstrap that
    /// asks it for this node's neighbours.
    fn learn_dht_peer(&mut self, peer_id: PeerId, listen_addrs: &[Multiaddr]) {
        let masked = self.mode == NetworkMode::Masked;
        let Some(kad) = self.swarm.behaviour_mut().kad.as_mut() else {
            return;
        };
        for address in listen_addrs.iter().filter(|address| !(masked && is_private(address))) {
            kad.add_address(&peer_id, address.clone());
        }
        if !self.kad_bootstrapped && kad.bootstrap().is_ok() {
            self.kad_bootstrapped = true;
        }
    }

    fn verify(&self, address: Multiaddr) {
        self.publish_addresses(|published| {
            if !published.verified.contains(&address) {
                published.verified.push(address);
            }
        });
    }

    fn unverify(&self, address: &Multiaddr) {
        self.publish_addresses(|published| published.verified.retain(|known| known != address));
    }

    /// Dial a discovered peer that is neither this node nor connected.
    fn dial_discovered(&mut self, peer_id: PeerId, addresses: Vec<Multiaddr>) {
        if peer_id == *self.swarm.local_peer_id() || self.swarm.is_connected(&peer_id) {
            return;
        }
        let options = DialOpts::peer_id(peer_id)
            .condition(PeerCondition::DisconnectedAndNotDialing)
            .addresses(addresses)
            .build();
        if let Err(error) = self.swarm.dial(options) {
            tracing::debug!(%peer_id, %error, "discovered peer not dialed");
        }
    }

    /// A public node's reservation on a relay it identified: through the
    /// address it dialed the relay on, else the relay's first direct listen
    /// address.
    fn reserve_on(&mut self, relay: PeerId, connection: ConnectionId, listen_addrs: &[Multiaddr]) {
        let dialed = self
            .published
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .connections
            .get(&relay)
            .and_then(|connections| connections.get(&connection))
            .map(|(address, _)| address.clone())
            .filter(|address| !is_circuit(address) && address.iter().any(|part| matches!(part, Protocol::Tcp(_))));
        let Some(address) = dialed.or_else(|| listen_addrs.iter().find(|address| !is_circuit(address)).cloned()) else {
            return;
        };
        let circuit = with_peer_id(address, relay).with(Protocol::P2pCircuit);
        match self.swarm.listen_on(circuit.clone()) {
            Ok(id) => self.public_reservation = Some((id, relay)),
            Err(error) => tracing::debug!(%circuit, %error, "relay reservation refused"),
        }
    }

    /// A relayed node's reservation keeper: listen on the relay's circuit
    /// when not listening, listen again when no circuit address appeared
    /// within a check, and take a fresh reservation every
    /// [`RESERVATION_REFRESH`].
    fn keep_relay_reservation(&mut self) {
        let Some((_, circuit)) = self.relay_circuit.clone() else {
            return;
        };
        let holds_circuit = self
            .published
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .external
            .iter()
            .any(is_circuit);
        let relisten = match &self.circuit_listener {
            None => true,
            Some(listener) => {
                let unreserved = !holds_circuit && listener.listened_at.elapsed() >= RESERVATION_CHECK;
                let overdue = listener
                    .reserved_at
                    .is_some_and(|reserved_at| reserved_at.elapsed() >= RESERVATION_REFRESH);
                unreserved || overdue
            }
        };
        if !relisten {
            return;
        }
        if let Some(listener) = self.circuit_listener.take() {
            self.swarm.remove_listener(listener.id);
        }
        match self.swarm.listen_on(circuit.clone()) {
            Ok(id) => {
                self.circuit_listener = Some(CircuitListener {
                    id,
                    listened_at: Instant::now(),
                    reserved_at: None,
                })
            }
            // The relay is unreachable for now; the next check retries.
            Err(error) => tracing::warn!(%circuit, %error, "relay listen failed"),
        }
    }
}

/// The remote address of a connection: the address dialed, or the one it
/// came from; a relayed inbound connection as the circuit through the relay.
fn remote_address(endpoint: &ConnectedPoint) -> Multiaddr {
    match endpoint {
        ConnectedPoint::Dialer { address, .. } => address.clone(),
        ConnectedPoint::Listener {
            local_addr,
            send_back_addr,
        } => match send_back_addr.iter().next() {
            Some(Protocol::P2p(_)) if is_circuit(local_addr) => send_back_addr
                .iter()
                .fold(local_addr.clone(), |address, part| address.with(part)),
            _ => send_back_addr.clone(),
        },
    }
}
