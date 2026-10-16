//! A single-task driver around the swarm: each async method polls the swarm
//! until its condition holds or its deadline passes, buffering the events
//! other methods consume.

use crate::{gossip, transport};
use anyhow::{anyhow, bail, Context, Result};
use beetswap::QueryId;
use blockstore::InMemoryBlockstore;
use futures::StreamExt;
use libp2p::gossipsub::{self, IdentTopic, TopicHash};
use libp2p::identity::Keypair;
use libp2p::swarm::{NetworkBehaviour, SwarmEvent};
use libp2p::{identify, ping, relay, Multiaddr, PeerId, Swarm};
use record_core::Cid;
use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;
use tokio::time::{sleep_until, Instant};

/// Largest multihash a block CID carries: sha3-512 is 64 bytes.
pub const MAX_MULTIHASH_BYTES: usize = 64;
pub const AGENT_VERSION: &str = concat!("record-rust/", env!("CARGO_PKG_VERSION"));

#[derive(NetworkBehaviour)]
pub struct RecordBehaviour {
    pub relay_client: relay::client::Behaviour,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub gossipsub: gossipsub::Behaviour,
    pub bitswap: beetswap::Behaviour<MAX_MULTIHASH_BYTES, InMemoryBlockstore<MAX_MULTIHASH_BYTES>>,
}

#[derive(Clone, Debug)]
pub struct GossipMessage {
    pub propagation_source: PeerId,
    pub source: Option<PeerId>,
    pub sequence_number: Option<u64>,
    pub topic: TopicHash,
    pub data: Vec<u8>,
    pub message_id: Vec<u8>,
}

pub struct Session {
    swarm: Swarm<RecordBehaviour>,
    connected: HashSet<PeerId>,
    identified: HashMap<PeerId, identify::Info>,
    topic_peers: HashSet<(TopicHash, PeerId)>,
    messages: VecDeque<GossipMessage>,
    block_results: HashMap<QueryId, Result<Vec<u8>, String>>,
}

impl Session {
    pub fn new(keypair: &Keypair) -> Result<Self> {
        let peer_id = keypair.public().to_peer_id();
        let (relay_transport, relay_client) = relay::client::new(peer_id);
        let transport = transport::build_transport(keypair, relay_transport)?;
        let blockstore = Arc::new(InMemoryBlockstore::<MAX_MULTIHASH_BYTES>::new());
        let behaviour = RecordBehaviour {
            relay_client,
            identify: identify::Behaviour::new(
                identify::Config::new("/ipfs/id/1.0.0".to_owned(), keypair.public())
                    .with_agent_version(AGENT_VERSION.to_owned()),
            ),
            ping: ping::Behaviour::default(),
            gossipsub: gossip::build_gossipsub(keypair)?,
            bitswap: beetswap::Behaviour::new(blockstore),
        };
        let config = libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(120));
        Ok(Self {
            swarm: Swarm::new(transport, behaviour, peer_id, config),
            connected: HashSet::new(),
            identified: HashMap::new(),
            topic_peers: HashSet::new(),
            messages: VecDeque::new(),
            block_results: HashMap::new(),
        })
    }

    pub fn local_peer_id(&self) -> PeerId {
        *self.swarm.local_peer_id()
    }

    /// Dial `address` (ending in /p2p/<peer id>) and wait until the peer is
    /// connected and has answered identify.
    pub async fn connect(&mut self, address: &Multiaddr, timeout: Duration) -> Result<PeerId> {
        let peer = peer_id_of(address)?;
        self.swarm
            .dial(address.clone())
            .with_context(|| format!("dial {address}"))?;
        self.drive_until(timeout, |session| {
            session.identified.contains_key(&peer).then_some(())
        })
        .await
        .with_context(|| format!("connect and identify {peer}"))?;
        Ok(peer)
    }

    pub fn identify_info(&self, peer: &PeerId) -> Option<&identify::Info> {
        self.identified.get(peer)
    }

    /// Join a topic `peer` already holds. Wait for the peer's own
    /// subscription first: it arrives over the peer's outbound gossipsub
    /// stream, so once it is here the peer can deliver to us. record-node
    /// answers a join with its heads at once, and js gossipsub drops that
    /// message when the join beats its outbound stream.
    pub async fn join_peer_topic(
        &mut self,
        topic: &str,
        peer: &PeerId,
        timeout: Duration,
    ) -> Result<TopicHash> {
        let hash = IdentTopic::new(topic).hash();
        self.wait_for_topic_peer(&hash, peer, timeout)
            .await
            .with_context(|| format!("{peer} holds topic {topic}"))?;
        self.subscribe(topic)
    }

    pub fn subscribe(&mut self, topic: &str) -> Result<TopicHash> {
        let topic = IdentTopic::new(topic);
        self.swarm.behaviour_mut().gossipsub.subscribe(&topic)?;
        Ok(topic.hash())
    }

    /// Wait until `peer` is known to be subscribed to `topic`.
    pub async fn wait_for_topic_peer(
        &mut self,
        topic: &TopicHash,
        peer: &PeerId,
        timeout: Duration,
    ) -> Result<()> {
        let key = (topic.clone(), *peer);
        self.drive_until(timeout, |session| {
            session.topic_peers.contains(&key).then_some(())
        })
        .await
    }

    /// The next message on `topic`, waiting up to `timeout`.
    pub async fn next_message(
        &mut self,
        topic: &TopicHash,
        timeout: Duration,
    ) -> Result<GossipMessage> {
        self.drive_until(timeout, |session| {
            let index = session
                .messages
                .iter()
                .position(|message| &message.topic == topic)?;
            session.messages.remove(index)
        })
        .await
    }

    /// Publish once a peer on the topic can take the message.
    pub async fn publish(
        &mut self,
        topic: &str,
        data: Vec<u8>,
        timeout: Duration,
    ) -> Result<Vec<u8>> {
        let topic = IdentTopic::new(topic);
        let deadline = Instant::now() + timeout;
        loop {
            match self
                .swarm
                .behaviour_mut()
                .gossipsub
                .publish(topic.clone(), data.clone())
            {
                Ok(message_id) => return Ok(message_id.0),
                Err(gossipsub::PublishError::NoPeersSubscribedToTopic)
                    if Instant::now() < deadline =>
                {
                    self.pump(Duration::from_millis(200)).await;
                }
                Err(error) => bail!("publish on {topic}: {error}"),
            }
        }
    }

    /// Fetch blocks over bitswap. beetswap checks each block against its
    /// CID's multihash before answering.
    pub async fn fetch_blocks(
        &mut self,
        cids: &[Cid],
        timeout: Duration,
    ) -> Result<HashMap<Cid, Vec<u8>>> {
        let queries: Vec<(QueryId, Cid)> = cids
            .iter()
            .map(|cid| (self.swarm.behaviour_mut().bitswap.get(cid), *cid))
            .collect();
        let result = self
            .drive_until(timeout, |session| {
                queries
                    .iter()
                    .all(|(query, _)| session.block_results.contains_key(query))
                    .then_some(())
            })
            .await;
        if result.is_err() {
            for (query, _) in &queries {
                if !self.block_results.contains_key(query) {
                    self.swarm.behaviour_mut().bitswap.cancel(*query);
                }
            }
        }
        let mut blocks = HashMap::new();
        let mut failures = Vec::new();
        for (query, cid) in &queries {
            match self.block_results.remove(query) {
                Some(Ok(bytes)) => {
                    blocks.insert(*cid, bytes);
                }
                Some(Err(error)) => failures.push(format!("{cid}: {error}")),
                None => failures.push(format!("{cid}: timed out")),
            }
        }
        if !failures.is_empty() {
            bail!(
                "{} of {} blocks failed: {}",
                failures.len(),
                queries.len(),
                failures.join("; ")
            );
        }
        Ok(blocks)
    }

    /// Drive the swarm for `duration`, buffering events.
    pub async fn pump(&mut self, duration: Duration) {
        let _ = self.drive_until::<()>(duration, |_| None).await;
    }

    async fn drive_until<T>(
        &mut self,
        timeout: Duration,
        mut check: impl FnMut(&mut Self) -> Option<T>,
    ) -> Result<T> {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(value) = check(self) {
                return Ok(value);
            }
            tokio::select! {
                event = self.swarm.select_next_some() => self.handle_event(event),
                _ = sleep_until(deadline) => return Err(anyhow!("timed out after {timeout:?}")),
            }
        }
    }

    fn handle_event(&mut self, event: SwarmEvent<RecordBehaviourEvent>) {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id, endpoint, ..
            } => {
                tracing::info!(%peer_id, address = %endpoint.get_remote_address(), "connected");
                self.connected.insert(peer_id);
            }
            SwarmEvent::ConnectionClosed {
                peer_id,
                cause,
                num_established,
                ..
            } => {
                tracing::info!(%peer_id, ?cause, "connection closed");
                if num_established == 0 {
                    self.connected.remove(&peer_id);
                }
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                tracing::warn!(?peer_id, %error, "dial failed");
            }
            SwarmEvent::Behaviour(RecordBehaviourEvent::Identify(identify::Event::Received {
                peer_id,
                info,
                ..
            })) => {
                tracing::info!(%peer_id, agent = %info.agent_version, "identified");
                self.identified.insert(peer_id, info);
            }
            SwarmEvent::Behaviour(RecordBehaviourEvent::Gossipsub(event)) => match event {
                gossipsub::Event::Subscribed { peer_id, topic } => {
                    self.topic_peers.insert((topic, peer_id));
                }
                gossipsub::Event::Unsubscribed { peer_id, topic } => {
                    self.topic_peers.remove(&(topic, peer_id));
                }
                gossipsub::Event::Message {
                    propagation_source,
                    message_id,
                    message,
                } => {
                    self.messages.push_back(GossipMessage {
                        propagation_source,
                        source: message.source,
                        sequence_number: message.sequence_number,
                        topic: message.topic,
                        data: message.data,
                        message_id: message_id.0,
                    });
                }
                other => tracing::debug!(?other, "gossipsub"),
            },
            SwarmEvent::Behaviour(RecordBehaviourEvent::Bitswap(event)) => match event {
                beetswap::Event::GetQueryResponse { query_id, data } => {
                    self.block_results.insert(query_id, Ok(data));
                }
                beetswap::Event::GetQueryError { query_id, error } => {
                    self.block_results.insert(query_id, Err(error.to_string()));
                }
            },
            other => tracing::trace!(?other, "swarm"),
        }
    }
}

pub fn peer_id_of(address: &Multiaddr) -> Result<PeerId> {
    address
        .iter()
        .filter_map(|protocol| match protocol {
            libp2p::multiaddr::Protocol::P2p(peer) => Some(peer),
            _ => None,
        })
        .last()
        .ok_or_else(|| anyhow!("{address} has no /p2p/<peer id>"))
}
