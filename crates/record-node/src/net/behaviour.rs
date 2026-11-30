//! The node's one `NetworkBehaviour` (§5.5): the peer allowlist gate, the
//! circuit relay v2 client and (optionally) server, identify with push,
//! ping, gossipsub, the content network's DHT, mDNS, the `public` NAT
//! traversal set (AutoNAT, DCUtR, UPnP), and bitswap over the node's block
//! store. Each optional part is a `Toggle` the mode and config decide, as
//! record-node 908a4fb's `create_libp2p_options` does.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use libp2p::identity::Keypair;
use libp2p::swarm::behaviour::toggle::Toggle;
use libp2p::swarm::NetworkBehaviour;
use libp2p::{autonat, dcutr, gossipsub, identify, kad, mdns, ping, relay, upnp, PeerId};

use crate::config::{NetworkConfig, NetworkMode};
use crate::net::blockstore::NetworkBlockstore;
use crate::net::gate::{Gate, PeerGate, ReservationGate};
use crate::net::gossip::build_gossipsub;

/// The longest multihash bitswap handles: sha3-512's.
pub const MAX_MULTIHASH_SIZE: usize = 64;

/// identify's protocol version, js-libp2p's default.
const IDENTIFY_PROTOCOL_VERSION: &str = "ipfs/0.1.0";

/// A relay server limited to `allowed_peer_ids` lifts the per-circuit limits
/// so content flows over the relayed connection (§5.6.3). The duration
/// stays under js's 2^31 ms timer ceiling, past which a js peer would close
/// the circuit at once.
const LIFTED_CIRCUIT_DURATION: Duration = Duration::from_secs(20 * 24 * 60 * 60);

pub type Bitswap = beetswap::Behaviour<MAX_MULTIHASH_SIZE, NetworkBlockstore>;

#[derive(NetworkBehaviour)]
pub struct Behaviour {
    pub gate: PeerGate,
    pub relay_client: relay::client::Behaviour,
    pub relay_server: Toggle<relay::Behaviour>,
    pub identify: identify::Behaviour,
    pub ping: ping::Behaviour,
    pub gossipsub: gossipsub::Behaviour,
    pub kad: Toggle<kad::Behaviour<kad::store::MemoryStore>>,
    pub mdns: Toggle<mdns::tokio::Behaviour>,
    pub autonat: Toggle<autonat::Behaviour>,
    pub dcutr: Toggle<dcutr::Behaviour>,
    pub upnp: Toggle<upnp::tokio::Behaviour>,
    pub bitswap: Bitswap,
}

/// §5.6.4: `record-node/<major>.<minor> (<mode>)`, no runtime or system.
pub fn agent_string(mode: NetworkMode) -> String {
    let version = env!("CARGO_PKG_VERSION");
    let major_minor: Vec<&str> = version.split('.').take(2).collect();
    format!("record-node/{} ({})", major_minor.join("."), mode.as_str())
}

pub struct Parts {
    pub keypair: Keypair,
    pub relay_client: relay::client::Behaviour,
    pub gate: Arc<Gate>,
    pub blockstore: Arc<NetworkBlockstore>,
}

fn relay_server(peer_id: PeerId, gate: &Arc<Gate>) -> relay::Behaviour {
    let mut config = relay::Config::default();
    if gate.limits_reservations() {
        config
            .reservation_rate_limiters
            .push(Box::new(ReservationGate(Arc::clone(gate))));
        config.max_circuit_duration = LIFTED_CIRCUIT_DURATION;
        config.max_circuit_bytes = u64::MAX;
    }
    let mut server = relay::Behaviour::new(peer_id, config);
    // Advertised from the start, as js-libp2p's relay server is; rust-libp2p
    // would wait for a confirmed external address.
    server.set_status(Some(relay::Status::Enable));
    server
}

pub fn build_behaviour(config: &NetworkConfig, parts: Parts) -> Result<Behaviour> {
    let Parts {
        keypair,
        relay_client,
        gate,
        blockstore,
    } = parts;
    let peer_id = keypair.public().to_peer_id();
    let public = config.mode == NetworkMode::Public;
    let identify = identify::Behaviour::new(
        identify::Config::new(IDENTIFY_PROTOCOL_VERSION.to_owned(), keypair.public())
            .with_agent_version(agent_string(config.mode))
            .with_push_listen_addr_updates(true),
    );
    let kad = config.dht.then(|| {
        let mut kad = kad::Behaviour::with_config(
            peer_id,
            kad::store::MemoryStore::new(peer_id),
            kad::Config::new(kad::PROTOCOL_NAME),
        );
        // A relayed node turns server once it holds its circuit address (the driver).
        kad.set_mode(Some(if public { kad::Mode::Server } else { kad::Mode::Client }));
        kad
    });
    let mdns = if public && config.mdns {
        Some(mdns::tokio::Behaviour::new(mdns::Config::default(), peer_id).map_err(|error| anyhow!("mdns: {error}"))?)
    } else {
        None
    };
    Ok(Behaviour {
        gate: PeerGate::new(Arc::clone(&gate)),
        relay_client,
        relay_server: Toggle::from((public && config.relay_server.is_some()).then(|| relay_server(peer_id, &gate))),
        identify,
        ping: ping::Behaviour::default(),
        gossipsub: build_gossipsub(&keypair)?,
        kad: Toggle::from(kad),
        mdns: Toggle::from(mdns),
        autonat: Toggle::from(public.then(|| autonat::Behaviour::new(peer_id, autonat::Config::default()))),
        dcutr: Toggle::from(public.then(|| dcutr::Behaviour::new(peer_id))),
        upnp: Toggle::from((public && config.upnp).then(upnp::tokio::Behaviour::default)),
        bitswap: Bitswap::new(blockstore),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_agent_string_names_major_minor_and_mode() {
        let agent = agent_string(NetworkMode::Masked);
        assert!(agent.starts_with("record-node/"));
        assert!(agent.ends_with(" (masked)"));
        let version = agent.trim_start_matches("record-node/").trim_end_matches(" (masked)");
        assert_eq!(version.split('.').count(), 2);
    }
}
