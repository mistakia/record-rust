//! The §5.2.1 shared bootstrap service on the BitTorrent mainline DHT, as
//! record-node 908a4fb's `mainline-rendezvous.ts` runs it over bitboot. It
//! looks the rendezvous up at start and every `lookup_interval_ms`, dialing
//! each address found; a private one only with `dial_private`, since anyone
//! can announce under the info hash. It announces only the port of a public
//! IPv4 TCP address the swarm holds as verified, re-checking whenever the
//! node's addresses change and re-announcing on each lookup so the entry
//! never lapses; with none it never announces, since a NATed node with no
//! mapping would publish an address nobody can dial.

use std::collections::BTreeSet;
use std::net::SocketAddrV4;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use futures::StreamExt;
use libp2p::multiaddr::Protocol;
use libp2p::Multiaddr;
use mainline::async_dht::AsyncDht;
use mainline::{Dht, Id};
use sha1::{Digest, Sha1};
use tokio::task::JoinHandle;

use crate::config::MainlineRendezvous;
use crate::net::driver::SwarmView;
use crate::net::gate::is_private;

/// sha1 of this name is the §5.2.1 info hash.
pub const RENDEZVOUS_NAME: &str = "record-network-v2";

/// No port announced.
const NONE: u32 = u32::MAX;

/// The §5.2.1 info hash: the SHA-1 of `record-network-v2`.
pub fn info_hash() -> [u8; 20] {
    Sha1::digest(RENDEZVOUS_NAME.as_bytes()).into()
}

fn rendezvous_id() -> Id {
    Id::from(info_hash())
}

/// The port of the first verified address that is a public IPv4 TCP
/// address: the mainline DHT stores IPv4 announcements, and a circuit
/// address is not dialable directly.
pub fn confirmed_public_port(addresses: &[Multiaddr]) -> Option<u16> {
    addresses.iter().find_map(|address| {
        if is_private(address) {
            return None;
        }
        let mut parts = address.iter();
        let (Some(Protocol::Ip4(_)), Some(Protocol::Tcp(port))) = (parts.next(), parts.next()) else {
            return None;
        };
        parts.all(|part| matches!(part, Protocol::P2p(_))).then_some(port)
    })
}

/// The `host:port` of an IPv4 TCP address.
fn ip4_tcp(address: &Multiaddr) -> Option<SocketAddrV4> {
    let mut parts = address.iter();
    match (parts.next(), parts.next()) {
        (Some(Protocol::Ip4(ip)), Some(Protocol::Tcp(port))) => Some(SocketAddrV4::new(ip, port)),
        _ => None,
    }
}

/// The running rendezvous: one DHT node and the task looking up and
/// announcing on it.
pub struct Rendezvous {
    dht: AsyncDht,
    announced: Arc<AtomicU32>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl Rendezvous {
    /// Join the mainline DHT (the public bootstrap nodes, or `dht_bootstrap`)
    /// on `port` (any with 0) and start looking up and announcing.
    pub fn start(config: &MainlineRendezvous, swarm: SwarmView) -> Result<Self> {
        let mut builder = Dht::builder();
        if config.port != 0 {
            builder.port(config.port);
        }
        if let Some(bootstrap) = &config.dht_bootstrap {
            builder.bootstrap(bootstrap);
        }
        let dht = builder
            .build()
            .map_err(|error| anyhow!("the mainline rendezvous did not start: {error}"))?
            .as_async();
        let announced = Arc::new(AtomicU32::new(NONE));
        let task = tokio::spawn(run(
            dht.clone(),
            Duration::from_millis(config.lookup_interval_ms),
            config.dial_private,
            swarm,
            Arc::clone(&announced),
        ));
        Ok(Self {
            dht,
            announced,
            task: Mutex::new(Some(task)),
        })
    }

    /// The port being announced, or `None` while none is confirmed.
    pub fn announced_port(&self) -> Option<u16> {
        u16::try_from(self.announced.load(Ordering::SeqCst)).ok()
    }

    /// One lookup's distinct addresses, for the census.
    pub async fn count_addresses(&self) -> u64 {
        let mut found = BTreeSet::new();
        let mut stream = self.dht.get_peers(rendezvous_id());
        while let Some(batch) = stream.next().await {
            found.extend(batch);
        }
        found.len() as u64
    }

    pub fn stop(&self) {
        if let Some(task) = self.task.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).take() {
            task.abort();
        }
        self.announced.store(NONE, Ordering::SeqCst);
    }
}

impl Drop for Rendezvous {
    fn drop(&mut self) {
        self.stop();
    }
}

async fn run(dht: AsyncDht, interval: Duration, dial_private: bool, swarm: SwarmView, announced: Arc<AtomicU32>) {
    let mut changes = swarm.address_changes();
    // Joining the DHT takes seconds; the swarm does not wait on it.
    dht.bootstrapped().await;
    let announce = |port: u16| {
        let dht = dht.clone();
        tokio::spawn(async move {
            if let Err(error) = dht.announce_peer(rendezvous_id(), Some(port)).await {
                tracing::debug!(%error, port, "rendezvous announce failed");
            }
        });
    };
    let update_announcement = || {
        let port = confirmed_public_port(&swarm.verified_addresses());
        let port_code = port.map_or(NONE, u32::from);
        if announced.swap(port_code, Ordering::SeqCst) == port_code {
            return;
        }
        tracing::info!(?port, "rendezvous announcing");
        if let Some(port) = port {
            announce(port);
        }
    };
    update_announcement();
    let mut lookups = tokio::time::interval(interval);
    loop {
        tokio::select! {
            _ = lookups.tick() => {
                tokio::spawn(lookup_and_dial(dht.clone(), dial_private, swarm.clone()));
                if let Ok(port) = u16::try_from(announced.load(Ordering::SeqCst)) {
                    announce(port);
                }
            }
            changed = changes.changed() => {
                if changed.is_err() {
                    break;
                }
                update_announcement();
            }
        }
    }
}

/// Look the rendezvous up and dial each address as it arrives, unless it is
/// this node's own, private without `dial_private`, or already connected.
async fn lookup_and_dial(dht: AsyncDht, dial_private: bool, swarm: SwarmView) {
    let mut seen = BTreeSet::new();
    let mut stream = dht.get_peers(rendezvous_id());
    while let Some(batch) = stream.next().await {
        for peer in batch {
            if !seen.insert(peer) {
                continue;
            }
            let own = swarm
                .own_addresses()
                .iter()
                .any(|address| ip4_tcp(address) == Some(peer));
            let connected = swarm
                .connected_addresses()
                .iter()
                .any(|address| ip4_tcp(address) == Some(peer));
            let target = Multiaddr::empty()
                .with(Protocol::Ip4(*peer.ip()))
                .with(Protocol::Tcp(peer.port()));
            if own || connected || (!dial_private && is_private(&target)) {
                continue;
            }
            tracing::debug!(%target, "dialing a rendezvous address");
            swarm.dial(target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_verified_public_ipv4_tcp_port_is_announced() {
        let parse = |text: &str| text.parse::<Multiaddr>().unwrap();
        assert_eq!(confirmed_public_port(&[]), None);
        assert_eq!(confirmed_public_port(&[parse("/ip4/192.168.1.2/tcp/4100")]), None);
        assert_eq!(confirmed_public_port(&[parse("/ip6/2a01:4f8::1/tcp/4100")]), None);
        assert_eq!(
            confirmed_public_port(&[parse(
                "/ip4/1.2.3.4/tcp/4100/p2p/12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5/p2p-circuit"
            )]),
            None
        );
        assert_eq!(
            confirmed_public_port(&[parse("/ip4/10.0.0.1/tcp/1"), parse("/ip4/1.2.3.4/tcp/4100")]),
            Some(4100)
        );
    }
}
