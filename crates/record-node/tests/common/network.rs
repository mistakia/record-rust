//! Shared by the network tests: a loopback network config and a started
//! swarm over a temporary block store.

use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::identity::Keypair;
use libp2p::Multiaddr;
use record_node::config::{NetworkConfig, NetworkMode};
use record_node::net::NetworkHandle;
use record_node::store::Blockstore;
use tempfile::TempDir;

/// Public mode on 127.0.0.1 with every discovery service off, as the
/// conformance harness's loopback network.
pub fn loopback_config() -> NetworkConfig {
    NetworkConfig {
        mode: NetworkMode::Public,
        listen: vec!["/ip4/127.0.0.1/tcp/0".to_owned()],
        announce_addresses: Vec::new(),
        bootstrap: Vec::new(),
        mdns: false,
        dht: false,
        upnp: false,
        mainline_rendezvous: None,
        relay_server: None,
        relay_address: None,
        tor_socks_address: None,
        peer_allowlist: None,
    }
}

pub struct TestNode {
    pub network: NetworkHandle,
    pub blocks: Arc<Blockstore>,
    _dir: TempDir,
}

pub fn start_node(config: &NetworkConfig) -> TestNode {
    let dir = TempDir::new().unwrap();
    let blocks = Arc::new(Blockstore::open(dir.path().join("blocks")).unwrap());
    let network = record_node::net::start(config, Keypair::generate_ed25519(), Arc::clone(&blocks)).unwrap();
    TestNode {
        network,
        blocks,
        _dir: dir,
    }
}

pub async fn eventually<T>(what: &str, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(
            started.elapsed() < Duration::from_secs(15),
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// The node's first advertised TCP address, which ends in its `/p2p` id.
pub async fn dial_address(node: &TestNode) -> Multiaddr {
    eventually("a listen address", || node.network.addresses().into_iter().next()).await
}
