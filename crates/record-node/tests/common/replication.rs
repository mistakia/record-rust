//! A replicating node for the replication tests: a peer on a data
//! directory with the loopback network and the replication engine, as the
//! node runs them.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use libp2p::Multiaddr;
use record_node::config::{NetworkConfig, PeerConfig};
use record_node::net::NetworkHandle;
use record_node::peer::Peer;
use record_node::replication::Replication;
use tempfile::TempDir;

use super::network::loopback_config;

pub fn peer_config(data_dir: PathBuf, network: NetworkConfig) -> PeerConfig {
    PeerConfig {
        data_dir,
        index_dir: None,
        ffmpeg_path: "ffmpeg".into(),
        fpcalc_path: "fpcalc".into(),
        ytdlp_path: None,
        allow_toolchain_mismatch: false,
        ingest_prepare_concurrency: 8,
        traversal_concurrency: 4,
        traversal_timeout_ms: 30_000,
        audio_fetch_timeout_ms: 30_000,
        audio_cache_max_bytes: 512 * 1024 * 1024,
        blob_fetch_timeout_ms: 600_000,
        heads_interval_ms: 1000,
        announce_interval_ms: 5000,
        announce: true,
        network: Some(network),
        census: false,
    }
}

pub struct ReplicaNode {
    pub peer: Arc<Peer>,
    pub network: Arc<NetworkHandle>,
    pub replication: Arc<Replication>,
    _dir: Option<TempDir>,
}

impl ReplicaNode {
    /// A node on `data_dir`, or on a fresh temporary directory.
    pub fn start(data_dir: Option<(TempDir, PathBuf)>, network: NetworkConfig) -> Self {
        Self::start_with(data_dir, network, |_| {})
    }

    /// A node whose peer config `adjust` changes first.
    pub fn start_with(
        data_dir: Option<(TempDir, PathBuf)>,
        network: NetworkConfig,
        adjust: impl FnOnce(&mut PeerConfig),
    ) -> Self {
        let (dir, path) = match data_dir {
            Some((dir, path)) => (dir, path),
            None => {
                let dir = TempDir::new().unwrap();
                let path = dir.path().join("data");
                (dir, path)
            }
        };
        let mut config = peer_config(path, network.clone());
        adjust(&mut config);
        let peer = Arc::new(Peer::open(config).unwrap());
        let keypair = peer.peer_keypair().unwrap();
        let blocks = Arc::new(record_node::store::Blockstore::open(peer.blocks_dir()).unwrap());
        let network = Arc::new(record_node::net::start(&network, keypair, blocks).unwrap());
        peer.attach_network(Arc::clone(&network));
        let replication = Replication::start(Arc::clone(&peer), Arc::clone(&network));
        peer.attach_replication(Arc::clone(&replication));
        Self {
            peer,
            network,
            replication,
            _dir: Some(dir),
        }
    }

    /// A node bootstrapped from `other`.
    pub async fn start_reader_of(other: &ReplicaNode) -> Self {
        let address = other.dial_address().await;
        Self::start(
            None,
            NetworkConfig {
                bootstrap: vec![address.to_string()],
                ..loopback_config()
            },
        )
    }

    pub async fn dial_address(&self) -> Multiaddr {
        wait_for("a listen address", Duration::from_secs(15), || {
            self.network.addresses().into_iter().next()
        })
        .await
    }

    pub async fn stop(self) {
        self.stop_keeping_data().await;
    }

    /// Stop, handing back the data directory for a restart.
    pub async fn stop_keeping_data(self) -> Option<(TempDir, PathBuf)> {
        self.replication.stop().await;
        self.network.shutdown().await;
        let path = self.peer.config().data_dir.clone();
        drop(self.replication);
        drop(self.network);
        drop(self.peer);
        self._dir.map(|dir| (dir, path))
    }

    /// The heads a library holds on this node, sorted.
    pub fn heads(&self, address: &str) -> Vec<String> {
        let mut heads: Vec<String> = self
            .peer
            .get_library(address)
            .unwrap()
            .map(|library| {
                library["heads"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|head| head.as_str().unwrap().to_owned())
                    .collect()
            })
            .unwrap_or_default();
        heads.sort();
        heads
    }

    /// The own recordstore a new identity starts with.
    pub fn own_library(&self) -> String {
        self.peer.identity().unwrap()["own_library_address"]
            .as_str()
            .unwrap()
            .to_owned()
    }
}

pub async fn wait_for<T>(what: &str, bound: Duration, mut check: impl FnMut() -> Option<T>) -> T {
    let started = Instant::now();
    loop {
        if let Some(value) = check() {
            return value;
        }
        assert!(
            started.elapsed() < bound,
            "timed out after {bound:?} waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

/// Wait until `reader` holds exactly `writer`'s heads of a library.
pub async fn wait_for_heads(reader: &ReplicaNode, writer: &ReplicaNode, address: &str, what: &str) {
    let heads = writer.heads(address);
    assert!(!heads.is_empty(), "the writer holds no heads for {address}");
    wait_for(what, Duration::from_secs(30), || {
        (reader.heads(address) == heads).then_some(())
    })
    .await;
}
