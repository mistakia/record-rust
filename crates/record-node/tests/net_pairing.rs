//! Two nodes on loopback: the second bootstraps from the first, each lists
//! the other as a connected peer, a block one holds reaches the other over
//! bitswap, and both stop within the shutdown drain.

mod common;

use std::time::{Duration, Instant};

use common::network::{dial_address, eventually, loopback_config, start_node};
use multihash_codetable::{Code, MultihashDigest};
use record_core::Cid;
use record_node::config::NetworkConfig;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_loopback_nodes_pair_and_exchange_a_block() {
    let first = start_node(&loopback_config());
    let address = dial_address(&first).await;
    let second = start_node(&NetworkConfig {
        bootstrap: vec![address.to_string()],
        ..loopback_config()
    });
    let first_id = first.network.peer_id();
    let second_id = second.network.peer_id();

    let listed = eventually("the first node in the second's peers", || {
        second.network.peers().into_iter().find(|peer| peer.peer_id == first_id)
    })
    .await;
    assert!(listed.multiaddrs.contains(&address), "{:?}", listed.multiaddrs);
    assert!(listed.connected_at_ms > 0);
    eventually("the second node in the first's peers", || {
        first.network.peers().into_iter().find(|peer| peer.peer_id == second_id)
    })
    .await;

    let bytes = b"a block only the first node holds".to_vec();
    let cid = Cid::new_v1(0x55, Code::Sha2_256.digest(&bytes));
    first.blocks.put_cid(&cid, &bytes).unwrap();
    assert_eq!(
        second.network.fetch_block(cid, Duration::from_secs(10)).await,
        Some(bytes)
    );
    // The fetched block is stored once its bytes verify, just after the answer.
    eventually("the fetched block in the second's store", || {
        second.blocks.get_cid(&cid).unwrap()
    })
    .await;

    let started = Instant::now();
    second.network.shutdown().await;
    first.network.shutdown().await;
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "shutdown took {:?}",
        started.elapsed()
    );
}
