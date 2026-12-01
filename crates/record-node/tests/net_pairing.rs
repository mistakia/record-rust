//! Two nodes on loopback: the second bootstraps from the first, each lists
//! the other as a connected peer, a block one holds reaches the other over
//! bitswap, and both stop within the shutdown drain. A block asked for
//! twice in quick succession reaches both asks.

mod common;

use std::time::{Duration, Instant};

use common::network::{dial_address, eventually, loopback_config, start_node};
use multihash_codetable::{Code, MultihashDigest};
use record_core::Cid;
use record_node::config::NetworkConfig;

/// Blocks the overlapping-asks test fetches, each asked for twice.
const OVERLAPPING_BLOCKS: usize = 200;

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

/// Chain loads and announcement checks ask for the same block moments
/// apart. A second ask that reaches bitswap while the first one's block is
/// landing in the store must still be answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_block_asked_for_again_while_it_lands_still_arrives() {
    let first = start_node(&loopback_config());
    let address = dial_address(&first).await;
    let second = start_node(&NetworkConfig {
        bootstrap: vec![address.to_string()],
        ..loopback_config()
    });
    let first_id = first.network.peer_id();
    eventually("the first node in the second's peers", || {
        second.network.peers().into_iter().find(|peer| peer.peer_id == first_id)
    })
    .await;

    let cids: Vec<Cid> = (0..OVERLAPPING_BLOCKS)
        .map(|index| {
            let bytes = format!("block {index} only the first node holds").into_bytes();
            let cid = Cid::new_v1(0x55, Code::Sha2_256.digest(&bytes));
            first.blocks.put_cid(&cid, &bytes).unwrap();
            cid
        })
        .collect();
    let network = std::sync::Arc::new(second.network);
    let mut asks = tokio::task::JoinSet::new();
    for (index, cid) in cids.into_iter().enumerate() {
        for delay_ms in [0, (index % 8) as u64] {
            let network = std::sync::Arc::clone(&network);
            asks.spawn(async move {
                tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                (cid, network.fetch_block(cid, Duration::from_secs(10)).await.is_some())
            });
        }
    }
    let mut missing = Vec::new();
    while let Some(asked) = asks.join_next().await {
        let (cid, arrived) = asked.unwrap();
        if !arrived {
            missing.push(cid);
        }
    }
    assert!(
        missing.is_empty(),
        "{} asks went unanswered: {missing:?}",
        missing.len()
    );
    network.shutdown().await;
    first.network.shutdown().await;
}
