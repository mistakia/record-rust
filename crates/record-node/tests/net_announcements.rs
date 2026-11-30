//! Announcement on join (§5.3.3) between two Rust nodes, 50 fresh pairings
//! with no rejoin: the writer announces when it sees the reader's `RECORD`
//! subscription, rust-gossipsub queues that publish to the reader it has
//! just seen subscribe, so every pairing lists the writer's own library in
//! the reader's peers within 5 s of the reader starting. The suite's
//! one-rejoin helper exists for record-node's dropped first announcement;
//! this checks the Rust node never needs it.

mod common;

use std::time::{Duration, Instant};

use common::network::loopback_config;
use common::replication::{wait_for, ReplicaNode};

const PAIRINGS: usize = 50;
const BOUND: Duration = Duration::from_secs(5);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_pairing_sees_the_announcement_within_five_seconds() {
    let mut slowest = Duration::ZERO;
    for pairing in 0..PAIRINGS {
        let writer = ReplicaNode::start(None, loopback_config());
        let own = writer.own_library();
        let writer_id = writer.network.peer_id().to_string();
        let started = Instant::now();
        let reader = ReplicaNode::start_reader_of(&writer).await;
        wait_for(
            &format!("pairing {pairing}: the writer's own library in the reader's peers"),
            BOUND,
            || {
                let peers = reader.peer.peers();
                peers
                    .as_array()?
                    .iter()
                    .find(|peer| peer["peer_id"] == writer_id.as_str())
                    .filter(|peer| {
                        peer["library_addresses"]
                            .as_array()
                            .is_some_and(|addresses| addresses.iter().any(|address| address == own.as_str()))
                    })
                    .map(|_| ())
            },
        )
        .await;
        slowest = slowest.max(started.elapsed());
        reader.stop().await;
        writer.stop().await;
    }
    eprintln!("{PAIRINGS} pairings, slowest announcement {slowest:?}");
}
