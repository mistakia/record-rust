//! The §5.2.1 mainline rendezvous on a local mainline testnet: the info hash
//! is the one §5.2.1 states; a node with a verified public address announces
//! its port, and a second node finds that address and dials it; a node with
//! no verified public port only looks up, so the DHT never holds its port.

mod common;

use std::collections::BTreeSet;
use std::net::{Ipv4Addr, SocketAddrV4, TcpListener};
use std::path::PathBuf;
use std::time::Duration;

use common::network::{eventually, loopback_config, start_node};
use futures::StreamExt;
use mainline::{Id, Testnet};
use record_node::config::{MainlineRendezvous, NetworkConfig};
use record_node::net::rendezvous::info_hash;

fn record_docs_dir() -> PathBuf {
    std::env::var("RECORD_DOCS_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../record-docs"))
}

/// The hex info hash §5.2.1 states: the 40-hex-digit word in its info-hash
/// bullet.
fn spec_info_hash() -> String {
    let path = record_docs_dir().join("spec/5-network-protocol.md");
    let text = std::fs::read_to_string(&path).unwrap_or_else(|error| panic!("read {}: {error}", path.display()));
    let section = text
        .split("\n### ")
        .find(|section| section.starts_with("5.2.1 "))
        .expect("spec chapter 5 has a §5.2.1");
    let bullet = section
        .split("\n- ")
        .find(|bullet| bullet.starts_with("**Info hash.**"))
        .expect("§5.2.1 has an info-hash bullet");
    bullet
        .split(|c: char| !c.is_ascii_hexdigit())
        .find(|word| word.len() == 40)
        .expect("the bullet names a 40-digit hex hash")
        .to_owned()
}

#[test]
fn the_info_hash_is_the_one_spec_5_2_1_states() {
    assert_eq!(hex::encode(info_hash()), spec_info_hash());
}

fn free_port() -> u16 {
    TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// The addresses the testnet holds under the rendezvous info hash.
async fn announced(testnet: &Testnet) -> BTreeSet<SocketAddrV4> {
    let dht = testnet.nodes[0].clone().as_async();
    let mut found = BTreeSet::new();
    let mut stream = dht.get_peers(Id::from(info_hash()));
    while let Some(batch) = stream.next().await {
        found.extend(batch);
    }
    found
}

fn rendezvous_config(testnet: &Testnet) -> NetworkConfig {
    NetworkConfig {
        mainline_rendezvous: Some(MainlineRendezvous {
            dht_bootstrap: Some(testnet.bootstrap.clone()),
            port: 0,
            lookup_interval_ms: 60_000,
            // The testnet stores the announcer's loopback source address.
            dial_private: true,
        }),
        ..loopback_config()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_verified_node_announces_and_a_second_finds_and_dials_it() {
    let testnet = tokio::task::spawn_blocking(|| Testnet::builder(10).build().unwrap())
        .await
        .unwrap();

    // The announcer's verified address is the configured public one; the
    // DHT records the announce's source IP, loopback here, with its port.
    let port = free_port();
    let announcer = start_node(&NetworkConfig {
        listen: vec![format!("/ip4/127.0.0.1/tcp/{port}")],
        announce_addresses: vec![format!("/ip4/1.2.3.4/tcp/{port}")],
        ..rendezvous_config(&testnet)
    });
    let rendezvous = announcer.network.rendezvous().expect("the rendezvous runs");
    eventually("the announcer announcing its port", || {
        (rendezvous.announced_port() == Some(port)).then_some(())
    })
    .await;
    let entry = SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    let mut held = BTreeSet::new();
    for _ in 0..100 {
        held = announced(&testnet).await;
        if held.contains(&entry) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(held.contains(&entry), "the DHT holds {held:?}, not {entry}");

    // The seeker has no verified public address: it looks up, dials what
    // it finds, and announces nothing.
    let seeker = start_node(&rendezvous_config(&testnet));
    let announcer_id = announcer.network.peer_id();
    eventually("the seeker connecting to the announcer", || {
        seeker
            .network
            .peers()
            .iter()
            .any(|peer| peer.peer_id == announcer_id)
            .then_some(())
    })
    .await;
    let seeker_rendezvous = seeker.network.rendezvous().expect("the rendezvous runs");
    assert_eq!(seeker_rendezvous.announced_port(), None);
    assert_eq!(seeker_rendezvous.count_addresses().await, 1);
    let held = announced(&testnet).await;
    assert_eq!(held, BTreeSet::from([entry]), "only the announcer's port is held");

    seeker.network.shutdown().await;
    announcer.network.shutdown().await;
}
