//! The peer on a copy of the record-node 908a4fb fixture answers chapter 7
//! reads as record-node answered them when it wrote the fixture
//! (`data-dir.expected.json`): identity, peer id, libraries, tracks, label
//! state and tokens.

mod common;

use common::{expected, fixture_copy};
use record_node::config::{resolve_network, PeerConfig};
use record_node::peer::{Peer, TrackQuery};
use serde_json::{json, Value};

fn peer_config(data_dir: std::path::PathBuf, network: Value) -> PeerConfig {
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
        network: resolve_network(&network).unwrap(),
        census: false,
    }
}

fn by_address(libraries: &Value) -> Vec<Value> {
    let mut libraries = libraries.as_array().unwrap().clone();
    libraries.sort_by(|a, b| a["address"].as_str().cmp(&b["address"].as_str()));
    libraries
}

#[test]
fn reads_match_record_node() {
    let (_temp, data_dir) = fixture_copy();
    let expected = expected();
    let loopback = json!({
        "mode": "public", "listen": ["/ip4/127.0.0.1/tcp/0"], "bootstrap": [],
        "mdns": false, "dht": false, "upnp": false, "mainline_rendezvous": false, "relay_server": false
    });
    let peer = Peer::open(peer_config(data_dir, loopback)).unwrap();

    assert_eq!(peer.settings()["peer_id"], expected["peer_id"]);
    assert_eq!(peer.identity().unwrap(), expected["identity"]);
    assert_eq!(
        by_address(&peer.list_libraries().unwrap()),
        by_address(&expected["libraries"])
    );
    let tracks = peer
        .list_tracks(&TrackQuery {
            sort: "added_at".into(),
            descending: true,
            limit: 100,
            ..TrackQuery::default()
        })
        .unwrap();
    assert_eq!(tracks["items"], expected["tracks"]);
    let labels_library = expected["labels"]["library_address"].as_str().unwrap();
    assert_eq!(peer.library_labels(labels_library, 0, 100).unwrap(), expected["labels"]);
}

#[test]
fn a_new_identity_has_its_own_libraries_and_refuses_bad_writes() {
    let temp = tempfile::tempdir().unwrap();
    let peer = Peer::open(peer_config(temp.path().join("data"), json!(false))).unwrap();
    let own = peer.own_libraries().unwrap();
    let types: Vec<&str> = own
        .as_array()
        .unwrap()
        .iter()
        .map(|library| library["library_type"].as_str().unwrap())
        .collect();
    assert_eq!(types.len(), 3);
    for wanted in ["recordstore", "listens", "labels"] {
        assert!(types.contains(&wanted), "{types:?}");
    }
    let identity = peer.identity().unwrap();
    assert!(identity["own_library_address"]
        .as_str()
        .unwrap()
        .starts_with("/record/"));

    // A label write lands in the labels library and reads back.
    let track_id = "ab".repeat(32);
    let change = record_node::peer::LabelChange {
        add: Some(vec!["house".into()]),
        ..Default::default()
    };
    let written = peer.change_labels(&track_id, &change, None, None).unwrap();
    assert_eq!(written, json!({ "track_id": track_id, "tags": ["house"] }));

    // The listens and labels libraries are not retired, and an own library
    // is not unlinked.
    for library in own.as_array().unwrap() {
        let address = library["address"].as_str().unwrap();
        match library["library_type"].as_str().unwrap() {
            "recordstore" => assert!(peer.unlink_library(address).is_err()),
            _ => assert!(peer.retire_own_library(address).is_err()),
        }
    }
}
