//! The data directory against the committed fixture record-node 908a4fb
//! wrote: peer id, identity, every block, libraries, tracks and tokens; the
//! lock; and refusal of an unreadable peer key.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;

use common::{expected, fixture_copy, open, strings};
use record_core::access_control::{identity_library_address, LibraryType};
use record_core::dag_cbor::decode_ipld;
use record_core::identity_library::identity_library_state;
use record_core::operation::Operation;
use record_core::value::{as_map, str_field};
use record_core::Cid;
use record_node::store::blockstore::verify_digest;
use record_node::store::{DataDir, DataPaths, StoreError};

#[test]
fn derives_peer_id_and_identity() {
    let (_temp, data_dir) = fixture_copy();
    let expected = expected();
    let store = open(&data_dir, None);
    let peer_key = store.peer_key().expect("the fixture has a peer key");
    assert_eq!(peer_key.peer_id().to_string(), expected["peer_id"].as_str().unwrap());
    let identity = store.identity().expect("the fixture has an identity");
    assert_eq!(
        identity.public_key_hex(),
        expected["identity"]["public_key"].as_str().unwrap()
    );
    assert_eq!(
        identity_library_address(&identity.public_key_hex()).unwrap(),
        expected["identity"]["meta_log_address"].as_str().unwrap()
    );
}

#[test]
fn reads_every_block() {
    let (_temp, data_dir) = fixture_copy();
    let store = open(&data_dir, None);
    let multihashes = store.blocks.multihashes().unwrap();
    let on_disk = walkdir_count(&data_dir.join("blocks"));
    assert_eq!(multihashes.len(), on_disk);
    assert!(on_disk > 0);
    for multihash in multihashes {
        let bytes = store
            .blocks
            .get_multihash(&multihash)
            .unwrap()
            .expect("listed blocks read");
        // Any codec names the same file; raw is enough to check the digest.
        let cid = Cid::new_v1(0x55, cid::multihash::Multihash::from_bytes(&multihash).unwrap());
        verify_digest(&cid, &bytes).unwrap();
        assert_eq!(store.blocks.get_cid(&cid).unwrap().unwrap(), bytes);
    }
}

fn walkdir_count(path: &std::path::Path) -> usize {
    fs::read_dir(path)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .map(|path| if path.is_dir() { walkdir_count(&path) } else { 1 })
        .sum()
}

#[test]
fn lists_libraries_tracks_and_tokens() {
    let (_temp, data_dir) = fixture_copy();
    let expected = expected();
    let store = open(&data_dir, None);
    let identity_address = expected["identity"]["meta_log_address"].as_str().unwrap();

    // The identity library claims every own library, and every one opens.
    let identity_chain = store.resolve_chain(identity_address).unwrap();
    let (identity_oplog, loaded) = store.load_oplog(identity_chain).unwrap();
    assert!(loaded.rejected.is_empty());
    let claimed: BTreeSet<String> = identity_library_state(&identity_oplog).libraries.into_keys().collect();
    let state = store.libraries.load();

    let mut tracks = BTreeMap::new();
    for library in expected["libraries"].as_array().unwrap() {
        let address = library["address"].as_str().unwrap();
        assert!(claimed.contains(address), "{address} is claimed");
        assert_eq!(state.heads[address], strings(&library["heads"]));
        let chain = store.resolve_chain(address).unwrap();
        assert_eq!(chain.library_type().as_str(), library["library_type"].as_str().unwrap());
        let (oplog, loaded) = store.load_oplog(chain).unwrap();
        assert!(loaded.rejected.is_empty(), "{address}: {:?}", loaded.rejected);
        let heads: Vec<String> = oplog.heads().iter().cloned().collect();
        assert_eq!(heads, strings(&library["heads"]));
        if oplog.chain().library_type() != LibraryType::Recordstore {
            continue;
        }
        assert_eq!(oplog.len() as u64, library["length"].as_u64().unwrap());
        for key in oplog.state_keys() {
            let Some(Operation::Track { envelope, .. }) = oplog.current(key).map(|entry| &entry.operation) else {
                continue;
            };
            let content = store.blocks.get(&envelope.content).unwrap().expect("content stored");
            let content = decode_ipld(&content).unwrap();
            let content = as_map(&content).unwrap();
            let title = as_map(&content["tags"])
                .and_then(|tags| str_field(tags, "title"))
                .unwrap();
            tracks.insert(
                envelope.id.clone(),
                (
                    envelope.content.clone(),
                    title.to_owned(),
                    str_field(content, "hash").unwrap().to_owned(),
                ),
            );
        }
    }
    let expected_tracks: BTreeMap<String, (String, String, String)> = expected["tracks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|track| {
            let field = |name: &str| track[name].as_str().unwrap().to_owned();
            (field("id"), (field("content_cid"), field("title"), field("audio_cid")))
        })
        .collect();
    assert_eq!(tracks, expected_tracks);

    let tokens = store.access_tokens.list().unwrap();
    let expected_tokens = expected["tokens"].as_array().unwrap();
    assert_eq!(tokens.len(), expected_tokens.len());
    for (token, expected) in tokens.iter().zip(expected_tokens) {
        assert_eq!(token.id, expected["id"].as_str().unwrap());
        assert_eq!(token.label, expected["label"].as_str().unwrap());
        assert_eq!(token.created_at, expected["created_at"].as_str().unwrap());
        assert_eq!(token.revoked_at.is_none(), expected["status"] == "active");
    }
}

#[test]
fn a_second_open_is_locked() {
    let (_temp, data_dir) = fixture_copy();
    let _first = open(&data_dir, None);
    match DataDir::open(DataPaths::new(&data_dir, None)) {
        Err(StoreError::Locked(path)) => assert_eq!(path, data_dir),
        Err(other) => panic!("expected the locked error, got {other}"),
        Ok(_) => panic!("a second open succeeded"),
    }
    drop(_first);
    open(&data_dir, None);
}

#[test]
fn a_corrupt_peer_key_refuses_to_open() {
    let (_temp, data_dir) = fixture_copy();
    let key = data_dir.join("datastore/pkcs8/self.data");
    let mut sealed = fs::read(&key).unwrap();
    let middle = sealed.len() / 2;
    sealed[middle] = if sealed[middle] == b'A' { b'B' } else { b'A' };
    fs::write(&key, sealed).unwrap();
    match DataDir::open(DataPaths::new(&data_dir, None)) {
        Err(StoreError::PeerKey { .. }) => {}
        Err(other) => panic!("expected the peer key error, got {other}"),
        Ok(_) => panic!("a corrupt peer key opened"),
    }
    // Nothing was replaced: the corrupt key is still there.
    assert!(key.is_file());
}

#[test]
fn a_corrupt_identity_key_refuses_to_open() {
    let (_temp, data_dir) = fixture_copy();
    fs::write(data_dir.join("identity.key"), "not a key\n").unwrap();
    assert!(matches!(
        DataDir::open(DataPaths::new(&data_dir, None)),
        Err(StoreError::IdentityKey { .. })
    ));
}

#[test]
fn a_fresh_directory_gets_keys_record_node_can_read_back() {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("fresh");
    let (peer_id, public_key) = {
        let mut store = open(&data_dir, None);
        assert!(store.peer_key().is_none() && store.identity().is_none());
        let peer_id = store.peer_key_or_create().unwrap().peer_id();
        let public_key = store.identity_or_create().unwrap().public_key_hex();
        (peer_id, public_key)
    };
    let store = open(&data_dir, None);
    assert_eq!(store.peer_key().unwrap().peer_id(), peer_id);
    assert_eq!(store.identity().unwrap().public_key_hex(), public_key);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(data_dir.join("identity.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn retired_helia_pin_directories_are_removed() {
    let (_temp, data_dir) = fixture_copy();
    for name in ["pin", "pinned-block"] {
        let dir = data_dir.join("datastore").join(name);
        fs::create_dir_all(&dir).unwrap();
        for n in 0..5 {
            fs::write(dir.join(format!("{n}.data")), b"x").unwrap();
        }
    }
    let mut store = open(&data_dir, None);
    store.wait_retired_pin_removal();
    assert!(!data_dir.join("datastore/pin").exists());
    assert!(!data_dir.join("datastore/pinned-block").exists());
    assert!(data_dir.join("datastore/pkcs8/self.data").is_file());
}

#[test]
fn library_state_round_trips_byte_for_byte() {
    let (_temp, data_dir) = fixture_copy();
    let before = fs::read_to_string(data_dir.join("libraries.json")).unwrap();
    let store = open(&data_dir, None);
    let state = store.libraries.load();
    let (address, heads) = state.heads.first().unwrap();
    store.libraries.save_heads(address, Some(heads)).unwrap();
    assert_eq!(fs::read_to_string(data_dir.join("libraries.json")).unwrap(), before);
}
