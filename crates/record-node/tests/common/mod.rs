//! Shared by the storage tests: the committed record-node 908a4fb fixture,
//! always copied to a temporary directory before it is opened; `network`
//! holds the network tests' helpers and `replication` the replicating
//! node's.

#![allow(dead_code)]

use std::fs;
use std::path::{Path, PathBuf};

pub mod network;
pub mod replication;

use record_node::store::{DataDir, DataPaths};
use serde_json::Value;

pub fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data-dir")
}

pub fn expected() -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/data-dir.expected.json");
    serde_json::from_slice(&fs::read(path).expect("expected values")).expect("expected values parse")
}

pub fn copy_dir(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for entry in fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_dir(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// A temporary copy of the fixture data directory; the copy lives as long as
/// the returned guard.
pub fn fixture_copy() -> (tempfile::TempDir, PathBuf) {
    let temp = tempfile::tempdir().unwrap();
    let data_dir = temp.path().join("data");
    copy_dir(&fixture_dir(), &data_dir);
    (temp, data_dir)
}

pub fn open(data_dir: &Path, index_dir: Option<PathBuf>) -> DataDir {
    DataDir::open(DataPaths::new(data_dir, index_dir)).expect("the fixture opens")
}

pub fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item.as_str().unwrap().to_owned())
        .collect()
}

/// What [`write_from_rust`] wrote, for checks on either implementation.
#[derive(Debug, serde::Serialize)]
pub struct RustWrites {
    pub library_address: String,
    pub library_name: String,
    pub track_id: String,
    pub title: String,
    pub label: String,
    pub labels_library: String,
}

pub const ROUND_TRIP_TIMESTAMP: u64 = 1_796_100_000_000;

/// The round trip's writes, each an ordinary signed append: a new
/// recordstore claimed by the identity library and named by an About record,
/// a track in it (the fixture chirp's content under a new title and
/// fingerprint, so a new track id, with the same audio), and a label on that
/// track in the identity's labels library.
pub fn write_from_rust(store: &DataDir) -> RustWrites {
    use ipld_core::ipld::Ipld;
    use record_core::access_control::{derive_library, identity_library_address, LibraryType};
    use record_core::dag_cbor::decode_ipld;
    use record_core::identity_record::{IdentityOperation, IdentityRecord};
    use record_core::operation::put_payload;
    use record_core::records::{compute_track_id, record_key, AboutRecord, Envelope, LabelsRecord, ABOUT_KEY};

    let expected = expected();
    let identity = store.identity().expect("the fixture has an identity");
    let public_key = identity.public_key_hex();
    let at = ROUND_TRIP_TIMESTAMP;

    let chain = derive_library(&public_key, LibraryType::Recordstore, "rust-round-trip").unwrap();
    let library_address = chain.address.clone();
    let resolved = store.put_chain(&chain).unwrap();

    let identity_chain = store
        .resolve_chain(&identity_library_address(&public_key).unwrap())
        .unwrap();
    let (mut identity_oplog, _) = store.load_oplog(identity_chain).unwrap();
    let claim = IdentityOperation::put(IdentityRecord::Library {
        timestamp: at,
        address: library_address.clone(),
    });
    store.append(&mut identity_oplog, claim.to_payload(), identity).unwrap();

    let (mut oplog, _) = store.load_oplog(resolved).unwrap();
    let library_name = "Rust Round Trip".to_owned();
    let about = AboutRecord::new(&library_name, at).unwrap();
    store
        .append(&mut oplog, put_payload(&ABOUT_KEY, about.to_ipld(), None), identity)
        .unwrap();

    let chirp = expected["tracks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|track| track["title"] == "Fixture Chirp")
        .unwrap();
    let content = store
        .blocks
        .get(chirp["content_cid"].as_str().unwrap())
        .unwrap()
        .unwrap();
    let Ipld::Map(mut content) = decode_ipld(&content).unwrap() else {
        panic!("track content is a map")
    };
    let title = "Rust Round Trip Chirp".to_owned();
    let fingerprint = "rust-round-trip-fingerprint";
    let Some(Ipld::Map(tags)) = content.get_mut("tags") else {
        panic!("track content has tags")
    };
    tags.insert("title".to_owned(), Ipld::String(title.clone()));
    tags.insert("acoustid_fingerprint".to_owned(), Ipld::String(fingerprint.to_owned()));
    let content_cid = store.put_object(&Ipld::Map(content)).unwrap();
    let track_id = compute_track_id(fingerprint).unwrap();
    let envelope = Envelope::track(&track_id, &content_cid, at).unwrap();
    store
        .append(&mut oplog, put_payload(&track_id, envelope.to_ipld(), None), identity)
        .unwrap();

    let labels_library = expected["labels"]["library_address"].as_str().unwrap().to_owned();
    let (mut labels_oplog, _) = store.load_oplog(store.resolve_chain(&labels_library).unwrap()).unwrap();
    let label = "rust".to_owned();
    let record = LabelsRecord {
        timestamp: at,
        set: vec![(track_id.clone(), label.clone())],
        unset: Vec::new(),
    };
    let value = record.to_ipld();
    store
        .append(
            &mut labels_oplog,
            put_payload(&record_key(&value), value, None),
            identity,
        )
        .unwrap();

    RustWrites {
        library_address,
        library_name,
        track_id,
        title,
        label,
        labels_library,
    }
}
