//! The Rust half of the round trip back to record-node: Rust writes to a
//! copy of the fixture (a new library with its About name, a track, a
//! label), builds its own indexes beside record-node's, and reopens what it
//! wrote. `scripts/check-round-trip.mjs` runs this test with
//! `RECORD_ROUND_TRIP_DIR` naming its copy and `RECORD_ROUND_TRIP_WRITES` a
//! file for the writes, then starts record-node 908a4fb on the copy and
//! checks it serves them. Without the variables the test writes to a
//! temporary copy.

mod common;

use std::path::PathBuf;

use common::{fixture_copy, open, write_from_rust};
use record_core::operation::Operation;
use record_node::index::Indexes;

#[test]
fn rust_writes_for_record_node() {
    let (_temp, data_dir) = match std::env::var_os("RECORD_ROUND_TRIP_DIR") {
        Some(dir) => (None, PathBuf::from(dir)),
        None => {
            let (temp, dir) = fixture_copy();
            (Some(temp), dir)
        }
    };
    let writes = {
        let store = open(&data_dir, None);
        let writes = write_from_rust(&store);
        // Rust's indexes in the shared index_dir, beside record-node's.
        let indexes = Indexes::open(&store.paths().index_dir).unwrap();
        for (address, heads) in store.libraries.load().heads {
            let chain = store.resolve_chain(&address).unwrap();
            let (oplog, loaded, _) = indexes.query.load_oplog(&store.blocks, chain, &heads).unwrap();
            assert!(loaded.rejected.is_empty());
            indexes.query.catch_up(&store.blocks, &oplog).unwrap();
            indexes.pins.pin_library(&store.blocks, &oplog, |_| true).unwrap();
        }
        writes
    };

    // A fresh open reads every write back from the files alone.
    let store = open(&data_dir, None);
    let (oplog, loaded) = store
        .load_oplog(store.resolve_chain(&writes.library_address).unwrap())
        .unwrap();
    assert!(loaded.rejected.is_empty());
    assert_eq!(oplog.len(), 2);
    assert!(matches!(
        oplog.current(&writes.track_id).map(|entry| &entry.operation),
        Some(Operation::Track { .. })
    ));

    if let Some(path) = std::env::var_os("RECORD_ROUND_TRIP_WRITES") {
        std::fs::write(path, serde_json::to_string_pretty(&writes).unwrap()).unwrap();
    }
}
