//! The pin and query indexes built from the fixture: rows match what
//! record-node served, a reopen restores from the entry-block cache and
//! replays nothing, a reopen after Rust writes replays only the entries past
//! each heads marker, and record-node's own `index.sqlite` and `pins.sqlite`
//! are never touched.

mod common;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use common::{expected, fixture_copy, open, write_from_rust};
use record_node::index::{CatchUpMode, Indexes, OplogSource, PIN_INDEX_FILE, QUERY_INDEX_FILE};
use record_node::store::DataDir;

/// Per library: (oplog source, catch-up mode, entries replayed, entries pinned).
type Pass = BTreeMap<String, (OplogSource, CatchUpMode, usize, usize)>;

/// Open every library in libraries.json through the indexes, as a node's
/// open does: oplog from the cache or a walk, rows caught up, pins passed.
fn open_libraries(store: &DataDir, indexes: &Indexes) -> Pass {
    let mut pass = Pass::new();
    for (address, heads) in store.libraries.load().heads {
        let chain = store.resolve_chain(&address).unwrap();
        let (oplog, loaded, source) = indexes.query.load_oplog(&store.blocks, chain, &heads).unwrap();
        assert!(loaded.rejected.is_empty(), "{address}: {:?}", loaded.rejected);
        let caught_up = indexes.query.catch_up(&store.blocks, &oplog).unwrap();
        let (_, pins) = indexes.pins.pin_library(&store.blocks, &oplog, |_| true).unwrap();
        pass.insert(
            address,
            (source, caught_up.mode, caught_up.entries_replayed, pins.entries_pinned),
        );
    }
    pass
}

fn file_bytes(path: &Path) -> Vec<u8> {
    fs::read(path).unwrap()
}

#[test]
fn builds_reopens_and_replays_only_past_the_marker() {
    let (temp, data_dir) = fixture_copy();
    let index_dir = temp.path().join("index");
    let expected = expected();
    let record_node_files: Vec<(String, Vec<u8>)> = ["index.sqlite", "pins.sqlite"]
        .iter()
        .map(|name| (name.to_string(), file_bytes(&data_dir.join(name))))
        .collect();

    let store = open(&data_dir, Some(index_dir.clone()));
    let lengths: BTreeMap<String, usize> = store
        .libraries
        .load()
        .heads
        .into_iter()
        .map(|(address, heads)| {
            let (oplog, _) = store.load_oplog(store.resolve_chain(&address).unwrap()).unwrap();
            assert_eq!(oplog.heads().iter().cloned().collect::<Vec<_>>(), heads);
            (address, oplog.len())
        })
        .collect();

    // First build: every library walked, projected in full, pinned in full.
    {
        let indexes = Indexes::open(&index_dir).unwrap();
        let pass = open_libraries(&store, &indexes);
        for (address, (source, mode, replayed, pinned)) in &pass {
            // An empty library's empty cache already reproduces its heads.
            let walked = if lengths[address] == 0 {
                OplogSource::VerifiedCache
            } else {
                OplogSource::Walk
            };
            assert_eq!(*source, walked, "{address}");
            assert_eq!(*mode, CatchUpMode::Full, "{address}");
            assert_eq!(*replayed, lengths[address], "{address}");
            assert_eq!(*pinned, lengths[address], "{address}");
        }
        check_rows(&indexes, &expected);
        assert!(indexes.pins.pinned_block_count().unwrap() > 0);
        for track in expected["tracks"].as_array().unwrap() {
            let audio = track["audio_cid"].as_str().unwrap();
            assert!(indexes.pins.is_pinned(audio).unwrap(), "audio {audio} is pinned");
            assert!(!indexes.pins.evict(&store.blocks, audio).unwrap());
        }
    }

    // Reopen with nothing new: the cache restores, nothing is replayed or pinned.
    {
        let indexes = Indexes::open(&index_dir).unwrap();
        for (address, (source, mode, replayed, pinned)) in open_libraries(&store, &indexes) {
            assert_eq!(source, OplogSource::TrustedCache, "{address}");
            assert_eq!(mode, CatchUpMode::Current, "{address}");
            assert_eq!((replayed, pinned), (0, 0), "{address}");
        }
        check_rows(&indexes, &expected);
    }

    // Rust writes, then a reopen replays exactly the new entries.
    let writes = write_from_rust(&store);
    let identity_address = expected["identity"]["meta_log_address"].as_str().unwrap();
    {
        let indexes = Indexes::open(&index_dir).unwrap();
        let pass = open_libraries(&store, &indexes);
        let new_entries = BTreeMap::from([(identity_address.to_owned(), 1), (writes.labels_library.clone(), 1)]);
        for (address, (source, mode, replayed, pinned)) in &pass {
            if address == &writes.library_address {
                // A library the index has never seen: no marker, full replay.
                assert_eq!(
                    (*source, *mode, *replayed, *pinned),
                    (OplogSource::Walk, CatchUpMode::Full, 2, 2)
                );
            } else if let Some(count) = new_entries.get(address) {
                assert_eq!(*source, OplogSource::Walk, "{address}");
                assert_eq!(*mode, CatchUpMode::Incremental, "{address}");
                assert_eq!((*replayed, *pinned), (*count, *count), "{address}");
            } else {
                assert_eq!(
                    (*source, *mode, *replayed, *pinned),
                    (OplogSource::TrustedCache, CatchUpMode::Current, 0, 0)
                );
            }
        }
        let tracks = indexes.query.tracks(Some(&writes.library_address)).unwrap();
        assert_eq!(tracks.len(), 1);
        assert_eq!(tracks[0].track_id, writes.track_id);
        assert_eq!(tracks[0].title.as_deref(), Some(writes.title.as_str()));
        assert_eq!(
            indexes.query.about_name(&writes.library_address).unwrap().as_deref(),
            Some(writes.library_name.as_str())
        );
        assert!(indexes
            .query
            .labels(&writes.labels_library)
            .unwrap()
            .contains(&(writes.track_id.clone(), writes.label.clone())));
        // The incremental rows equal a full rebuild's.
        let incremental = all_rows(&indexes);
        for address in store.libraries.load().heads.keys() {
            let (oplog, _) = store.load_oplog(store.resolve_chain(address).unwrap()).unwrap();
            indexes.query.project_library(&store.blocks, &oplog).unwrap();
        }
        assert_eq!(all_rows(&indexes), incremental);
    }

    // The index lives in index_dir under its own names; record-node's files
    // in the data directory are byte-for-byte as they were.
    assert!(index_dir.join(QUERY_INDEX_FILE).is_file());
    assert!(index_dir.join(PIN_INDEX_FILE).is_file());
    assert!(!index_dir.join("index.sqlite").exists());
    assert!(!index_dir.join("pins.sqlite").exists());
    for (name, bytes) in record_node_files {
        assert_eq!(file_bytes(&data_dir.join(&name)), bytes, "{name} unchanged");
    }
}

#[test]
fn an_index_dir_shared_with_record_node_leaves_its_files_alone() {
    let (_temp, data_dir) = fixture_copy();
    let before: Vec<Vec<u8>> = ["index.sqlite", "pins.sqlite"]
        .iter()
        .map(|name| file_bytes(&data_dir.join(name)))
        .collect();
    let store = open(&data_dir, None);
    let indexes = Indexes::open(&store.paths().index_dir).unwrap();
    open_libraries(&store, &indexes);
    check_rows(&indexes, &expected());
    let after: Vec<Vec<u8>> = ["index.sqlite", "pins.sqlite"]
        .iter()
        .map(|name| file_bytes(&data_dir.join(name)))
        .collect();
    assert_eq!(before, after);
}

#[test]
fn a_corrupt_index_is_rebuilt() {
    let (temp, data_dir) = fixture_copy();
    let index_dir = temp.path().join("index");
    fs::create_dir_all(&index_dir).unwrap();
    fs::write(index_dir.join(QUERY_INDEX_FILE), b"not a database").unwrap();
    fs::write(index_dir.join(PIN_INDEX_FILE), b"not a database").unwrap();
    let store = open(&data_dir, Some(index_dir.clone()));
    let indexes = Indexes::open(&index_dir).unwrap();
    for (_, (_, mode, _, _)) in open_libraries(&store, &indexes) {
        assert_eq!(mode, CatchUpMode::Full);
    }
    check_rows(&indexes, &expected());
}

/// The rows record-node served for the fixture: tracks, labels, names, totals.
fn check_rows(indexes: &Indexes, expected: &serde_json::Value) {
    let query = &indexes.query;
    for track in expected["tracks"].as_array().unwrap() {
        let library = track["library_addresses"][0].as_str().unwrap();
        let rows = query.tracks(Some(library)).unwrap();
        let row = rows
            .iter()
            .find(|row| row.track_id == track["id"].as_str().unwrap())
            .expect("the track is projected");
        assert_eq!(row.content_cid, track["content_cid"].as_str().unwrap());
        assert_eq!(row.title.as_deref(), track["title"].as_str());
        assert_eq!(row.artist.as_deref(), track["artist"].as_str());
        assert_eq!(row.audio_cid.as_deref(), track["audio_cid"].as_str());
        assert_eq!(row.audio_size_bytes, track["audio_size_bytes"].as_i64());
        assert_eq!(row.added_at_ms, track["added_at_ms"].as_i64().unwrap());
        let title = track["title"].as_str().unwrap();
        let found = query.search(&title[title.len() - 5..]).unwrap();
        assert!(
            found.contains(&(library.to_owned(), row.track_id.clone())),
            "search finds {title}"
        );
    }
    let labels_library = expected["labels"]["library_address"].as_str().unwrap();
    let mut expected_labels = Vec::new();
    for item in expected["labels"]["items"].as_array().unwrap() {
        for tag in item["tags"].as_array().unwrap() {
            expected_labels.push((
                item["track_id"].as_str().unwrap().to_owned(),
                tag.as_str().unwrap().to_owned(),
            ));
        }
    }
    expected_labels.sort();
    let labels: Vec<(String, String)> = query
        .labels(labels_library)
        .unwrap()
        .into_iter()
        .filter(|pair| expected_labels.contains(pair))
        .collect();
    assert_eq!(labels, expected_labels);
    for library in expected["libraries"].as_array().unwrap() {
        let address = library["address"].as_str().unwrap();
        assert_eq!(
            query.about_name(address).unwrap().as_deref(),
            library["name"].as_str(),
            "{address}"
        );
        let totals = query.totals(address).unwrap();
        assert_eq!(
            totals.track_count,
            library["track_count"].as_i64().unwrap(),
            "{address}"
        );
        assert_eq!(
            totals.audio_size_bytes,
            library["audio_size_bytes"].as_i64().unwrap(),
            "{address}"
        );
        let marker = query.marker(address).unwrap().expect("every library has a marker");
        assert!(marker.pending.is_empty());
    }
}

fn all_rows(indexes: &Indexes) -> Vec<String> {
    let connection = indexes.query.connection();
    let mut rows = Vec::new();
    for table in [
        "entries",
        "tracks",
        "tags",
        "resolvers",
        "about",
        "listens",
        "library_totals",
        "library_heads",
    ] {
        let mut statement = connection
            .prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))
            .unwrap();
        let columns = statement.column_count();
        let mut query = statement.query([]).unwrap();
        while let Some(row) = query.next().unwrap() {
            let values: Vec<String> = (0..columns)
                .map(|column| format!("{:?}", row.get_ref(column).unwrap()))
                .collect();
            rows.push(format!("{table}: {}", values.join(" | ")));
        }
    }
    rows
}
