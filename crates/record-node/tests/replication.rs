//! Replication between two Rust nodes on loopback (§5.4, §4.6.1): a linked
//! library reaches the reader, a paused one takes nothing until it
//! resumes, an unlinked one takes nothing more; a selective filter pins
//! only the matching track's audio; and nodes holding 150 library topics
//! each still exchange heads (the allow-all subscription filter and the
//! raised control-message limit); and `index_only` audio played through
//! the peer fallback is never pinned and stays within the cache bound
//! across restarts.

mod common;

use std::time::Duration;

use common::network::loopback_config;
use common::replication::{wait_for, wait_for_heads, ReplicaNode};
use common::{expected, fixture_copy, open};
use ipld_core::ipld::Ipld;
use record_node::index::PinIndex;
use record_node::store::DataPaths;
use serde_json::json;

fn library_of_type(node: &ReplicaNode, library_type: &str) -> String {
    node.peer
        .own_libraries()
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|library| library["library_type"] == library_type)
        .unwrap()["address"]
        .as_str()
        .unwrap()
        .to_owned()
}

/// A write to a still-replicating library that must reach the reader,
/// twice: once both land, a write the reader must not take has had its
/// chance (best-effort, as the conformance suite's absence checks).
async fn two_sentinels(reader: &ReplicaNode, writer: &ReplicaNode, listens: &str) {
    for round in 0..2 {
        writer
            .peer
            .record_listen(&"ab".repeat(32), &writer.own_library(), Some(1_000 + round), None)
            .unwrap();
        wait_for_heads(reader, writer, listens, "the sentinel listen").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_linked_library_replicates_pauses_resumes_and_unlinks() {
    let writer = ReplicaNode::start(None, loopback_config());
    let own = writer.own_library();
    let listens = library_of_type(&writer, "listens");
    writer.peer.set_about(&own, "First", None).unwrap();
    writer
        .peer
        .record_listen(&"ab".repeat(32), &own, Some(1), None)
        .unwrap();
    let reader = ReplicaNode::start_reader_of(&writer).await;
    reader.peer.link_library(&own, None).unwrap();
    reader.peer.link_library(&listens, None).unwrap();
    wait_for_heads(&reader, &writer, &own, "the linked library").await;
    wait_for_heads(&reader, &writer, &listens, "the linked listens library").await;
    assert_eq!(reader.peer.about(&own).unwrap().unwrap()["name"], "First");

    writer.peer.set_about(&own, "Second", None).unwrap();
    wait_for_heads(&reader, &writer, &own, "a new entry").await;

    reader.peer.disconnect_library(&own).unwrap();
    let paused_heads = reader.heads(&own);
    writer.peer.set_about(&own, "While Paused", None).unwrap();
    two_sentinels(&reader, &writer, &listens).await;
    assert_eq!(reader.heads(&own), paused_heads, "the paused library took an entry");
    let library = reader.peer.get_library(&own).unwrap().unwrap();
    assert_eq!(library["connected"], false);
    assert_eq!(library["is_linked"], true);

    reader.peer.connect_library(&own).unwrap();
    wait_for_heads(&reader, &writer, &own, "the resumed library catching up").await;
    assert_eq!(reader.peer.about(&own).unwrap().unwrap()["name"], "While Paused");
    assert_eq!(reader.peer.get_library(&own).unwrap().unwrap()["connected"], true);

    reader.peer.unlink_library(&own).unwrap();
    writer.peer.set_about(&own, "After Unlink", None).unwrap();
    two_sentinels(&reader, &writer, &listens).await;
    let unlinked = reader.peer.get_library(&own).unwrap();
    assert!(
        unlinked.is_none() || unlinked.as_ref().unwrap()["is_linked"] == false,
        "{unlinked:?}"
    );
    assert_ne!(
        reader.heads(&own),
        writer.heads(&own),
        "the unlinked library took an entry"
    );

    reader.stop().await;
    writer.stop().await;
}

/// The fixture's own library with a second track beside Fixture Chirp:
/// the chirp's content under another title and fingerprint, naming audio of
/// its own.
fn fixture_with_a_second_track() -> (tempfile::TempDir, std::path::PathBuf, String, String, String) {
    use record_core::dag_cbor::decode_ipld;
    use record_core::operation::put_payload;
    use record_core::records::{compute_track_id, Envelope};

    let (temp, data_dir) = fixture_copy();
    let expected = expected();
    let library = expected["identity"]["own_library_address"].as_str().unwrap().to_owned();
    let chirp = expected["tracks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|track| track["title"] == "Fixture Chirp")
        .unwrap()
        .clone();
    let store = open(&data_dir, None);
    let identity = store.identity().unwrap();
    let bytes = store
        .blocks
        .get(chirp["content_cid"].as_str().unwrap())
        .unwrap()
        .unwrap();
    let Ipld::Map(mut content) = decode_ipld(&bytes).unwrap() else {
        panic!("track content is a map")
    };
    let audio: Vec<u8> = (0..300_000u32).map(|index| (index % 253) as u8).collect();
    let imported = record_core::unixfs::import_file(&audio);
    for (cid, block) in &imported.blocks {
        store.blocks.put_cid(cid, block).unwrap();
    }
    let other_audio = record_core::content_id::to_base58btc(&imported.root);
    content.insert("hash".to_owned(), Ipld::String(other_audio.clone()));
    content.insert("size".to_owned(), Ipld::Integer(audio.len() as i128));
    let Some(Ipld::Map(tags)) = content.get_mut("tags") else {
        panic!("track content has tags")
    };
    tags.insert("title".to_owned(), Ipld::String("Other Song".to_owned()));
    tags.insert(
        "acoustid_fingerprint".to_owned(),
        Ipld::String("selective-other-fingerprint".to_owned()),
    );
    let content_cid = store.put_object(&Ipld::Map(content)).unwrap();
    let track_id = compute_track_id("selective-other-fingerprint").unwrap();
    let envelope = Envelope::track(&track_id, &content_cid, 1_796_100_000_000).unwrap();
    let (mut oplog, _) = store.load_oplog(store.resolve_chain(&library).unwrap()).unwrap();
    store
        .append(&mut oplog, put_payload(&track_id, envelope.to_ipld(), None), identity)
        .unwrap();
    drop(store);
    let chirp_audio = chirp["audio_cid"].as_str().unwrap().to_owned();
    (temp, data_dir, library, chirp_audio, other_audio)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_selective_filter_pins_only_the_matching_track() {
    let (temp, data_dir, library, chirp_audio, other_audio) = fixture_with_a_second_track();
    let writer = ReplicaNode::start(Some((temp, data_dir)), loopback_config());
    let reader = ReplicaNode::start_reader_of(&writer).await;
    reader.peer.link_library(&library, None).unwrap();
    let filter = json!({ "type": "match", "fields": { "title": "Fixture Chirp" } });
    let policy = reader
        .peer
        .set_replication_policy(&library, "selective", Some(&filter))
        .unwrap();
    assert_eq!(policy["mode"], "selective");
    wait_for_heads(&reader, &writer, &library, "the selective library").await;

    let pins = PinIndex::open(&DataPaths::new(&reader.peer.config().data_dir, None).index_dir).unwrap();
    wait_for("the matching track's audio pinned", Duration::from_secs(30), || {
        pins.is_pinned(&chirp_audio).unwrap().then_some(())
    })
    .await;
    // Both tracks are listed whatever the policy: only item 6 differs.
    wait_for("both tracks listed", Duration::from_secs(30), || {
        let tracks = reader
            .peer
            .list_tracks(&record_node::peer::TrackQuery {
                library_addresses: Some(vec![library.clone()]),
                sort: "added_at".into(),
                limit: 100,
                ..record_node::peer::TrackQuery::default()
            })
            .unwrap();
        (tracks["items"].as_array().unwrap().len() >= 2).then_some(())
    })
    .await;
    // The blob path a wrongful fetch would take has carried the matching
    // audio; give a second fetch the same chance before the absence check.
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(
        !pins.is_pinned(&other_audio).unwrap(),
        "the non-matching track's audio was pinned"
    );

    reader.stop().await;
    writer.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn nodes_holding_150_library_topics_exchange_heads() {
    let writer = ReplicaNode::start(None, loopback_config());
    let reader = ReplicaNode::start(None, loopback_config());
    let mut writer_last = String::new();
    let mut reader_last = String::new();
    for index in 1..150 {
        writer_last = writer.peer.create_own_library(&format!("Writer {index}")).unwrap()["address"]
            .as_str()
            .unwrap()
            .to_owned();
        reader_last = reader.peer.create_own_library(&format!("Reader {index}")).unwrap()["address"]
            .as_str()
            .unwrap()
            .to_owned();
    }
    writer.peer.set_about(&writer_last, "Writer Topic 150", None).unwrap();
    reader.peer.set_about(&reader_last, "Reader Topic 150", None).unwrap();
    // Both hold every topic before they meet, so each one's first RPC to
    // the other subscribes to 150 libraries at once.
    wait_for("the writer subscribed to its topics", Duration::from_secs(15), || {
        (writer.peer.list_libraries().unwrap().as_array().unwrap().len() >= 150).then_some(())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    reader.network.dial(writer.dial_address().await).await.unwrap();

    reader.peer.link_library(&writer_last, None).unwrap();
    writer.peer.link_library(&reader_last, None).unwrap();
    wait_for_heads(
        &reader,
        &writer,
        &writer_last,
        "the writer's 150th library on the reader",
    )
    .await;
    wait_for_heads(
        &writer,
        &reader,
        &reader_last,
        "the reader's 150th library on the writer",
    )
    .await;
    assert!(reader
        .network
        .subscribers(&writer.own_library())
        .contains(&writer.network.peer_id()));

    reader.stop().await;
    writer.stop().await;
}

/// Play an `index_only` blob whole through the on-demand fetch, as the
/// audio route's peer fallback does.
async fn play(node: &ReplicaNode, cid: &str) {
    let fetched = node
        .replication
        .on_demand()
        .fetch(&node.peer, cid, |size| std::iter::once(0..size).collect())
        .await;
    assert!(fetched, "{cid} did not arrive from the writer");
    assert!(node.peer.has_audio(cid), "{cid} is not stored after the fetch");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn index_only_audio_is_never_pinned_and_stays_within_the_cache_bound_across_restarts() {
    let (temp, data_dir, library, chirp_audio, other_audio) = fixture_with_a_second_track();
    let writer = ReplicaNode::start(Some((temp, data_dir)), loopback_config());
    let address = writer.dial_address().await;
    let network = record_node::config::NetworkConfig {
        bootstrap: vec![address.to_string()],
        ..loopback_config()
    };
    let blocks = record_node::store::Blockstore::open(writer.peer.blocks_dir()).unwrap();
    let size_of = |cid: &str| {
        let root = record_node::store::blockstore::parse_cid(cid).unwrap();
        record_node::index::walk_blocks(&blocks, &root, true)
            .unwrap()
            .iter()
            .map(|block| blocks.get_cid(block).unwrap().unwrap().len() as u64)
            .sum::<u64>()
    };
    // Room for either blob alone, never both.
    let bound = size_of(&chirp_audio).max(size_of(&other_audio)) + 1024;
    assert!(bound < size_of(&chirp_audio) + size_of(&other_audio));
    let start = |data: Option<(tempfile::TempDir, std::path::PathBuf)>| {
        ReplicaNode::start_with(data, network.clone(), |config| config.audio_cache_max_bytes = bound)
    };

    let reader = start(None);
    reader.peer.link_library(&library, None).unwrap();
    reader
        .peer
        .set_replication_policy(&library, "index_only", None)
        .unwrap();
    wait_for_heads(&reader, &writer, &library, "the index_only library").await;
    play(&reader, &chirp_audio).await;
    let index_dir = DataPaths::new(&reader.peer.config().data_dir, None).index_dir;

    // A restart's pin pass decides by policy: the whole cached blob stays
    // unpinned, and the cache still counts it. The set is left dirty, as a
    // change cut short leaves it, so the pass visits every entry.
    let data = reader.stop_keeping_data().await;
    let pins = PinIndex::open(&index_dir).unwrap();
    pins.begin(&library).unwrap();
    let reader = start(data);
    assert!(
        !pins.is_pinned(&chirp_audio).unwrap(),
        "the played blob was pinned at restart"
    );
    assert!(reader.replication.on_demand().cache.cached_bytes() <= bound);
    wait_for_heads(&reader, &writer, &library, "the index_only library after restart").await;

    // The second blob evicts the first, which a ledger lost at restart
    // would have left stored for good.
    play(&reader, &other_audio).await;
    assert!(reader.replication.on_demand().cache.cached_bytes() <= bound);
    assert!(
        !reader.peer.has_audio(&chirp_audio),
        "the blob played before the restart is still stored past the cache bound"
    );

    let data = reader.stop_keeping_data().await;
    pins.begin(&library).unwrap();
    let reader = start(data);
    for cid in [&chirp_audio, &other_audio] {
        assert!(!pins.is_pinned(cid).unwrap(), "{cid} was pinned at restart");
    }
    assert!(reader.replication.on_demand().cache.cached_bytes() <= bound);
    assert!(
        reader.peer.has_audio(&other_audio),
        "the cached blob was lost at restart"
    );

    reader.stop().await;
    writer.stop().await;
}
