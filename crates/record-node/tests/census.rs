//! The network census across a day and a week boundary, on a controlled
//! clock and synthetic observations: each field of a closed day's row, the
//! week's distinct peers on the row of its last day, the peers still
//! connected re-seeding the new day and week, version buckets, the day-close
//! rendezvous count, and no raw peer id in any file.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use futures::future::BoxFuture;
use futures::FutureExt;
use record_node::peer::census::{Census, CensusObservations};
use serde_json::{json, Value};

const DAY_MS: u64 = 24 * 60 * 60_000;
const HOUR_MS: u64 = 60 * 60_000;
/// 2026-11-30, a Monday, at 00:00 UTC.
const MONDAY: u64 = 1_796_000_000_000 - 1_796_000_000_000 % DAY_MS;

struct Synthetic {
    connected: Mutex<Vec<String>>,
}

impl Synthetic {
    fn connect(&self, peers: &[&str]) {
        *self.connected.lock().unwrap() = peers.iter().map(|peer| (*peer).to_owned()).collect();
    }
}

impl CensusObservations for Synthetic {
    fn connected_peer_ids(&self) -> Vec<String> {
        self.connected.lock().unwrap().clone()
    }

    fn rendezvous_address_count(&self) -> BoxFuture<'static, Option<u64>> {
        async { Some(5) }.boxed()
    }
}

fn row_of(row: Option<Value>) -> Value {
    row.expect("a census row")
}

#[tokio::test]
async fn rows_across_a_day_and_a_week_boundary() {
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path().join("census");
    let now = Arc::new(AtomicU64::new(MONDAY + 6 * DAY_MS + 22 * HOUR_MS));
    let clock = {
        let now = Arc::clone(&now);
        Arc::new(move || now.load(Ordering::SeqCst))
    };
    let observations = Arc::new(Synthetic {
        connected: Mutex::new(vec!["held".to_owned()]),
    });
    let census = Census::start_with_clock(dir.clone(), observations.clone(), clock).unwrap();

    // Sunday 2026-12-06, the week's last day. Three peers on 2.2 name
    // their bucket; one on 2.1 is under the floor of three, and a foreign
    // agent and a peer never identified count as `other`.
    census.observe_connection("held");
    census.observe_identify("a", Some("record-node/2.2 (public)"));
    census.observe_identify("b", Some("record-node/2.2 (masked)"));
    census.observe_identify("c", Some("record-node/2.2 (masked)"));
    census.observe_identify("d", Some("record-node/2.1 (public)"));
    census.observe_identify("e", Some("go-ipfs/0.1 (public)"));
    census.observe_connection("a");
    census.observe_library("/record/library-one");
    census.observe_library("/record/library-one");
    census.observe_library("/record/library-two");
    for connected in [&["held", "a", "b"][..], &["held", "a"], &["held", "a", "b", "c"]] {
        observations.connect(connected);
        census.tick();
    }
    let today = row_of(census.read_row(None).await);
    assert_eq!(today["date"], "2026-12-06");
    assert_eq!(today["complete"], false);
    assert_eq!(today["distinct_peer_count"], 6);
    assert_eq!(today["rendezvous_address_count"], Value::Null);

    // Monday 2026-12-07: the day and the week close, and the peers still
    // connected seed both.
    observations.connect(&["held", "a"]);
    now.store(MONDAY + 7 * DAY_MS + 60_000, Ordering::SeqCst);
    census.tick();
    let sunday = row_of(census.read_row(Some("2026-12-06")).await);
    assert_eq!(
        sunday,
        json!({
            "date": "2026-12-06",
            "complete": true,
            "distinct_peer_count": 6,
            // Samples 1 (at start), 3, 2 and 4.
            "peak_connection_count": 4,
            "median_connection_count": 3,
            "masked_peer_count": 2,
            "announced_library_count": 2,
            "node_version_counts": { "other": 3, "record-node/2.2": 3 },
            "rendezvous_address_count": 5,
            "weekly_distinct_peer_count": 6,
        })
    );
    let keys: Vec<&str> = sunday.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        [
            "date",
            "complete",
            "distinct_peer_count",
            "peak_connection_count",
            "median_connection_count",
            "masked_peer_count",
            "announced_library_count",
            "node_version_counts",
            "rendezvous_address_count",
            "weekly_distinct_peer_count",
        ]
    );
    let monday = row_of(census.read_row(None).await);
    assert_eq!(monday["date"], "2026-12-07");
    assert_eq!(monday["distinct_peer_count"], 2, "the held connections re-seed the day");
    assert_eq!(monday["peak_connection_count"], 2);

    // Tuesday: a day closes inside the week, so its row has no weekly count.
    census.observe_connection("g");
    observations.connect(&["a"]);
    now.store(MONDAY + 8 * DAY_MS + 60_000, Ordering::SeqCst);
    census.tick();
    let monday = row_of(census.read_row(Some("2026-12-07")).await);
    assert_eq!(monday["complete"], true);
    assert_eq!(monday["distinct_peer_count"], 3);
    assert_eq!(monday["masked_peer_count"], 0);
    assert_eq!(monday["node_version_counts"], json!({ "other": 3 }));
    assert!(monday.get("weekly_distinct_peer_count").is_none());
    assert_eq!(row_of(census.read_row(None).await)["distinct_peer_count"], 1);

    // The next Monday closes Tuesday's row with the week's distinct peers:
    // held and a seeded at the rollover, and g.
    census.observe_identify("a", Some("record-node/2.2 (public)"));
    observations.connect(&[]);
    now.store(MONDAY + 14 * DAY_MS + 60_000, Ordering::SeqCst);
    census.tick();
    let tuesday = row_of(census.read_row(Some("2026-12-08")).await);
    assert_eq!(tuesday["distinct_peer_count"], 1);
    assert_eq!(tuesday["weekly_distinct_peer_count"], 3);
    assert_eq!(row_of(census.read_row(None).await)["distinct_peer_count"], 0);

    census.stop().await;
    let today = std::fs::read_to_string(dir.join("2026-12-14.jsonl")).unwrap();
    let partial: Value = serde_json::from_str(today.lines().last().unwrap()).unwrap();
    assert_eq!(partial["complete"], false);
    for entry in std::fs::read_dir(&dir).unwrap() {
        let text = std::fs::read_to_string(entry.unwrap().path()).unwrap();
        for raw in ["held", "\"a\"", "library-one"] {
            assert!(!text.contains(raw), "a row names {raw}");
        }
    }
}
