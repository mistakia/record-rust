//! The network census (node contract: `census`, `GET /api/network-census`):
//! aggregate counts of the peers a node sees, one JSONL file per UTC day
//! under `<data_dir>/census`, as record-node 908a4fb's `peer/census.ts` keeps
//! them. Peers and libraries are counted by an HMAC under a key that changes
//! each week and is never written, so no row names a peer. A complete row
//! is appended when a day ends; a partial one at stop. Rows older than 90
//! days are pruned.
//!
//! The counts come from [`CensusObservations`]: a connection opening and a
//! peer's identify count it for the day and the week, identify's agent names
//! its version and mode, a verified announcement counts its libraries, the
//! peers still connected at a rollover seed the new day and week, a sample
//! of the connected count is taken every five minutes, and the day's row
//! carries one rendezvous lookup's count, run as the day closes. Rows are
//! written one at a time, in order, by one writer task, so a lookup that is
//! slow to answer (at most two minutes) holds no observation.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::FutureExt;
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{json, Map, Value};
use sha2::Sha256;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

use super::now_ms;
use crate::net::{NetworkEvent, NetworkHandle};
use crate::replication::Board;
use crate::store::access_tokens::iso_timestamp;

pub const SAMPLE_INTERVAL_MS: u64 = 5 * 60_000;
pub const RETENTION_DAYS: u64 = 90;
const VERSION_BUCKET_FLOOR: u64 = 3;
const VERSION_BUCKET_LIMIT: usize = 16;
const DAY_MS: u64 = 24 * 60 * 60_000;
/// A day-close lookup that never answers must not hold every later write.
pub const RENDEZVOUS_LOOKUP_TIMEOUT: Duration = Duration::from_secs(120);

/// What the census reads from the network.
pub trait CensusObservations: Send + Sync + 'static {
    /// The distinct peer ids connected now: the sample, and the seed of a
    /// day or week that rolls over while a connection is held.
    fn connected_peer_ids(&self) -> Vec<String>;
    /// One rendezvous lookup's distinct addresses, `None` with no rendezvous.
    fn rendezvous_address_count(&self) -> BoxFuture<'static, Option<u64>>;
}

/// The running swarm's observations.
pub struct NetworkObservations(pub Arc<NetworkHandle>);

impl CensusObservations for NetworkObservations {
    fn connected_peer_ids(&self) -> Vec<String> {
        self.0.peers().iter().map(|peer| peer.peer_id.to_string()).collect()
    }

    fn rendezvous_address_count(&self) -> BoxFuture<'static, Option<u64>> {
        let network = Arc::clone(&self.0);
        async move {
            match network.rendezvous() {
                Some(rendezvous) => Some(rendezvous.count_addresses().await),
                None => None,
            }
        }
        .boxed()
    }
}

/// Feed the census the swarm's connection opens and identifies and the
/// libraries whose announcements verified, until the census stops.
pub fn observe(census: Arc<Census>, network: &NetworkHandle, board: &Board) -> JoinHandle<()> {
    let mut events = network.events();
    let mut libraries = board.verified_libraries();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                event = events.recv() => match event {
                    Ok(NetworkEvent::ConnectionOpened { peer_id, .. }) => census.observe_connection(&peer_id.to_string()),
                    Ok(NetworkEvent::Identified { peer_id, agent_version }) => {
                        census.observe_identify(&peer_id.to_string(), Some(&agent_version));
                    }
                    Ok(NetworkEvent::ConnectionClosed { .. }) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {}
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                },
                library = libraries.recv() => match library {
                    Some(address) => census.observe_library(&address),
                    None => break,
                },
            }
        }
    })
}

/// Milliseconds since the epoch; the system clock outside tests.
pub type Clock = Arc<dyn Fn() -> u64 + Send + Sync>;

pub fn utc_date(ms: u64) -> String {
    iso_timestamp(std::time::UNIX_EPOCH + std::time::Duration::from_millis(ms))[..10].to_owned()
}

/// The Monday starting the week of `ms`.
fn week_start(ms: u64) -> String {
    // 1970-01-01 was a Thursday: day 0 is three days past a Monday.
    let days = ms / DAY_MS;
    utc_date(days.saturating_sub((days + 3) % 7) * DAY_MS)
}

/// `record-node/<major.minor> (<mode>)`, as the reference node's agent.
fn parse_agent(agent: Option<&str>) -> (String, Option<String>) {
    let parsed = agent.and_then(|agent| {
        let rest = agent.strip_prefix("record-node/")?;
        let (version, mode) = rest.split_once(" (")?;
        let mode = mode.strip_suffix(')')?;
        let (major, minor) = version.split_once('.')?;
        let digits = |part: &str| (1..=3).contains(&part.len()) && part.bytes().all(|byte| byte.is_ascii_digit());
        (digits(major) && digits(minor) && ["public", "masked", "relayed"].contains(&mode))
            .then(|| (format!("record-node/{version}"), Some(mode.to_owned())))
    });
    parsed.unwrap_or_else(|| ("other".to_owned(), None))
}

fn median(values: &[u64]) -> u64 {
    if values.is_empty() {
        return 0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_unstable();
    let middle = sorted.len() / 2;
    if sorted.len() % 2 == 1 {
        sorted[middle]
    } else {
        ((sorted[middle - 1] + sorted[middle]) as f64 / 2.0).round() as u64
    }
}

fn bucket_versions<'a>(versions: impl Iterator<Item = &'a str>) -> Map<String, Value> {
    let mut counts: BTreeMap<&str, u64> = BTreeMap::new();
    for version in versions {
        *counts.entry(version).or_default() += 1;
    }
    let mut ranked: Vec<(&str, u64)> = counts
        .iter()
        .filter(|(version, count)| **version != "other" && **count >= VERSION_BUCKET_FLOOR)
        .map(|(version, count)| (*version, *count))
        .collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(b.0)));
    let named: BTreeSet<&str> = ranked
        .into_iter()
        .take(VERSION_BUCKET_LIMIT)
        .map(|(version, _)| version)
        .collect();
    let mut buckets = Map::new();
    for (version, count) in counts {
        let bucket = if named.contains(version) { version } else { "other" };
        let total = buckets.get(bucket).and_then(Value::as_u64).unwrap_or(0) + count;
        buckets.insert(bucket.to_owned(), Value::from(total));
    }
    buckets
}

struct Day {
    date: String,
    peers: BTreeSet<String>,
    agents: BTreeMap<String, (String, Option<String>)>,
    libraries: BTreeSet<String>,
    samples: Vec<u64>,
}

impl Day {
    fn new(date: String) -> Self {
        Self {
            date,
            peers: BTreeSet::new(),
            agents: BTreeMap::new(),
            libraries: BTreeSet::new(),
            samples: Vec::new(),
        }
    }

    fn row(&self, complete: bool) -> Map<String, Value> {
        let versions: Vec<&str> = self
            .peers
            .iter()
            .map(|peer| self.agents.get(peer).map_or("other", |(version, _)| version.as_str()))
            .collect();
        let row = json!({
            "date": self.date,
            "complete": complete,
            "distinct_peer_count": self.peers.len(),
            "peak_connection_count": self.samples.iter().copied().max().unwrap_or(0),
            "median_connection_count": median(&self.samples),
            "masked_peer_count": self.agents.values().filter(|(_, mode)| mode.as_deref() == Some("masked")).count(),
            "announced_library_count": self.libraries.len(),
            "node_version_counts": bucket_versions(versions.into_iter()),
        });
        let Value::Object(row) = row else {
            unreachable!("a json object")
        };
        row
    }
}

struct Week {
    start: String,
    key: [u8; 32],
    peers: BTreeSet<String>,
}

impl Week {
    fn new(start: String) -> Self {
        let mut key = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut key);
        Self {
            start,
            key,
            peers: BTreeSet::new(),
        }
    }

    fn hash(&self, value: &str) -> String {
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.key).expect("hmac takes any key");
        mac.update(value.as_bytes());
        data_encoding::BASE64URL_NOPAD.encode(&mac.finalize().into_bytes())
    }
}

struct CensusState {
    day: Day,
    week: Week,
}

enum Write {
    /// A day's complete row, waiting on the day-close lookup, with the
    /// week's distinct peers on a week's last day.
    Closed {
        row: Map<String, Value>,
        weekly: Option<usize>,
    },
    Partial(Map<String, Value>),
    Flush(oneshot::Sender<()>),
}

pub struct Census {
    dir: PathBuf,
    observations: Arc<dyn CensusObservations>,
    clock: Clock,
    state: Mutex<CensusState>,
    writes: mpsc::UnboundedSender<Write>,
}

fn is_date(text: &str) -> bool {
    text.len() == 10
        && text.bytes().enumerate().all(|(index, byte)| match index {
            4 | 7 => byte == b'-',
            _ => byte.is_ascii_digit(),
        })
}

fn append_row(dir: &Path, row: &Map<String, Value>) {
    let date = row["date"].as_str().unwrap_or_default();
    let line = format!("{}\n", Value::Object(row.clone()));
    let written = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(format!("{date}.jsonl")))
        .and_then(|mut file| file.write_all(line.as_bytes()));
    if let Err(error) = written {
        eprintln!("record-node: census write failed: {error}");
    }
}

fn prune(dir: &Path, now: u64) -> std::io::Result<()> {
    let oldest = utc_date(now.saturating_sub(RETENTION_DAYS * DAY_MS));
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if let Some(date) = name.strip_suffix(".jsonl") {
            if is_date(date) && date < oldest.as_str() {
                let _ = fs::remove_file(dir.join(&name));
            }
        }
    }
    Ok(())
}

async fn write_rows(
    dir: PathBuf,
    observations: Arc<dyn CensusObservations>,
    clock: Clock,
    mut writes: mpsc::UnboundedReceiver<Write>,
) {
    while let Some(write) = writes.recv().await {
        match write {
            Write::Closed { mut row, weekly } => {
                let count = tokio::time::timeout(RENDEZVOUS_LOOKUP_TIMEOUT, observations.rendezvous_address_count())
                    .await
                    .ok()
                    .flatten();
                row.insert("rendezvous_address_count".into(), json!(count));
                if let Some(weekly) = weekly {
                    row.insert("weekly_distinct_peer_count".into(), Value::from(weekly));
                }
                append_row(&dir, &row);
                let _ = prune(&dir, clock());
            }
            Write::Partial(row) => append_row(&dir, &row),
            Write::Flush(done) => {
                let _ = done.send(());
            }
        }
    }
}

impl Census {
    /// Start the census on the system clock.
    pub fn start(dir: PathBuf, observations: Arc<dyn CensusObservations>) -> std::io::Result<Self> {
        Self::start_with_clock(dir, observations, Arc::new(now_ms))
    }

    /// Start the census: its directory exists, old rows are pruned, the
    /// writer runs, and the day's first sample is taken.
    pub fn start_with_clock(
        dir: PathBuf,
        observations: Arc<dyn CensusObservations>,
        clock: Clock,
    ) -> std::io::Result<Self> {
        fs::create_dir_all(&dir)?;
        let now = clock();
        prune(&dir, now)?;
        let (writes, receiver) = mpsc::unbounded_channel();
        tokio::spawn(write_rows(
            dir.clone(),
            Arc::clone(&observations),
            Arc::clone(&clock),
            receiver,
        ));
        let census = Self {
            dir,
            observations,
            clock,
            state: Mutex::new(CensusState {
                day: Day::new(utc_date(now)),
                week: Week::new(week_start(now)),
            }),
            writes,
        };
        census.tick();
        Ok(census)
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, CensusState> {
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Close the day, and the week with it, when the clock has passed them;
    /// the peers still connected seed the new day and week, since a held
    /// connection opens and identifies no more.
    fn roll(&self, state: &mut CensusState) {
        let now = (self.clock)();
        let today = utc_date(now);
        if today == state.day.date {
            return;
        }
        let week_ended = week_start(now) != state.week.start;
        let weekly = week_ended.then_some(state.week.peers.len());
        let ended = std::mem::replace(&mut state.day, Day::new(today));
        if week_ended {
            state.week = Week::new(week_start(now));
        }
        for peer_id in self.observations.connected_peer_ids() {
            let peer = state.week.hash(&peer_id);
            state.day.peers.insert(peer.clone());
            state.week.peers.insert(peer);
        }
        let _ = self.writes.send(Write::Closed {
            row: ended.row(true),
            weekly,
        });
    }

    /// A connection a peer opened.
    pub fn observe_connection(&self, peer_id: &str) {
        let mut state = self.lock();
        self.roll(&mut state);
        let peer = state.week.hash(peer_id);
        state.day.peers.insert(peer.clone());
        state.week.peers.insert(peer);
    }

    /// A peer's identify agent, which names its version and network mode.
    pub fn observe_identify(&self, peer_id: &str, agent: Option<&str>) {
        let mut state = self.lock();
        self.roll(&mut state);
        let peer = state.week.hash(peer_id);
        state.day.peers.insert(peer.clone());
        state.week.peers.insert(peer.clone());
        state.day.agents.insert(peer, parse_agent(agent));
    }

    /// A library whose announcement verified.
    pub fn observe_library(&self, library_address: &str) {
        let mut state = self.lock();
        self.roll(&mut state);
        let library = state.week.hash(library_address);
        state.day.libraries.insert(library);
    }

    /// A sample of the connected peer count, every five minutes; it closes
    /// the day first if the day has ended.
    pub fn tick(&self) {
        let mut state = self.lock();
        self.roll(&mut state);
        let connected = self.observations.connected_peer_ids().len() as u64;
        state.day.samples.push(connected);
    }

    /// Wait for every row queued so far to be written.
    pub async fn flush(&self) {
        let (done, written) = oneshot::channel();
        if self.writes.send(Write::Flush(done)).is_ok() {
            let _ = written.await;
        }
    }

    /// The row for a date: today's in progress, or the last complete row
    /// written for an earlier day (or its last row, when none is complete).
    pub async fn read_row(&self, date: Option<&str>) -> Option<Value> {
        let date = {
            let mut state = self.lock();
            self.roll(&mut state);
            let date = date.map(str::to_owned).unwrap_or_else(|| state.day.date.clone());
            if !is_date(&date) {
                return None;
            }
            if date == state.day.date {
                let mut row = state.day.row(false);
                row.insert("rendezvous_address_count".into(), Value::Null);
                return Some(Value::Object(row));
            }
            date
        };
        self.flush().await;
        let text = fs::read_to_string(self.dir.join(format!("{date}.jsonl"))).ok()?;
        let rows: Vec<Value> = text
            .lines()
            .filter(|line| !line.is_empty())
            .filter_map(|line| serde_json::from_str(line).ok())
            .collect();
        rows.iter()
            .rev()
            .find(|row| row["complete"] == true)
            .or_else(|| rows.last())
            .cloned()
    }

    /// Append the day's partial row at stop, after every row queued before.
    pub async fn stop(&self) {
        {
            let mut state = self.lock();
            self.roll(&mut state);
            let mut row = state.day.row(false);
            row.insert("rendezvous_address_count".into(), Value::Null);
            let _ = self.writes.send(Write::Partial(row));
        }
        self.flush().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_weeks_and_agents() {
        assert_eq!(utc_date(0), "1970-01-01");
        // 2026-11-30 is a Monday; 2026-12-06 the Sunday ending its week.
        let monday = 1_796_000_000_000 - 1_796_000_000_000 % DAY_MS;
        assert_eq!(utc_date(monday), "2026-11-30");
        assert_eq!(week_start(monday + 6 * DAY_MS), "2026-11-30");
        assert_eq!(week_start(monday + 7 * DAY_MS), "2026-12-07");
        assert_eq!(
            parse_agent(Some("record-node/2.2 (masked)")),
            ("record-node/2.2".to_owned(), Some("masked".to_owned()))
        );
        assert_eq!(parse_agent(Some("go-ipfs/0.1")).0, "other");
        assert_eq!(median(&[1, 2, 3, 4]), 3);
    }

    struct Quiet;

    impl CensusObservations for Quiet {
        fn connected_peer_ids(&self) -> Vec<String> {
            Vec::new()
        }

        fn rendezvous_address_count(&self) -> BoxFuture<'static, Option<u64>> {
            async { None }.boxed()
        }
    }

    #[tokio::test]
    async fn writes_a_partial_row_at_stop_and_reads_today() {
        let temp = tempfile::tempdir().unwrap();
        let census = Census::start(temp.path().join("census"), Arc::new(Quiet)).unwrap();
        let today = census.read_row(None).await.unwrap();
        assert_eq!(today["complete"], false);
        assert_eq!(today["distinct_peer_count"], 0);
        census.observe_identify("peer-a", Some("record-node/2.2 (masked)"));
        census.observe_library("/record/x/library");
        let today = census.read_row(None).await.unwrap();
        assert_eq!(today["distinct_peer_count"], 1);
        assert_eq!(today["masked_peer_count"], 1);
        assert_eq!(today["announced_library_count"], 1);
        census.stop().await;
        let names: Vec<_> = fs::read_dir(temp.path().join("census")).unwrap().collect();
        assert_eq!(names.len(), 1);
    }
}
