//! One library's replication state (§5.4): its topic's heads publisher and
//! receiver, the fetch traversal, the merge queue, the heads received while
//! paused, and the content payloads no peer has served yet. Pause keeps the
//! oplog open and only stops publishing and new fetches (§5.4.4); fetch
//! failures never touch the oplog (§5.4.5).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use record_core::access_control::ResolvedAcChain;
use record_core::entry::decode_signed_entry;
use record_core::oplog::check_entry;

use super::heads::{HeadsPublisher, HeadsReceiver};
use super::traversal::{Fetched, MergeQueue, Traversal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Running,
    Paused,
}

pub struct LibraryReplicator {
    pub chain: ResolvedAcChain,
    pub phase: Phase,
    pub publisher: HeadsPublisher,
    pub receiver: HeadsReceiver,
    pub traversal: Traversal,
    pub merges: MergeQueue,
    /// Heads received while paused; resume enqueues them after the
    /// unresolved entries, since their sender will not repeat them unasked.
    pub deferred: BTreeSet<String>,
    /// Entry hash to the content payload CID no peer has served yet.
    pub missing_content: BTreeMap<String, String>,
    /// Payload fetches in flight.
    pub fetching_content: BTreeSet<String>,
    /// The last progress reported, to report only changes.
    pub reported: Option<(usize, usize)>,
}

impl LibraryReplicator {
    pub fn new(chain: ResolvedAcChain, concurrency: usize, heads_interval: Duration, paused: bool) -> Self {
        let mut publisher = HeadsPublisher::new(heads_interval);
        if paused {
            publisher.pause();
        }
        let mut traversal = Traversal::new(concurrency);
        if paused {
            traversal.pause();
        }
        Self {
            chain,
            phase: if paused { Phase::Paused } else { Phase::Running },
            publisher,
            receiver: HeadsReceiver::default(),
            traversal,
            merges: MergeQueue::default(),
            deferred: BTreeSet::new(),
            missing_content: BTreeMap::new(),
            fetching_content: BTreeSet::new(),
            reported: None,
        }
    }

    pub fn is_running(&self) -> bool {
        self.phase == Phase::Running
    }

    /// A fetched entry must hash to the CID it was fetched by and pass
    /// every check the entry alone decides; the clock and a capability need
    /// its causal past, so the merge checks those once its next have landed
    /// (§5.4.2 item 5). The children to enqueue are its next and refs.
    pub fn verify_fetched(&self, hash: &str, bytes: Vec<u8>) -> Option<(Fetched, Vec<String>)> {
        let hashed = decode_signed_entry(&bytes).ok()?;
        if hashed.hash != hash {
            return None;
        }
        check_entry(&hashed, &self.chain).ok()?;
        let next = hashed.entry.next.clone();
        let mut children = next.clone();
        children.extend(hashed.entry.refs.iter().cloned());
        Some((
            Fetched {
                hash: hash.to_owned(),
                next,
                bytes,
            },
            children,
        ))
    }
}
