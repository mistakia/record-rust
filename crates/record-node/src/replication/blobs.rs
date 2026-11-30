//! The blob keeper's schedule (§4.6.1, §4.6.2, §5.4.6): which audio,
//! artwork and avatar blobs are wanted, by which libraries or by a pin
//! record, and when each is fetched. At most a fixed number fetch at once,
//! each under `blob_fetch_timeout_ms`; one that fails is retried under
//! backoff from 30 s doubling to 30 min, so a blob no peer serves never
//! stalls the log or another blob. A blob only paused libraries want waits
//! until one resumes; a pin applies regardless.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::time::{Duration, Instant};

pub const RETRY_FIRST: Duration = Duration::from_secs(30);
pub const RETRY_MAX: Duration = Duration::from_secs(30 * 60);

/// The backoff before attempt `attempts + 1`.
pub fn backoff(attempts: u32) -> Duration {
    let factor = 1u32 << attempts.saturating_sub(1).min(16);
    RETRY_FIRST.saturating_mul(factor).min(RETRY_MAX)
}

#[derive(Clone, Debug)]
pub struct Job {
    pub cid: String,
    pub libraries: BTreeSet<String>,
    pub pinned: bool,
    attempts: u32,
    retry_at: Option<Instant>,
}

#[derive(Debug)]
pub struct BlobKeeper {
    concurrency: usize,
    jobs: HashMap<String, Job>,
    ready: VecDeque<String>,
    running: HashSet<String>,
}

impl BlobKeeper {
    pub fn new(concurrency: usize) -> Self {
        Self {
            concurrency: concurrency.max(1),
            jobs: HashMap::new(),
            ready: VecDeque::new(),
            running: HashSet::new(),
        }
    }

    /// A library's policy, or a pin record, wants a blob not stored.
    pub fn want(&mut self, cid: &str, library: Option<&str>, pinned: bool) {
        let job = self.jobs.entry(cid.to_owned()).or_insert_with(|| {
            self.ready.push_back(cid.to_owned());
            Job {
                cid: cid.to_owned(),
                libraries: BTreeSet::new(),
                pinned: false,
                attempts: 0,
                retry_at: None,
            }
        });
        if let Some(library) = library {
            job.libraries.insert(library.to_owned());
        }
        job.pinned |= pinned;
    }

    /// A library stops wanting blobs: unlinked, or no longer keeping them.
    pub fn forget_library(&mut self, library: &str) {
        self.jobs.retain(|_, job| {
            job.libraries.remove(library);
            job.pinned || !job.libraries.is_empty()
        });
    }

    pub fn unpinned(&mut self, cid: &str) {
        if let Some(job) = self.jobs.get_mut(cid) {
            job.pinned = false;
            if job.libraries.is_empty() {
                self.jobs.remove(cid);
            }
        }
    }

    /// The blobs to fetch now: due, wanted by a pin or a library not
    /// paused, and within the concurrency bound.
    pub fn next(&mut self, now: Instant, is_paused: impl Fn(&str) -> bool) -> Vec<Job> {
        let due: Vec<String> = self
            .jobs
            .values()
            .filter(|job| job.retry_at.is_some_and(|at| at <= now))
            .map(|job| job.cid.clone())
            .collect();
        for cid in due {
            if let Some(job) = self.jobs.get_mut(&cid) {
                job.retry_at = None;
            }
            self.ready.push_back(cid);
        }
        let mut started = Vec::new();
        let mut waiting = Vec::new();
        while self.running.len() < self.concurrency {
            let Some(cid) = self.ready.pop_front() else {
                break;
            };
            let Some(job) = self.jobs.get(&cid) else {
                continue;
            };
            if self.running.contains(&cid) || job.retry_at.is_some() {
                continue;
            }
            if !job.pinned && job.libraries.iter().all(|library| is_paused(library)) {
                waiting.push(cid);
                continue;
            }
            self.running.insert(cid);
            started.push(job.clone());
        }
        self.ready.extend(waiting);
        started
    }

    /// A fetch finished: the job to land when it succeeded, else it waits
    /// out its backoff.
    pub fn finished(&mut self, cid: &str, ok: bool, now: Instant) -> Option<Job> {
        self.running.remove(cid);
        if ok {
            return self.jobs.remove(cid);
        }
        if let Some(job) = self.jobs.get_mut(cid) {
            job.attempts += 1;
            job.retry_at = Some(now + backoff(job.attempts));
        }
        None
    }

    /// A peer joined or replication resumed: retry everything waiting.
    pub fn retry(&mut self) {
        for job in self.jobs.values_mut() {
            if job.retry_at.take().is_some() {
                self.ready.push_back(job.cid.clone());
            }
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.jobs.values().filter_map(|job| job.retry_at).min()
    }

    pub fn is_idle(&self) -> bool {
        self.running.is_empty() && self.ready.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_doubles_from_30_seconds_to_30_minutes() {
        assert_eq!(backoff(1), Duration::from_secs(30));
        assert_eq!(backoff(2), Duration::from_secs(60));
        assert_eq!(backoff(6), Duration::from_secs(960));
        assert_eq!(backoff(7), RETRY_MAX);
        assert_eq!(backoff(40), RETRY_MAX);
    }

    #[test]
    fn fetches_are_bounded_paused_libraries_wait_and_failures_back_off() {
        let now = Instant::now();
        let mut keeper = BlobKeeper::new(2);
        keeper.want("a", Some("paused"), false);
        keeper.want("b", Some("running"), false);
        keeper.want("c", None, true);
        keeper.want("d", Some("running"), false);
        let paused = |library: &str| library == "paused";
        let started: Vec<String> = keeper.next(now, paused).into_iter().map(|job| job.cid).collect();
        assert_eq!(started, ["b", "c"]);
        assert!(keeper.next(now, paused).is_empty());
        assert_eq!(keeper.finished("b", true, now).unwrap().libraries.len(), 1);
        assert!(keeper.finished("c", false, now).is_none());
        assert_eq!(keeper.deadline(), Some(now + RETRY_FIRST));
        let started: Vec<String> = keeper.next(now, paused).into_iter().map(|job| job.cid).collect();
        assert_eq!(started, ["d"]);
        keeper.finished("d", true, now);
        keeper.retry();
        let started: Vec<String> = keeper.next(now, |_| false).into_iter().map(|job| job.cid).collect();
        assert_eq!(started.len(), 2);
        assert!(started.contains(&"a".to_owned()) && started.contains(&"c".to_owned()));
    }
}
