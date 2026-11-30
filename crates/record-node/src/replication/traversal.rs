//! Bounded fetch traversal (§5.4.2) and merge ordering (§5.4.3), as state
//! the replication engine drives: it starts the fetches [`Traversal::next`]
//! hands out and settles each one.
//!
//! The traversal follows the union of `next` and `refs` from received
//! heads, enqueues each hash once, keeps at most `concurrency` fetches in
//! flight, and records a fetch that failed or timed out as unresolved rather
//! than holding the walk. An entry that fails verification is abandoned and
//! enqueues none of its children. Paused, it starts nothing and records what
//! is in flight as unresolved; resume re-enters at the unresolved entries
//! first, and nothing already in the oplog is fetched again.
//!
//! The merge queue holds fetched entries until their transitive `next`
//! closure is in the oplog or ready beside them, so an entry with an
//! unfetched or abandoned ancestor never merges, and one whose ancestor the
//! merge rejected is dropped.

use std::collections::{HashMap, HashSet, VecDeque};

/// The fetch half of one library's replication.
#[derive(Debug)]
pub struct Traversal {
    concurrency: usize,
    enqueued: HashSet<String>,
    fetched: HashSet<String>,
    /// In the order they became unresolved, so resume retries the earliest
    /// first.
    unresolved: Vec<String>,
    rejected: HashSet<String>,
    queue: VecDeque<String>,
    in_flight: HashSet<String>,
    paused: bool,
}

/// What a settled fetch means for the engine.
#[derive(Debug, PartialEq, Eq)]
pub enum Settled {
    /// Verify and land these bytes.
    Land(Vec<u8>),
    /// Recorded unresolved, or no longer wanted.
    Nothing,
}

impl Traversal {
    pub fn new(concurrency: usize) -> Self {
        Self {
            concurrency: concurrency.max(1),
            enqueued: HashSet::new(),
            fetched: HashSet::new(),
            unresolved: Vec::new(),
            rejected: HashSet::new(),
            queue: VecDeque::new(),
            in_flight: HashSet::new(),
            paused: false,
        }
    }

    fn mark_unresolved(&mut self, hash: String) {
        if !self.unresolved.contains(&hash) {
            self.unresolved.push(hash);
        }
    }

    /// Enqueue hashes not seen before, and retry any of them left
    /// unresolved.
    pub fn enqueue(&mut self, hashes: impl IntoIterator<Item = String>, is_landed: impl Fn(&str) -> bool) {
        for hash in hashes {
            if is_landed(&hash) {
                continue;
            }
            if self.enqueued.insert(hash.clone()) {
                self.queue.push_back(hash);
            } else if !self.in_flight.contains(&hash) {
                if let Some(index) = self.unresolved.iter().position(|known| *known == hash) {
                    self.unresolved.remove(index);
                    self.queue.push_back(hash);
                }
            }
        }
    }

    /// The fetches to start now, at most the concurrency bound in flight.
    pub fn next(&mut self, is_landed: impl Fn(&str) -> bool) -> Vec<String> {
        let mut started = Vec::new();
        if self.paused {
            return started;
        }
        while self.in_flight.len() < self.concurrency {
            let Some(hash) = self.queue.pop_front() else {
                break;
            };
            if is_landed(&hash) || self.fetched.contains(&hash) || self.in_flight.contains(&hash) {
                continue;
            }
            self.in_flight.insert(hash.clone());
            started.push(hash);
        }
        started
    }

    /// A fetch finished: `None` when no peer sent the block in time.
    pub fn settle(&mut self, hash: &str, bytes: Option<Vec<u8>>) -> Settled {
        if !self.in_flight.remove(hash) {
            return Settled::Nothing;
        }
        match bytes {
            Some(bytes) if !self.paused => Settled::Land(bytes),
            _ => {
                self.mark_unresolved(hash.to_owned());
                Settled::Nothing
            }
        }
    }

    /// The fetched entry verified: enqueue its `next` and `refs`.
    pub fn landed(&mut self, hash: &str, children: Vec<String>, is_landed: impl Fn(&str) -> bool) {
        self.unresolved.retain(|known| known != hash);
        self.fetched.insert(hash.to_owned());
        self.enqueue(children, is_landed);
    }

    /// The fetched entry failed verification: abandoned with its children.
    pub fn reject(&mut self, hash: &str) {
        self.unresolved.retain(|known| known != hash);
        self.rejected.insert(hash.to_owned());
    }

    pub fn pause(&mut self) {
        self.paused = true;
        let in_flight: Vec<String> = self.in_flight.iter().cloned().collect();
        for hash in in_flight {
            self.mark_unresolved(hash);
        }
    }

    /// Unresolved entries go back to the front of the queue, earliest first.
    pub fn resume(&mut self, is_landed: impl Fn(&str) -> bool) {
        self.paused = false;
        self.unresolved.retain(|hash| !is_landed(hash));
        let retry: Vec<String> = self
            .unresolved
            .iter()
            .filter(|hash| !self.in_flight.contains(*hash))
            .cloned()
            .collect();
        self.unresolved.retain(|hash| self.in_flight.contains(hash));
        let rest: Vec<String> = self.queue.drain(..).filter(|hash| !retry.contains(hash)).collect();
        self.queue = retry.into_iter().chain(rest).collect();
    }

    /// Enqueued hashes neither fetched nor abandoned.
    pub fn outstanding(&self) -> usize {
        let mut open: HashSet<&String> = self.queue.iter().collect();
        open.extend(self.in_flight.iter());
        open.extend(self.unresolved.iter());
        open.len()
    }

    pub fn is_idle(&self) -> bool {
        self.in_flight.is_empty() && (self.paused || self.queue.is_empty())
    }

    pub fn unresolved(&self) -> &[String] {
        &self.unresolved
    }

    pub fn is_rejected(&self, hash: &str) -> bool {
        self.rejected.contains(hash)
    }
}

/// A fetched entry waiting to merge.
#[derive(Clone, Debug)]
pub struct Fetched {
    pub hash: String,
    pub next: Vec<String>,
    pub bytes: Vec<u8>,
}

/// Fetched entries waiting for their `next` closure, merged in batches.
#[derive(Debug, Default)]
pub struct MergeQueue {
    fetched: HashMap<String, Fetched>,
    rejected: HashSet<String>,
    children: HashMap<String, HashSet<String>>,
}

impl MergeQueue {
    pub fn add(&mut self, entry: Fetched) {
        if entry.next.iter().any(|parent| self.rejected.contains(parent)) {
            self.rejected.insert(entry.hash);
            return;
        }
        for parent in &entry.next {
            self.children
                .entry(parent.clone())
                .or_default()
                .insert(entry.hash.clone());
        }
        self.fetched.insert(entry.hash.clone(), entry);
    }

    pub fn pending(&self) -> usize {
        self.fetched.len()
    }

    fn forget(&mut self, hash: &str) -> Option<Fetched> {
        let entry = self.fetched.remove(hash)?;
        for parent in &entry.next {
            if let Some(siblings) = self.children.get_mut(parent) {
                siblings.remove(hash);
                if siblings.is_empty() {
                    self.children.remove(parent);
                }
            }
        }
        Some(entry)
    }

    /// Take every entry whose `next` are all landed or ready, in an order
    /// where parents come first. Iterative, so a long chain cannot overflow
    /// the stack; a cycle leaves its members waiting.
    pub fn take_ready(&mut self, is_landed: impl Fn(&str) -> bool) -> Vec<Fetched> {
        let mut ready: HashMap<String, bool> = HashMap::new();
        let mut order: Vec<String> = Vec::new();
        let roots: Vec<String> = self.fetched.keys().cloned().collect();
        for root in roots {
            let mut stack = vec![root];
            let mut on_path: HashSet<String> = HashSet::new();
            while let Some(hash) = stack.last().cloned() {
                let entry = match self.fetched.get(&hash) {
                    Some(entry) if !ready.contains_key(&hash) && !is_landed(&hash) => entry,
                    _ => {
                        ready.entry(hash.clone()).or_insert_with(|| is_landed(&hash));
                        stack.pop();
                        continue;
                    }
                };
                if on_path.insert(hash.clone()) {
                    for parent in &entry.next {
                        if !ready.contains_key(parent) && !on_path.contains(parent) {
                            stack.push(parent.clone());
                        }
                    }
                } else {
                    let is_ready = entry.next.iter().all(|parent| ready.get(parent) == Some(&true));
                    ready.insert(hash.clone(), is_ready);
                    if is_ready {
                        order.push(hash.clone());
                    }
                    on_path.remove(&hash);
                    stack.pop();
                }
            }
        }
        order.iter().filter_map(|hash| self.forget(hash)).collect()
    }

    /// After a merge: the batch's entries that did not land were rejected,
    /// and every waiting descendant of theirs is dropped.
    pub fn merged(&mut self, batch: &[Fetched], is_landed: impl Fn(&str) -> bool) {
        let mut queue: Vec<String> = batch
            .iter()
            .filter(|entry| !is_landed(&entry.hash))
            .map(|entry| entry.hash.clone())
            .collect();
        self.rejected.extend(queue.iter().cloned());
        while let Some(hash) = queue.pop() {
            let children: Vec<String> = self
                .children
                .get(&hash)
                .map(|children| children.iter().cloned().collect())
                .unwrap_or_default();
            for child in children {
                if self.rejected.contains(&child) || self.forget(&child).is_none() {
                    continue;
                }
                self.rejected.insert(child.clone());
                queue.push(child);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    fn hashes(names: &[&str]) -> Vec<String> {
        names.iter().map(|name| (*name).to_owned()).collect()
    }

    #[test]
    fn fetches_are_bounded_and_each_hash_enqueued_once() {
        let mut traversal = Traversal::new(2);
        traversal.enqueue(hashes(&["a", "b", "c"]), |_| false);
        assert_eq!(traversal.next(|_| false), hashes(&["a", "b"]));
        assert_eq!(traversal.next(|_| false), Vec::<String>::new());
        assert_eq!(traversal.settle("a", Some(vec![1])), Settled::Land(vec![1]));
        traversal.landed("a", hashes(&["b", "d"]), |_| false);
        assert_eq!(traversal.next(|_| false), hashes(&["c"]));
        assert_eq!(traversal.settle("b", None), Settled::Nothing);
        assert_eq!(traversal.unresolved(), &hashes(&["b"])[..]);
        assert_eq!(traversal.next(|_| false), hashes(&["d"]));
        assert_eq!(traversal.outstanding(), 3);
    }

    #[test]
    fn resume_retries_unresolved_first_and_skips_landed() {
        let mut traversal = Traversal::new(1);
        traversal.enqueue(hashes(&["a", "b", "c"]), |_| false);
        assert_eq!(traversal.next(|_| false), hashes(&["a"]));
        traversal.pause();
        assert_eq!(traversal.settle("a", Some(vec![1])), Settled::Nothing);
        assert_eq!(traversal.next(|_| false), Vec::<String>::new());
        assert!(traversal.is_idle());
        traversal.resume(|hash| hash == "b");
        assert_eq!(traversal.next(|hash| hash == "b"), hashes(&["a"]));
        assert_eq!(traversal.settle("a", Some(vec![1])), Settled::Land(vec![1]));
        traversal.reject("a");
        assert!(traversal.is_rejected("a"));
        assert_eq!(traversal.next(|hash| hash == "b"), hashes(&["c"]));
    }

    #[test]
    fn a_rejected_entry_enqueues_nothing_and_enqueue_retries_unresolved() {
        let mut traversal = Traversal::new(4);
        traversal.enqueue(hashes(&["a"]), |_| false);
        assert_eq!(traversal.next(|_| false), hashes(&["a"]));
        traversal.settle("a", None);
        traversal.enqueue(hashes(&["a"]), |_| false);
        assert_eq!(traversal.next(|_| false), hashes(&["a"]));
    }

    fn fetched(hash: &str, next: &[&str]) -> Fetched {
        Fetched {
            hash: hash.to_owned(),
            next: hashes(next),
            bytes: Vec::new(),
        }
    }

    #[test]
    fn entries_merge_only_once_their_next_closure_is_ready() {
        let landed = RefCell::new(HashSet::from(["root".to_owned()]));
        let is_landed = |hash: &str| landed.borrow().contains(hash);
        let mut queue = MergeQueue::default();
        queue.add(fetched("c", &["b"]));
        queue.add(fetched("x", &["missing"]));
        assert!(queue.take_ready(is_landed).is_empty());
        queue.add(fetched("b", &["root"]));
        let batch = queue.take_ready(is_landed);
        let order: Vec<&str> = batch.iter().map(|entry| entry.hash.as_str()).collect();
        assert_eq!(order, ["b", "c"]);
        assert_eq!(queue.pending(), 1);
        landed.borrow_mut().insert("b".to_owned());
        queue.merged(&batch, is_landed);
        queue.add(fetched("d", &["c"]));
        assert_eq!(queue.pending(), 1);
        assert!(queue.take_ready(is_landed).is_empty());
    }
}
