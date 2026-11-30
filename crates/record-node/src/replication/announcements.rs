//! Announcements on `RECORD` (§5.3.3): one when this node joins the topic,
//! and one when a remote peer joins it, at most one per join per
//! `announce_interval_ms` per target peer, with simultaneous joins batched
//! into one message. Library state changes are never announced here. A
//! received announcement is an untrusted hint until its AC chain resolves
//! and its entries verify (§5.3.4); `verify` does that over the local
//! blocks once the chain objects are fetched.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use libp2p::PeerId;
use record_core::entry::HashedEntry;
use record_core::identity_record::ProfileRecord;
use record_core::message::{verify_announced_library, verify_announced_profile, AnnouncedLibrary, VerifiedLibrary};
use serde_json::Value;

use super::content::resolve_chain;
use crate::net::NetworkHandle;
use crate::peer::Peer;

/// When the next announcement goes out.
#[derive(Debug)]
pub struct Announcer {
    interval: Duration,
    last_announced: HashMap<PeerId, Instant>,
    joined: HashSet<PeerId>,
    due: bool,
}

impl Announcer {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_announced: HashMap::new(),
            joined: HashSet::new(),
            due: false,
        }
    }

    /// This node joined `RECORD`.
    pub fn announce_self(&mut self) {
        self.due = true;
    }

    /// A remote peer joined `RECORD`: announce to it unless it was
    /// announced to within the interval.
    pub fn peer_joined(&mut self, peer_id: PeerId, now: Instant) {
        if self
            .last_announced
            .get(&peer_id)
            .is_some_and(|last| now.duration_since(*last) < self.interval)
        {
            return;
        }
        self.joined.insert(peer_id);
        self.due = true;
    }

    /// Whether one announcement goes out now for every join batched since
    /// the last.
    pub fn take_due(&mut self, now: Instant) -> bool {
        if !self.due {
            return false;
        }
        self.due = false;
        for peer_id in self.joined.drain() {
            self.last_announced.insert(peer_id, now);
        }
        self.last_announced
            .retain(|_, last| now.duration_since(*last) < self.interval);
        true
    }
}

/// What one received announcement verified to.
pub struct Verified {
    pub from: PeerId,
    /// Each library whose chain resolved, in announcement order.
    pub libraries: Vec<(String, VerifiedLibrary)>,
    pub profiles: Vec<(HashedEntry, ProfileRecord)>,
}

/// §5.3.4 for one announcement: one library at a time, so a hostile
/// announcement costs fetches serially; each chain object not stored is
/// fetched under `timeout`. A profile is kept only for the single key of
/// some verified library's write list (§5.3.2).
pub async fn verify(
    peer: &Peer,
    network: &NetworkHandle,
    from: PeerId,
    hints: Vec<AnnouncedLibrary>,
    profiles: Vec<Value>,
    timeout: Duration,
) -> Verified {
    let mut libraries = Vec::new();
    let mut owners = HashSet::new();
    for hint in hints {
        if resolve_chain(peer, network, &hint.address, timeout).await.is_none() {
            continue;
        }
        let verified = {
            let state = peer.lock();
            verify_announced_library(&hint, |cid| state.store.blocks.get(cid).ok().flatten())
        };
        if let Some(library) = verified {
            if let [owner] = library.chain.write_list() {
                owners.insert(owner.clone());
            }
            libraries.push((hint.address, library));
        }
    }
    let profiles = profiles
        .iter()
        .filter_map(verify_announced_profile)
        .filter(|(hashed, _)| owners.contains(&hashed.entry.key))
        .collect();
    Verified {
        from,
        libraries,
        profiles,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn joins_batch_and_each_target_is_limited_per_interval() {
        let start = Instant::now();
        let interval = Duration::from_secs(5);
        let mut announcer = Announcer::new(interval);
        assert!(!announcer.take_due(start));
        let (first, second) = (PeerId::random(), PeerId::random());
        announcer.peer_joined(first, start);
        announcer.peer_joined(second, start);
        assert!(announcer.take_due(start));
        assert!(!announcer.take_due(start));
        announcer.peer_joined(first, start + Duration::from_secs(4));
        assert!(!announcer.take_due(start + Duration::from_secs(4)));
        announcer.peer_joined(first, start + interval);
        assert!(announcer.take_due(start + interval));
        announcer.announce_self();
        assert!(announcer.take_due(start + interval));
    }
}
