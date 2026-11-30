//! Heads exchange on a library's topic (§5.4.1). The publisher coalesces
//! every trigger inside one `heads_interval_ms` window into a single heads
//! message, split into `incomplete: true` parts when the set outgrows the
//! size bound. The receiver assembles each sender's parts and hands on only
//! complete snapshots.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use libp2p::PeerId;
use record_core::message::decode_heads_message;

/// A cap on one sender's pending parts, so a peer that never finishes a
/// batch cannot grow it without bound.
pub const MAX_PENDING_HEADS: usize = 1 << 16;

/// When a library's next heads message goes out.
#[derive(Debug)]
pub struct HeadsPublisher {
    interval: Duration,
    last_sent: Option<Instant>,
    scheduled: Option<Instant>,
    paused: bool,
}

impl HeadsPublisher {
    pub fn new(interval: Duration) -> Self {
        Self {
            interval,
            last_sent: None,
            scheduled: None,
            paused: false,
        }
    }

    /// A publication trigger: first subscribe, a peer join, or a heads
    /// change. A trigger while one is scheduled joins it.
    pub fn trigger(&mut self, now: Instant) {
        if self.paused || self.scheduled.is_some() {
            return;
        }
        let earliest = self.last_sent.map_or(now, |sent| sent + self.interval);
        self.scheduled = Some(earliest.max(now));
    }

    /// Paused, triggers are dropped and a scheduled message is cancelled.
    pub fn pause(&mut self) {
        self.paused = true;
        self.scheduled = None;
    }

    pub fn resume(&mut self) {
        self.paused = false;
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.scheduled
    }

    /// Whether a message is due now; taking it records it as sent.
    pub fn take_due(&mut self, now: Instant) -> bool {
        match self.scheduled {
            Some(at) if at <= now && !self.paused => {
                self.scheduled = None;
                self.last_sent = Some(now);
                true
            }
            _ => false,
        }
    }
}

/// Each sender's parts until a complete snapshot.
#[derive(Debug, Default)]
pub struct HeadsReceiver {
    pending: HashMap<PeerId, Vec<String>>,
}

impl HeadsReceiver {
    /// A complete snapshot once a message without `incomplete` arrives; an
    /// undecodable message changes nothing.
    pub fn receive(&mut self, from: PeerId, data: &[u8]) -> Option<Vec<String>> {
        let message = decode_heads_message(data)?;
        let mut heads = self.pending.remove(&from).unwrap_or_default();
        heads.extend(message.heads);
        if message.incomplete {
            if heads.len() <= MAX_PENDING_HEADS {
                self.pending.insert(from, heads);
            }
            return None;
        }
        Some(heads)
    }

    pub fn forget(&mut self, from: &PeerId) {
        self.pending.remove(from);
    }
}

#[cfg(test)]
mod tests {
    use record_core::message::{encode_heads_batches_within, encode_heads_message};

    use super::*;

    #[test]
    fn triggers_inside_one_interval_coalesce() {
        let start = Instant::now();
        let interval = Duration::from_millis(1000);
        let mut publisher = HeadsPublisher::new(interval);
        publisher.trigger(start);
        publisher.trigger(start + Duration::from_millis(10));
        assert_eq!(publisher.deadline(), Some(start));
        assert!(publisher.take_due(start));
        publisher.trigger(start + Duration::from_millis(100));
        publisher.trigger(start + Duration::from_millis(200));
        assert_eq!(publisher.deadline(), Some(start + interval));
        assert!(!publisher.take_due(start + Duration::from_millis(999)));
        assert!(publisher.take_due(start + interval));
        assert_eq!(publisher.deadline(), None);
    }

    #[test]
    fn a_paused_publisher_drops_triggers() {
        let now = Instant::now();
        let mut publisher = HeadsPublisher::new(Duration::from_secs(1));
        publisher.trigger(now);
        publisher.pause();
        assert_eq!(publisher.deadline(), None);
        publisher.trigger(now);
        assert!(!publisher.take_due(now));
        publisher.resume();
        publisher.trigger(now);
        assert!(publisher.take_due(now));
    }

    #[test]
    fn parts_assemble_into_one_snapshot_per_sender() {
        let heads: Vec<String> = (0..3)
            .map(|index| {
                record_core::content_id::content_id_of_bytes(&record_core::dag_cbor::encode_ipld(
                    &ipld_core::ipld::Ipld::Integer(index),
                ))
            })
            .collect();
        let parts = encode_heads_batches_within(&heads, 200);
        assert!(parts.len() > 1);
        let mut receiver = HeadsReceiver::default();
        let sender = PeerId::random();
        let other = PeerId::random();
        for part in &parts[..parts.len() - 1] {
            assert_eq!(receiver.receive(sender, part), None);
        }
        assert_eq!(
            receiver.receive(other, &encode_heads_message(&[], false)),
            Some(Vec::new())
        );
        assert_eq!(receiver.receive(sender, parts.last().unwrap()), Some(heads));
        assert_eq!(receiver.receive(sender, b"not json"), None);
    }
}
