//! Blocks fetched from peers outside the log walk (§5.4.6): a library's AC
//! chain, a whole UnixFS file for the blob keeper, and the blocks an audio
//! or image request needs, each from the local store first. A request's
//! waits on peers share one budget (`audio_fetch_timeout_ms`, chapter 8
//! §8.6.5a), so only the waits count. Blocks fetched for a request are never
//! pinned: they sit in a byte-capped cache, evicted least recently used
//! first unless a pin has since covered them.

use std::collections::HashMap;
use std::ops::Range;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use futures::StreamExt;
use indexmap::IndexMap;
use record_core::access_control::{resolve_ac_chain, ResolvedAcChain};
use record_core::content_id::{DAG_PB_CODEC, RAW_CODEC};
use record_core::Cid;
use rust_unixfs::file::visit::IdleFileVisit;

use crate::index::links_of;
use crate::net::NetworkHandle;
use crate::peer::Peer;
use crate::store::unixfs::parse_any_cid;

/// Leaves of one file fetched at once.
const FILE_FETCH_CONCURRENCY: usize = 16;

fn local_block(peer: &Peer, cid: &Cid) -> Option<Vec<u8>> {
    peer.lock().store.blocks.get_cid(cid).ok().flatten()
}

fn has_block(peer: &Peer, cid: &Cid) -> bool {
    peer.lock().store.blocks.has_cid(cid)
}

/// Resolve a library's AC chain, fetching each chain object not stored
/// from peers, at most `timeout` per object.
pub async fn resolve_chain(
    peer: &Peer,
    network: &NetworkHandle,
    address: &str,
    timeout: Duration,
) -> Option<ResolvedAcChain> {
    // The chain is three objects deep, so a fourth pass finds them all.
    for _ in 0..4 {
        let mut missing: Option<String> = None;
        let resolved = {
            let state = peer.lock();
            resolve_ac_chain(address, |cid| match state.store.blocks.get(cid) {
                Ok(Some(bytes)) => Some(bytes),
                _ => {
                    missing.get_or_insert_with(|| cid.to_owned());
                    None
                }
            })
        };
        match resolved {
            Ok(chain) => return Some(chain),
            Err(_) => {
                let cid = parse_any_cid(&missing?)?;
                network.fetch_block(cid, timeout).await?;
            }
        }
    }
    None
}

/// Every block of a UnixFS file stored, fetching what is missing by
/// `deadline`; false when a block did not arrive or the file is malformed.
pub async fn fetch_file(peer: &Peer, network: &NetworkHandle, root: &str, deadline: Instant) -> bool {
    let Some(root) = parse_any_cid(root) else {
        return false;
    };
    let mut level = vec![root];
    while !level.is_empty() {
        let fetched = futures::stream::iter(level.into_iter().map(|cid| async move {
            if cid.codec() == RAW_CODEC && has_block(peer, &cid) {
                return Some(Vec::new());
            }
            let bytes = match local_block(peer, &cid) {
                Some(bytes) => bytes,
                None => {
                    let left = deadline.saturating_duration_since(Instant::now());
                    if left.is_zero() {
                        return None;
                    }
                    network.fetch_block(cid, left).await?
                }
            };
            links_of(&cid, &bytes).ok()
        }))
        .buffer_unordered(FILE_FETCH_CONCURRENCY)
        .collect::<Vec<_>>()
        .await;
        let mut next = Vec::new();
        for links in fetched {
            let Some(links) = links else {
                return false;
            };
            next.extend(links);
        }
        level = next;
    }
    true
}

/// One request's allowance of time spent waiting on peers.
pub struct PeerWait {
    remaining: Duration,
}

impl PeerWait {
    pub fn new(budget: Duration) -> Self {
        Self { remaining: budget }
    }

    async fn fetch(&mut self, network: &NetworkHandle, cid: Cid) -> Option<Vec<u8>> {
        if self.remaining.is_zero() {
            return None;
        }
        let started = Instant::now();
        let fetched = network.fetch_block(cid, self.remaining).await;
        self.remaining = self.remaining.saturating_sub(started.elapsed());
        fetched
    }
}

/// Fetched blocks no pin asked for, by CID with their sizes, least recently
/// used first. The ledger lives in the pin index too, so blocks fetched
/// before a restart still count against the bound and are evicted in turn.
pub struct BlockCache {
    max_bytes: u64,
    blocks: Mutex<Ledger>,
}

#[derive(Default)]
struct Ledger {
    order: IndexMap<String, u64>,
    total: u64,
    next_use: i64,
    /// Uses not yet written to the pin index: CID to size and use.
    unwritten: HashMap<String, (u64, i64)>,
}

impl Ledger {
    fn used(&mut self, cid: &str, size: u64) {
        if let Some(old) = self.order.shift_remove(cid) {
            self.total -= old;
        }
        self.order.insert(cid.to_owned(), size);
        self.total += size;
        self.unwritten.insert(cid.to_owned(), (size, self.next_use));
        self.next_use += 1;
    }
}

impl BlockCache {
    /// The cache as the pin index last recorded it, trimmed to `max_bytes`.
    pub fn open(max_bytes: u64, peer: &Peer) -> Self {
        let recorded = peer.lock().indexes.pins.fetched_blocks().unwrap_or_default();
        let mut ledger = Ledger::default();
        for (cid, size, used) in recorded {
            ledger.order.insert(cid, size);
            ledger.total += size;
            ledger.next_use = ledger.next_use.max(used + 1);
        }
        let cache = Self {
            max_bytes,
            blocks: Mutex::new(ledger),
        };
        cache.trim(peer);
        cache
    }

    fn ledger(&self) -> std::sync::MutexGuard<'_, Ledger> {
        self.blocks.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn touch(&self, cid: &str) {
        let mut ledger = self.ledger();
        if let Some(&size) = ledger.order.get(cid) {
            ledger.used(cid, size);
        }
    }

    fn remember(&self, cid: &str, size: u64) {
        self.ledger().used(cid, size);
    }

    /// Evict the least recently used blocks past the cap and write the
    /// ledger's changes; a block a pin now covers leaves the cache but
    /// stays stored.
    fn trim(&self, peer: &Peer) {
        let (used, evicted) = {
            let mut ledger = self.ledger();
            let mut evicted = Vec::new();
            while ledger.total > self.max_bytes {
                let Some((cid, size)) = ledger.order.shift_remove_index(0) else {
                    break;
                };
                ledger.total -= size;
                ledger.unwritten.remove(&cid);
                evicted.push(cid);
            }
            let used: Vec<(String, u64, i64)> = ledger
                .unwritten
                .drain()
                .map(|(cid, (size, used))| (cid, size, used))
                .collect();
            (used, evicted)
        };
        if used.is_empty() && evicted.is_empty() {
            return;
        }
        let state = peer.lock();
        for cid in &evicted {
            let _ = state.indexes.pins.evict(&state.store.blocks, cid);
        }
        let _ = state.indexes.pins.record_fetched(&used, &evicted);
    }

    pub fn cached_bytes(&self) -> u64 {
        self.ledger().total
    }
}

/// Make the blocks of a UnixFS file that cover `range` (all of it with
/// none) local, fetching what is missing within the request's wait budget.
/// False when one did not arrive or the file is malformed.
pub async fn fetch_range(
    peer: &Peer,
    network: &NetworkHandle,
    cache: &BlockCache,
    cid: &str,
    range: Option<Range<u64>>,
    wait: &mut PeerWait,
) -> bool {
    let Some(root_cid) = parse_any_cid(cid) else {
        return false;
    };
    let get = async |cid: Cid, wait: &mut PeerWait| -> Option<Vec<u8>> {
        let key = cid.to_string();
        if let Some(bytes) = local_block(peer, &cid) {
            cache.touch(&key);
            return Some(bytes);
        }
        let bytes = wait.fetch(network, cid).await?;
        cache.remember(&key, bytes.len() as u64);
        Some(bytes)
    };
    let complete = 'walk: {
        let Some(root) = get(root_cid, wait).await else {
            break 'walk false;
        };
        if root_cid.codec() != DAG_PB_CODEC {
            break 'walk root_cid.codec() == RAW_CODEC;
        }
        let visit = match range {
            Some(range) => IdleFileVisit::default().with_target_range(range),
            None => IdleFileVisit::default(),
        };
        let Ok((_, _, _, mut next)) = visit.start(&root) else {
            break 'walk false;
        };
        let mut visit_cache = None;
        while let Some(current) = next {
            let (link, _) = current.pending_links();
            let Some(block) = get(*link, wait).await else {
                break 'walk false;
            };
            match current.continue_walk(&block, &mut visit_cache) {
                Ok((_, following)) => next = following,
                Err(_) => break 'walk false,
            }
        }
        true
    };
    cache.trim(peer);
    complete
}

/// The node's on-demand fetches: what the audio and image routes call
/// before reading a blob locally.
pub struct OnDemand {
    pub network: Arc<NetworkHandle>,
    pub cache: BlockCache,
    pub budget: Duration,
}

impl OnDemand {
    /// Make a blob's root and then the ranges `ranges` picks from its size
    /// local, all under one request's wait budget; false when any did not
    /// arrive.
    pub async fn fetch(&self, peer: &Peer, cid: &str, ranges: impl FnOnce(u64) -> Vec<Range<u64>>) -> bool {
        let mut wait = PeerWait::new(self.budget);
        if !fetch_range(peer, &self.network, &self.cache, cid, Some(0..0), &mut wait).await {
            return false;
        }
        let size = {
            let state = peer.lock();
            crate::store::unixfs::file_size(&state.store.blocks, cid)
        };
        let Some(size) = size else {
            return false;
        };
        for range in ranges(size) {
            if !fetch_range(peer, &self.network, &self.cache, cid, Some(range), &mut wait).await {
                return false;
            }
        }
        true
    }
}
