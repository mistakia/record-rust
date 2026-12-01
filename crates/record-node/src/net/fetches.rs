//! The block fetches the driver has open, one bitswap query per CID.
//!
//! Beetswap answers a get it cannot serve from the store by wanting the
//! CID from peers, and stores an arriving block on a task of its own. A
//! second get for the same CID whose store read misses before that write
//! lands wants the CID again, but beetswap still holds the peer's state
//! for it as received and never asks that peer again: the get waits for
//! its whole timeout. Chain loads and announcement checks ask for the
//! same chain objects moments apart, so a slow host loses a linked
//! library's chain that way. Every ask for a CID therefore waits on one
//! query, and the CID stays open until its block is verified and stored,
//! so no get for it reaches beetswap before a store read can find it.

use std::collections::HashMap;
use std::time::Instant;

use beetswap::QueryId;
use record_core::Cid;
use tokio::sync::oneshot;

pub type BlockReply = oneshot::Sender<Option<Vec<u8>>>;

/// One CID's waiters, and its query until the block arrives.
struct Fetch {
    query: Option<QueryId>,
    waiters: Vec<(Instant, BlockReply)>,
}

#[derive(Default)]
pub struct Fetches {
    by_cid: HashMap<Cid, Fetch>,
    queries: HashMap<QueryId, Cid>,
}

impl Fetches {
    /// Adds a waiter for a CID; true when no fetch for it is open, so the
    /// caller starts a query and hands it to [`Fetches::queried`].
    pub fn wait(&mut self, cid: Cid, deadline: Instant, reply: BlockReply) -> bool {
        match self.by_cid.get_mut(&cid) {
            Some(fetch) => {
                fetch.waiters.push((deadline, reply));
                false
            }
            None => {
                self.by_cid.insert(
                    cid,
                    Fetch {
                        query: None,
                        waiters: vec![(deadline, reply)],
                    },
                );
                true
            }
        }
    }

    pub fn queried(&mut self, cid: Cid, query: QueryId) {
        if let Some(fetch) = self.by_cid.get_mut(&cid) {
            fetch.query = Some(query);
            self.queries.insert(query, cid);
        }
    }

    /// A query's block arrived: its CID, which stays open while the block
    /// is stored.
    pub fn answered(&mut self, query: QueryId) -> Option<Cid> {
        let cid = self.queries.remove(&query)?;
        if let Some(fetch) = self.by_cid.get_mut(&cid) {
            fetch.query = None;
        }
        Some(cid)
    }

    /// A query failed: its waiters get nothing.
    pub fn failed(&mut self, query: QueryId) {
        if let Some(cid) = self.queries.remove(&query) {
            self.landed(cid, None);
        }
    }

    /// A CID's block is stored (or failed to verify): every waiter gets it.
    pub fn landed(&mut self, cid: Cid, bytes: Option<Vec<u8>>) {
        if let Some(fetch) = self.by_cid.remove(&cid) {
            for (_, reply) in fetch.waiters {
                let _ = reply.send(bytes.clone());
            }
        }
    }

    /// Answers each waiter past its deadline or gone with nothing, and
    /// closes each fetch left with no waiter; the queries to cancel.
    pub fn expire(&mut self, now: Instant) -> Vec<QueryId> {
        let mut cancelled = Vec::new();
        self.by_cid.retain(|_, fetch| {
            let (expired, waiting): (Vec<_>, Vec<_>) = std::mem::take(&mut fetch.waiters)
                .into_iter()
                .partition(|(deadline, reply)| *deadline <= now || reply.is_closed());
            for (_, reply) in expired {
                let _ = reply.send(None);
            }
            fetch.waiters = waiting;
            if !fetch.waiters.is_empty() {
                return true;
            }
            cancelled.extend(fetch.query);
            false
        });
        for query in &cancelled {
            self.queries.remove(query);
        }
        cancelled
    }
}
