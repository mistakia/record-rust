//! `GET /audio/{cid}` streams only the leaves a range covers: the root and
//! the internal nodes on the way are read to find them, and each leaf is
//! read as the body asks for it, so neither a range nor a full GET holds the
//! blob in memory. The sniff and the range's first bytes are read before the
//! status goes out, so either one unreadable is a 404; a block lost after
//! that cuts the transfer short of its Content-Length.

use std::sync::Arc;

use axum::body::{Body, Bytes};
use futures::Stream;
use record_core::content_id::{DAG_PB_CODEC, RAW_CODEC};
use rust_unixfs::file::visit::{Cache, FileVisit, IdleFileVisit};

use crate::peer::Peer;
use crate::store::unixfs::parse_any_cid;

/// The bytes `start..end` (end exclusive) of a stored file, as a body whose
/// first chunk is already read; `None` when the root or that first chunk is
/// missing or malformed.
pub fn range_body(peer: &Arc<Peer>, cid: &str, start: u64, end: u64) -> Option<Body> {
    let cid = parse_any_cid(cid)?;
    let root = peer.lock().store.blocks.get_cid(&cid).ok()??;
    let visit = IdleFileVisit::default().with_target_range(start..end);
    match cid.codec() {
        RAW_CODEC => Some(Body::from(visit.start_from_raw(&root).0.to_vec())),
        DAG_PB_CODEC => {
            let (content, _, _, next) = visit.start(&root).ok()?;
            let mut first = content.to_vec();
            let mut walk = Walk {
                peer: Arc::clone(peer),
                next,
                cache: None,
            };
            while first.is_empty() && walk.next.is_some() {
                first = walk.step().ok()?;
            }
            let rest = leaves(walk);
            let head = futures::stream::once(async move { Ok::<_, std::io::Error>(Bytes::from(first)) });
            Some(Body::from_stream(futures::StreamExt::chain(head, rest)))
        }
        _ => None,
    }
}

struct Walk {
    peer: Arc<Peer>,
    next: Option<FileVisit>,
    cache: Option<Cache>,
}

impl Walk {
    /// Read the next covering leaf and return its bytes in the range.
    fn step(&mut self) -> std::io::Result<Vec<u8>> {
        let lost = |what: &str| std::io::Error::other(format!("audio block {what}"));
        let Some(current) = self.next.take() else {
            return Ok(Vec::new());
        };
        let (link, _) = current.pending_links();
        let block = self
            .peer
            .lock()
            .store
            .blocks
            .get_cid(link)
            .map_err(|error| std::io::Error::other(error.to_string()))?
            .ok_or_else(|| lost("missing"))?;
        let (content, following) = current
            .continue_walk(&block, &mut self.cache)
            .map_err(|_| lost("malformed"))?;
        let bytes = content.to_vec();
        self.next = following;
        Ok(bytes)
    }
}

/// The remaining leaves, each read off the runtime's worker threads.
fn leaves(walk: Walk) -> impl Stream<Item = std::io::Result<Bytes>> {
    futures::stream::unfold(Some(walk), |walk| async move {
        let mut walk = walk?;
        walk.next.as_ref()?;
        let stepped = tokio::task::spawn_blocking(move || {
            let result = walk.step();
            (walk, result)
        })
        .await;
        match stepped {
            Ok((walk, Ok(bytes))) => Some((Ok(Bytes::from(bytes)), Some(walk))),
            Ok((_, Err(error))) => Some((Err(error), None)),
            Err(error) => Some((Err(std::io::Error::other(error.to_string())), None)),
        }
    })
}
