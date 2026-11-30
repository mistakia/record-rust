//! Fetch a UnixFS file (raw leaf or balanced dag-pb) over bitswap and
//! reassemble its bytes.

use crate::net::session::{Session, MAX_BLOCKS_PER_FETCH};
use anyhow::{anyhow, Result};
use record_core::content_id::{DAG_PB_CODEC, RAW_CODEC};
use record_core::Cid;
use rust_unixfs::file::visit::IdleFileVisit;
use std::collections::HashMap;
use std::time::Duration;

pub async fn fetch_file(session: &mut Session, root: Cid, timeout: Duration) -> Result<Vec<u8>> {
    let root_block = session
        .fetch_blocks(&[root], timeout)
        .await?
        .remove(&root)
        .expect("fetched");
    match root.codec() {
        RAW_CODEC => Ok(root_block),
        DAG_PB_CODEC => {
            let (content, _, _, mut visit) = IdleFileVisit::default()
                .start(&root_block)
                .map_err(|error| anyhow!("root block: {error}"))?;
            let mut bytes = content.to_vec();
            let mut cache = None;
            let mut fetched: HashMap<Cid, Vec<u8>> = HashMap::new();
            while let Some(current) = visit {
                let (next, rest) = current.pending_links();
                let next = *next;
                let pending: Vec<Cid> = std::iter::once(next).chain(rest.copied()).collect();
                if !fetched.contains_key(&next) {
                    let wanted: Vec<Cid> = pending
                        .into_iter()
                        .filter(|cid| !fetched.contains_key(cid))
                        .take(MAX_BLOCKS_PER_FETCH)
                        .collect();
                    fetched.extend(session.fetch_blocks(&wanted, timeout).await?);
                }
                let block = fetched.remove(&next).expect("fetched");
                let (content, following) = current
                    .continue_walk(&block, &mut cache)
                    .map_err(|error| anyhow!("block {next}: {error}"))?;
                bytes.extend_from_slice(content);
                visit = following;
            }
            Ok(bytes)
        }
        codec => Err(anyhow!("file root {root} has codec {codec:#x}, not raw or dag-pb")),
    }
}
