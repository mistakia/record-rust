//! Walking the blocks under a CID: DAG-CBOR links, DAG-PB links (a UnixFS
//! file's tree), and raw leaves, which link nothing and are checked with
//! `has` rather than read, so a walk never reads audio back.

use std::collections::HashSet;

use ipld_core::ipld::Ipld;
use record_core::Cid;

use crate::store::{Blockstore, StoreError, StoreResult};

const RAW: u64 = 0x55;
const DAG_PB: u64 = 0x70;
const DAG_CBOR: u64 = 0x71;

fn unavailable(cid: &Cid) -> StoreError {
    StoreError::Block {
        cid: cid.to_string(),
        reason: "content_unavailable: block not stored".to_owned(),
    }
}

fn malformed(cid: &Cid, what: &str) -> StoreError {
    StoreError::Block {
        cid: cid.to_string(),
        reason: format!("invalid_cid: {what}"),
    }
}

/// The CID and, when recursive, every block under it, each once, root first.
/// A block that is not stored is `content_unavailable`.
pub fn walk_blocks(blocks: &Blockstore, root: &Cid, recursive: bool) -> StoreResult<Vec<Cid>> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let mut stack = vec![*root];
    while let Some(cid) = stack.pop() {
        if !seen.insert(cid.hash().to_bytes()) {
            continue;
        }
        if !recursive || cid.codec() == RAW {
            if !blocks.has_cid(&cid) {
                return Err(unavailable(&cid));
            }
            found.push(cid);
            continue;
        }
        let bytes = blocks.get_cid(&cid)?.ok_or_else(|| unavailable(&cid))?;
        found.push(cid);
        let mut links = links_of(&cid, &bytes)?;
        links.reverse();
        stack.extend(links);
    }
    Ok(found)
}

pub fn links_of(cid: &Cid, bytes: &[u8]) -> StoreResult<Vec<Cid>> {
    match cid.codec() {
        RAW => Ok(Vec::new()),
        DAG_CBOR => {
            let value: Ipld = serde_ipld_dagcbor::from_slice(bytes).map_err(|_| malformed(cid, "not dag-cbor"))?;
            let mut links = Vec::new();
            collect_links(&value, &mut links);
            Ok(links)
        }
        DAG_PB => dag_pb_links(bytes).ok_or_else(|| malformed(cid, "not dag-pb")),
        codec => Err(malformed(cid, &format!("unsupported codec 0x{codec:x}"))),
    }
}

fn collect_links(value: &Ipld, links: &mut Vec<Cid>) {
    match value {
        Ipld::Link(cid) => links.push(*cid),
        Ipld::List(items) => items.iter().for_each(|item| collect_links(item, links)),
        Ipld::Map(map) => map.values().for_each(|item| collect_links(item, links)),
        _ => {}
    }
}

fn varint(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    for shift in (0..64).step_by(7) {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}

/// Calls `field` with each (number, length-delimited bytes) of a protobuf
/// message, skipping varint and fixed fields.
fn fields<'a>(bytes: &'a [u8], mut field: impl FnMut(u64, &'a [u8]) -> Option<()>) -> Option<()> {
    let mut at = 0;
    while at < bytes.len() {
        let key = varint(bytes, &mut at)?;
        match key & 7 {
            0 => {
                varint(bytes, &mut at)?;
            }
            1 => at = at.checked_add(8)?,
            2 => {
                let length = usize::try_from(varint(bytes, &mut at)?).ok()?;
                let end = at.checked_add(length)?;
                field(key >> 3, bytes.get(at..end)?)?;
                at = end;
            }
            5 => at = at.checked_add(4)?,
            _ => return None,
        }
    }
    (at == bytes.len()).then_some(())
}

/// PBNode field 2 is each PBLink, whose field 1 is the child CID's bytes.
fn dag_pb_links(bytes: &[u8]) -> Option<Vec<Cid>> {
    let mut links = Vec::new();
    fields(bytes, |number, link| {
        if number == 2 {
            let mut hash = None;
            fields(link, |number, value| {
                if number == 1 {
                    hash = Some(value);
                }
                Some(())
            })?;
            links.push(Cid::try_from(hash?).ok()?);
        }
        Some(())
    })?;
    Some(links)
}
