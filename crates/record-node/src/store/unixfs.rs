//! UnixFS files read back out of the local blocks: a raw leaf, or a
//! balanced dag-pb tree with raw leaves as the §5.5.1 profile writes them.
//! A range read visits only the leaves the range covers, and the root
//! block's size is checked before any leaf is read.

use std::ops::Range;

use record_core::content_id::{DAG_PB_CODEC, RAW_CODEC};
use record_core::Cid;
use rust_unixfs::file::visit::IdleFileVisit;

use super::Blockstore;
use crate::index::walk_blocks;

/// Any valid CID string: CIDv1 in any multibase, or a CIDv0.
pub fn parse_any_cid(text: &str) -> Option<Cid> {
    Cid::try_from(text).ok()
}

/// The file's size from its root block.
pub fn file_size(blocks: &Blockstore, cid: &str) -> Option<u64> {
    let cid = parse_any_cid(cid)?;
    let root = blocks.get_cid(&cid).ok()??;
    match cid.codec() {
        RAW_CODEC => Some(root.len() as u64),
        DAG_PB_CODEC => IdleFileVisit::default()
            .with_target_range(0..0)
            .start(&root)
            .ok()
            .map(|(_, size, _, _)| size),
        _ => None,
    }
}

/// The bytes in `range` of a file, clamped to its size, or `None` when a
/// block it needs is missing or malformed.
pub fn read_range(blocks: &Blockstore, cid: &str, range: Range<u64>) -> Option<Vec<u8>> {
    let cid = parse_any_cid(cid)?;
    let root = blocks.get_cid(&cid).ok()??;
    let visit = IdleFileVisit::default().with_target_range(range);
    match cid.codec() {
        RAW_CODEC => Some(visit.start_from_raw(&root).0.to_vec()),
        DAG_PB_CODEC => {
            let (content, _, _, mut next) = visit.start(&root).ok()?;
            let mut bytes = content.to_vec();
            let mut cache = None;
            while let Some(current) = next {
                let (link, _) = current.pending_links();
                let block = blocks.get_cid(link).ok()??;
                let (content, following) = current.continue_walk(&block, &mut cache).ok()?;
                bytes.extend_from_slice(content);
                next = following;
            }
            Some(bytes)
        }
        _ => None,
    }
}

/// A whole file of at most `max_bytes`, judged from the root before any
/// leaf is read.
pub fn read_file(blocks: &Blockstore, cid: &str, max_bytes: usize) -> Option<Vec<u8>> {
    let size = file_size(blocks, cid)?;
    if size > max_bytes as u64 {
        return None;
    }
    read_range(blocks, cid, 0..size)
}

/// Whether every block of the file is stored, raw leaves checked with
/// `has` rather than read.
pub fn has_file(blocks: &Blockstore, cid: &str) -> bool {
    parse_any_cid(cid)
        .is_some_and(|cid| matches!(cid.codec(), RAW_CODEC | DAG_PB_CODEC) && walk_blocks(blocks, &cid, true).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;
    use record_core::content_id::to_base58btc;
    use record_core::unixfs::import_file;

    fn stored(bytes: &[u8]) -> (tempfile::TempDir, Blockstore, String) {
        let temp = tempfile::tempdir().unwrap();
        let blocks = Blockstore::open(temp.path().join("blocks")).unwrap();
        let imported = import_file(bytes);
        for (cid, block) in &imported.blocks {
            blocks.put_cid(cid, block).unwrap();
        }
        (temp, blocks, to_base58btc(&imported.root))
    }

    #[test]
    fn reads_a_single_leaf_and_a_tree_by_range() {
        let small: Vec<u8> = (0..100u8).collect();
        let (_temp, blocks, cid) = stored(&small);
        assert_eq!(read_file(&blocks, &cid, 1000), Some(small.clone()));
        assert_eq!(read_range(&blocks, &cid, 10..20).unwrap(), small[10..20].to_vec());
        assert!(has_file(&blocks, &cid));

        let large: Vec<u8> = (0..2_500_000u32).map(|index| (index % 251) as u8).collect();
        let (_temp, blocks, cid) = stored(&large);
        assert_eq!(file_size(&blocks, &cid), Some(large.len() as u64));
        let range = 1_048_000..1_049_000;
        assert_eq!(
            read_range(&blocks, &cid, range.clone()).unwrap(),
            large[range.start as usize..range.end as usize].to_vec()
        );
        assert_eq!(read_file(&blocks, &cid, 1024), None);
        assert_eq!(read_file(&blocks, &cid, large.len()).unwrap(), large);
    }
}
