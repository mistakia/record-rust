//! The unixfs-v1-2025 import profile (§5.5.1): 1 MiB chunks, balanced
//! layout, 1024 children per node, raw leaves, CIDv1, sha2-256.

use ipld_core::cid::{Cid, Version};
use rust_unixfs::file::adder::{BalancedCollector, Chunker, FileAdder};

pub const CHUNK_BYTES: usize = 1_048_576;
pub const MAX_CHILDREN_PER_NODE: usize = 1024;

pub struct ImportedFile {
    pub root: Cid,
    /// Every block in creation order; the root is last.
    pub blocks: Vec<(Cid, Vec<u8>)>,
}

pub fn import_file(bytes: &[u8]) -> ImportedFile {
    let mut adder = FileAdder::builder()
        .with_chunker(Chunker::Size(CHUNK_BYTES))
        .with_collector(BalancedCollector::with_branching_factor(
            MAX_CHILDREN_PER_NODE,
        ))
        .with_cid_version(Version::V1)
        .with_raw_leaves(true)
        .build();
    let mut blocks = Vec::new();
    let mut offset = 0;
    while offset < bytes.len() {
        let (produced, consumed) = adder.push(&bytes[offset..]);
        blocks.extend(produced);
        offset += consumed;
    }
    blocks.extend(adder.finish());
    let root = blocks
        .last()
        .map(|(cid, _)| *cid)
        .expect("an import yields at least one block");
    ImportedFile { root, blocks }
}
