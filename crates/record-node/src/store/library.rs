//! Libraries in the data directory: AC chains and entries are blocks, and a
//! library's oplog is read back by walking its entry blocks from the heads in
//! `libraries.json` along next and refs. Verification is the merge's job; a
//! block missing locally is skipped, so the merge rejects what it orphans.
//! A local write stores its block before the heads that name it.

use std::collections::HashSet;

use ipld_core::ipld::Ipld;
use record_core::access_control::{resolve_ac_chain, AccessControlChain, ResolvedAcChain};
use record_core::content_id::content_id_of_bytes;
use record_core::dag_cbor::encode_ipld;
use record_core::entry::decode_signed_entry;
use record_core::oplog::{AccessChange, MergeResult, Oplog, VerifiedEntry};
use record_core::signing::RecordIdentity;

use super::{Blockstore, DataDir, StoreResult};

/// Every entry block reachable from the heads, each once, missing ones
/// skipped.
pub fn walk_entry_blocks(blocks: &Blockstore, heads: &[String]) -> StoreResult<Vec<Vec<u8>>> {
    let mut seen = HashSet::new();
    let mut found = Vec::new();
    let mut queue: Vec<String> = heads.to_vec();
    while let Some(hash) = queue.pop() {
        if !seen.insert(hash.clone()) {
            continue;
        }
        let Ok(Some(bytes)) = blocks.get(&hash) else {
            continue;
        };
        if let Ok(hashed) = decode_signed_entry(&bytes) {
            queue.extend(hashed.entry.next.iter().cloned());
            queue.extend(hashed.entry.refs.iter().cloned());
        }
        found.push(bytes);
    }
    Ok(found)
}

impl DataDir {
    /// Resolve a library's AC chain from the local blocks (§3.5.1).
    pub fn resolve_chain(&self, library_address: &str) -> StoreResult<ResolvedAcChain> {
        Ok(resolve_ac_chain(library_address, |cid| {
            self.blocks.get(cid).ok().flatten()
        })?)
    }

    /// Store a new library's chain objects; its heads start empty.
    pub fn put_chain(&self, chain: &AccessControlChain) -> StoreResult<ResolvedAcChain> {
        for object in chain.objects() {
            self.blocks.put(&object.cid, &object.bytes)?;
        }
        let resolved = self.resolve_chain(&chain.address)?;
        if self.libraries.heads(&chain.address).is_none() {
            self.libraries.save_heads(&chain.address, Some(&[]))?;
        }
        Ok(resolved)
    }

    /// A library's oplog at its persisted heads, every entry verified: the
    /// walk with no index to read from. `rejected` names stored entries that
    /// no longer verify.
    pub fn load_oplog(&self, chain: ResolvedAcChain) -> StoreResult<(Oplog, MergeResult)> {
        let heads = self.libraries.heads(chain.address()).unwrap_or_default();
        let blocks = walk_entry_blocks(&self.blocks, &heads)?;
        let mut oplog = Oplog::new(chain);
        let result = oplog.merge(&blocks);
        Ok((oplog, result))
    }

    /// Store a DAG-CBOR object, such as a track's content payload, and
    /// return its content ID.
    pub fn put_object(&self, value: &Ipld) -> StoreResult<String> {
        let bytes = encode_ipld(value);
        let cid = content_id_of_bytes(&bytes);
        self.blocks.put(&cid, &bytes)?;
        Ok(cid)
    }

    /// Sign and append a local operation, store its block, then persist the
    /// heads that name it.
    pub fn append(
        &self,
        oplog: &mut Oplog,
        payload: Ipld,
        identity: &RecordIdentity,
    ) -> StoreResult<(VerifiedEntry, AccessChange)> {
        let appended = oplog.append(payload, identity)?;
        self.blocks.put(appended.0.hash(), &appended.0.hashed.bytes)?;
        let heads: Vec<String> = oplog.heads().iter().cloned().collect();
        self.libraries.save_heads(oplog.chain().address(), Some(&heads))?;
        Ok(appended)
    }

    /// Store blocks a merge accepted, then persist the heads.
    pub fn merge(&self, oplog: &mut Oplog, blocks: &[Vec<u8>]) -> StoreResult<MergeResult> {
        let result = oplog.merge(blocks);
        for hash in &result.merged {
            let entry = oplog.entry(hash).expect("merged entries are in the oplog");
            self.blocks.put(hash, &entry.hashed.bytes)?;
        }
        if !result.merged.is_empty() {
            let heads: Vec<String> = oplog.heads().iter().cloned().collect();
            self.libraries.save_heads(oplog.chain().address(), Some(&heads))?;
        }
        Ok(result)
    }
}
