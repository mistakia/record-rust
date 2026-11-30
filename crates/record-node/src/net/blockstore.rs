//! The node's block store as bitswap's `blockstore::Blockstore`: served
//! blocks are read from, and fetched blocks written to, the data
//! directory's blocks in record-node's layout. A put stores a block only
//! when its bytes hash to its CID under one of the two kinds the protocol
//! uses, sha3-512 DAG-CBOR (§2.1) or sha2-256 UnixFS (§5.5.1, raw leaves and
//! dag-pb nodes), so a peer can never plant a block under a CID it does not
//! match. File work runs on the blocking pool, off the swarm task.

use std::sync::Arc;

use blockstore::{Error, Result};
use cid::CidGeneric;
use record_core::Cid;

use crate::store::blockstore::{verify_digest, Blockstore};

const DAG_CBOR: u64 = 0x71;
const DAG_PB: u64 = 0x70;
const RAW: u64 = 0x55;
const SHA2_256: u64 = 0x12;
const SHA3_512: u64 = 0x14;

pub struct NetworkBlockstore {
    blocks: Arc<Blockstore>,
}

impl NetworkBlockstore {
    pub fn new(blocks: Arc<Blockstore>) -> Self {
        Self { blocks }
    }
}

fn to_cid<const S: usize>(cid: &CidGeneric<S>) -> Result<Cid> {
    Cid::try_from(cid.to_bytes()).map_err(|error| Error::StoredDataError(format!("not a CID: {error}")))
}

/// Whether a CID is one of the two kinds the protocol stores, and its bytes
/// hash to it.
pub fn verify_block(cid: &Cid, bytes: &[u8]) -> std::result::Result<(), String> {
    match (cid.codec(), cid.hash().code()) {
        (DAG_CBOR, SHA3_512) | (RAW | DAG_PB, SHA2_256) => {}
        (codec, hash) => {
            return Err(format!(
                "{cid}: codec 0x{codec:x} with multihash 0x{hash:x} is neither sha3-512 dag-cbor nor sha2-256 UnixFS"
            ))
        }
    }
    verify_digest(cid, bytes).map_err(|error| error.to_string())
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Result<T> + Send + 'static) -> Result<T> {
    tokio::task::spawn_blocking(work)
        .await
        .map_err(|error| Error::ExecutorError(error.to_string()))?
}

impl blockstore::Blockstore for NetworkBlockstore {
    async fn get<const S: usize>(&self, cid: &CidGeneric<S>) -> Result<Option<Vec<u8>>> {
        let cid = to_cid(cid)?;
        let blocks = Arc::clone(&self.blocks);
        blocking(move || {
            blocks
                .get_cid(&cid)
                .map_err(|error| Error::FatalDatabaseError(error.to_string()))
        })
        .await
    }

    async fn put_keyed<const S: usize>(&self, cid: &CidGeneric<S>, data: &[u8]) -> Result<()> {
        let cid = to_cid(cid)?;
        verify_block(&cid, data).map_err(Error::StoredDataError)?;
        let blocks = Arc::clone(&self.blocks);
        let data = data.to_vec();
        blocking(move || {
            blocks
                .put_cid(&cid, &data)
                .map_err(|error| Error::FatalDatabaseError(error.to_string()))
        })
        .await
    }

    async fn remove<const S: usize>(&self, cid: &CidGeneric<S>) -> Result<()> {
        let cid = to_cid(cid)?;
        let blocks = Arc::clone(&self.blocks);
        blocking(move || {
            blocks
                .delete_cid(&cid)
                .map(|_| ())
                .map_err(|error| Error::FatalDatabaseError(error.to_string()))
        })
        .await
    }

    async fn has<const S: usize>(&self, cid: &CidGeneric<S>) -> Result<bool> {
        let cid = to_cid(cid)?;
        let blocks = Arc::clone(&self.blocks);
        blocking(move || Ok(blocks.has_cid(&cid))).await
    }

    async fn close(self) -> Result<()> {
        Ok(())
    }
}
