//! The bitswap block store refuses a block whose bytes do not hash to its
//! CID, for both kinds the protocol stores, and a CID of any other kind.

use std::sync::Arc;

use blockstore::Blockstore as _;
use multihash_codetable::{Code, MultihashDigest};
use record_core::Cid;
use record_node::net::blockstore::NetworkBlockstore;
use record_node::store::Blockstore;
use tempfile::TempDir;

const DAG_CBOR: u64 = 0x71;
const DAG_PB: u64 = 0x70;
const RAW: u64 = 0x55;

fn store() -> (NetworkBlockstore, TempDir) {
    let dir = TempDir::new().unwrap();
    let blocks = Blockstore::open(dir.path().join("blocks")).unwrap();
    (NetworkBlockstore::new(Arc::new(blocks)), dir)
}

#[tokio::test]
async fn each_cid_kind_takes_matching_bytes_and_refuses_others() {
    let (store, _dir) = store();
    for (index, (codec, code)) in [
        (DAG_CBOR, Code::Sha3_512),
        (RAW, Code::Sha2_256),
        (DAG_PB, Code::Sha2_256),
    ]
    .into_iter()
    .enumerate()
    {
        // Blocks are stored by multihash, so each kind gets bytes of its own.
        let bytes = vec![0xa1, 0x61, 0x61, index as u8];
        let cid = Cid::new_v1(codec, code.digest(&bytes));
        assert!(
            store.put_keyed(&cid, b"other bytes").await.is_err(),
            "{cid} took bytes that do not hash to it"
        );
        assert!(!store.has(&cid).await.unwrap());
        store.put_keyed(&cid, &bytes).await.unwrap();
        assert_eq!(store.get(&cid).await.unwrap(), Some(bytes.clone()));
    }
}

#[tokio::test]
async fn other_cid_kinds_are_refused_even_when_the_bytes_match() {
    let (store, _dir) = store();
    let bytes = b"bytes".to_vec();
    for cid in [
        Cid::new_v1(DAG_CBOR, Code::Sha2_256.digest(&bytes)),
        Cid::new_v1(RAW, Code::Sha3_512.digest(&bytes)),
        Cid::new_v1(RAW, Code::Sha2_512.digest(&bytes)),
    ] {
        assert!(store.put_keyed(&cid, &bytes).await.is_err(), "{cid} was stored");
        assert!(!store.has(&cid).await.unwrap());
    }
}
