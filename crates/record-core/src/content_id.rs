//! Content IDs for protocol objects: CIDv1, dag-cbor codec, sha3-512
//! multihash, written as base58btc with the `z` multibase prefix.

use anyhow::{bail, Context, Result};
use ipld_core::cid::{multihash::Multihash, Cid};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_512;

pub const DAG_CBOR_CODEC: u64 = 0x71;
pub const RAW_CODEC: u64 = 0x55;
pub const DAG_PB_CODEC: u64 = 0x70;
pub const SHA2_256_CODE: u64 = 0x12;
pub const SHA3_512_CODE: u64 = 0x14;

pub fn cid_of_dag_cbor_bytes(bytes: &[u8]) -> Cid {
    let digest = Sha3_512::digest(bytes);
    let multihash = Multihash::<64>::wrap(SHA3_512_CODE, &digest).expect("a 64-byte digest fits");
    Cid::new_v1(DAG_CBOR_CODEC, multihash)
}

pub fn to_base58btc(cid: &Cid) -> String {
    format!("z{}", bs58::encode(cid.to_bytes()).into_string())
}

pub fn parse_base58btc(text: &str) -> Result<Cid> {
    let Some(encoded) = text.strip_prefix('z') else {
        bail!("content ID {text} is not base58btc");
    };
    let bytes = bs58::decode(encoded)
        .into_vec()
        .context("invalid base58btc")?;
    Ok(Cid::try_from(bytes.as_slice())?)
}

/// The content ID string of a protocol object.
pub fn content_id<T: Serialize>(value: &T) -> Result<String> {
    Ok(to_base58btc(&cid_of_dag_cbor_bytes(
        &crate::dag_cbor::encode(value)?,
    )))
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// Check a fetched block against its CID's multihash (sha2-256 or sha3-512).
pub fn block_matches_cid(cid: &Cid, bytes: &[u8]) -> bool {
    let digest: Vec<u8> = match cid.hash().code() {
        SHA2_256_CODE => Sha256::digest(bytes).to_vec(),
        SHA3_512_CODE => Sha3_512::digest(bytes).to_vec(),
        _ => return false,
    };
    cid.hash().digest() == digest.as_slice()
}
