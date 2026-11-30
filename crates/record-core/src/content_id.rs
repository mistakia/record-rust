//! Content IDs (§2.1). A protocol object's CID is CIDv1, dag-cbor codec,
//! sha3-512 multihash, written as base58btc with the `z` multibase prefix.
//! Audio, artwork and avatar CIDs follow the content network's import
//! profile, so any CID is accepted there, always as a string.

use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use anyhow::{bail, Context, Result};
use cid::multibase::Base;
use ipld_core::cid::{multihash::Multihash, Cid};
use serde::Serialize;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_512;

pub const DAG_CBOR_CODEC: u64 = 0x71;
pub const RAW_CODEC: u64 = 0x55;
pub const DAG_PB_CODEC: u64 = 0x70;
pub const SHA3_512_CODE: u64 = 0x14;
const SHA3_512_LENGTH: u8 = 64;

/// The bytes every protocol-object CID starts with: CIDv1, dag-cbor,
/// sha3-512, 64-byte digest.
const PROTOCOL_CID_PREFIX: [u8; 4] = [0x01, DAG_CBOR_CODEC as u8, SHA3_512_CODE as u8, SHA3_512_LENGTH];

pub fn cid_of_dag_cbor_bytes(bytes: &[u8]) -> Cid {
    let digest = Sha3_512::digest(bytes);
    let multihash = Multihash::<64>::wrap(SHA3_512_CODE, &digest).expect("a 64-byte digest fits");
    Cid::new_v1(DAG_CBOR_CODEC, multihash)
}

pub fn to_base58btc(cid: &Cid) -> String {
    format!("z{}", bs58::encode(cid.to_bytes()).into_string())
}

/// The content ID string of exact bytes, decodable or not: how a received
/// block is named.
pub fn content_id_of_bytes(bytes: &[u8]) -> String {
    to_base58btc(&cid_of_dag_cbor_bytes(bytes))
}

/// The content ID string of a protocol object.
pub fn content_id<T: Serialize>(value: &T) -> Result<String> {
    Ok(content_id_of_bytes(&crate::dag_cbor::encode(value)?))
}

/// Any CID in base58btc with the `z` prefix.
pub fn parse_base58btc(text: &str) -> Result<Cid> {
    let Some(encoded) = text.strip_prefix('z') else {
        bail!("content ID {text} is not base58btc");
    };
    let bytes = bs58::decode(encoded).into_vec().context("invalid base58btc")?;
    cid_from_exact_bytes(&bytes).with_context(|| format!("content ID {text} is not a CID"))
}

fn cid_from_exact_bytes(bytes: &[u8]) -> Result<Cid> {
    let cid = Cid::try_from(bytes)?;
    if cid.to_bytes() != bytes {
        bail!("CID bytes are not exactly one CID");
    }
    Ok(cid)
}

/// Whether the string is a §2.1 protocol-object CID in its one base58btc
/// spelling. Base58 spells each byte string one way, and a leading '1'
/// decodes to a zero byte the prefix refuses.
pub fn is_protocol_cid(text: &str) -> bool {
    let Some(encoded) = text.strip_prefix('z') else {
        return false;
    };
    let Ok(bytes) = bs58::decode(encoded).into_vec() else {
        return false;
    };
    bytes.len() == PROTOCOL_CID_PREFIX.len() + SHA3_512_LENGTH as usize && bytes.starts_with(&PROTOCOL_CID_PREFIX)
}

/// Parse a protocol-object CID string, requiring the §2.1 profile.
pub fn parse_protocol_cid(text: &str) -> ProtocolResult<Cid> {
    if !is_protocol_cid(text) {
        return Err(ProtocolError::new(
            ErrorCode::InvalidCid,
            format!("not a dag-cbor sha3-512 CIDv1 in base58btc: {text}"),
        ));
    }
    parse_base58btc(text).map_err(|error| ProtocolError::new(ErrorCode::InvalidCid, error.to_string()))
}

/// Any CID as a base58btc string: a CIDv0 (`Qm...`) or a `z`-prefixed CID.
/// Audio, artwork and manifest CIDs are read this way (§2.1, §3.7).
pub fn is_cid_string(text: &str) -> bool {
    if text.starts_with('Q') {
        return bs58::decode(text)
            .into_vec()
            .ok()
            .is_some_and(|bytes| cid_from_exact_bytes(&bytes).is_ok_and(|cid| cid.version() == cid::Version::V0));
    }
    text.starts_with('z') && parse_base58btc(text).is_ok()
}

fn parse_any_cid(text: &str) -> Result<Cid> {
    let bytes = match text.chars().next() {
        Some('Q') => {
            let bytes = bs58::decode(text).into_vec()?;
            let cid = cid_from_exact_bytes(&bytes)?;
            if cid.version() != cid::Version::V0 {
                bail!("not a CIDv0");
            }
            return Ok(cid);
        }
        Some('z') => Base::Base58Btc
            .decode(&text[1..])
            .map_err(|error| anyhow::anyhow!("{error:?}"))?,
        Some('b') => Base::Base32Lower
            .decode(&text[1..])
            .map_err(|error| anyhow::anyhow!("{error:?}"))?,
        Some('k') => Base::Base36Lower
            .decode(&text[1..])
            .map_err(|error| anyhow::anyhow!("{error:?}"))?,
        _ => bail!("unrecognised multibase"),
    };
    cid_from_exact_bytes(&bytes)
}

/// The canonical pin form (§4.8.2): CIDv1 in base32. A CIDv0 becomes the
/// dag-pb CIDv1 with the same multihash, so every encoding of one CID keys
/// one pin.
pub fn canonical_cid(text: &str) -> ProtocolResult<String> {
    let cid =
        parse_any_cid(text).map_err(|_| ProtocolError::new(ErrorCode::InvalidCid, format!("not a CID: {text}")))?;
    let v1 = match cid.version() {
        cid::Version::V0 => Cid::new_v1(DAG_PB_CODEC, *cid.hash()),
        cid::Version::V1 => cid,
    };
    v1.to_string_of_base(Base::Base32Lower)
        .map_err(|error| ProtocolError::new(ErrorCode::InvalidCid, error.to_string()))
}

pub fn is_canonical_cid(text: &str) -> bool {
    canonical_cid(text).is_ok_and(|canonical| canonical == text)
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
