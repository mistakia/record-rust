//! Log entries (§4.1): the six-field unsigned entry that is signed, the
//! eight-field signed entry at rest and on the wire, and its entry hash, the
//! content ID of its dag-cbor bytes. The hash is never a field of the entry.

use crate::bounds::{assert_signed_entry_size, MAX_ENTRY_POINTERS};
use crate::content_id::{cid_of_dag_cbor_bytes, is_protocol_cid, to_base58btc};
use crate::dag_cbor::{decode_ipld, encode, ipld_from_json};
use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use crate::signing::is_compressed_public_key_hex;
use crate::value::{as_list, as_map, as_str, as_uint, has_exact_fields, is_integer, IpldMap};
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};

/// The entry format version (§4.1.1).
pub const ENTRY_VERSION: u64 = 2;

const SIGNED_ENTRY_FIELDS: [&str; 8] = ["id", "payload", "next", "refs", "v", "clock", "key", "sig"];

/// A Lamport clock (§4.2): the writer's key and a time one more than the
/// greatest time in `next`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Clock {
    pub id: String,
    pub time: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UnsignedEntry {
    pub id: String,
    pub payload: Ipld,
    /// Parent entry hashes as plain base58btc strings, never tag-42 links.
    pub next: Vec<String>,
    pub refs: Vec<String>,
    pub v: u64,
    pub clock: Clock,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SignedEntry {
    pub id: String,
    pub payload: Ipld,
    pub next: Vec<String>,
    pub refs: Vec<String>,
    pub v: u64,
    pub clock: Clock,
    /// Compressed secp256k1 public key, 66 lowercase hex characters.
    pub key: String,
    /// DER signature, lowercase hex.
    pub sig: String,
}

impl SignedEntry {
    pub fn from_unsigned(unsigned: UnsignedEntry, key: String, sig: String) -> Self {
        let UnsignedEntry {
            id,
            payload,
            next,
            refs,
            v,
            clock,
        } = unsigned;
        Self {
            id,
            payload,
            next,
            refs,
            v,
            clock,
            key,
            sig,
        }
    }

    pub fn unsigned(&self) -> UnsignedEntry {
        UnsignedEntry {
            id: self.id.clone(),
            payload: self.payload.clone(),
            next: self.next.clone(),
            refs: self.refs.clone(),
            v: self.v,
            clock: self.clock.clone(),
        }
    }

    /// The entry hash: the content ID of the signed entry's dag-cbor bytes.
    pub fn hash(&self) -> String {
        HashedEntry::new(self.clone()).hash
    }
}

/// A signed entry with its canonical bytes and local-only hash (§4.1.2).
#[derive(Clone, Debug, PartialEq)]
pub struct HashedEntry {
    pub hash: String,
    /// The hash's raw multihash bytes, which the §4.4.2 tiebreak compares.
    pub multihash: Vec<u8>,
    pub bytes: Vec<u8>,
    pub entry: SignedEntry,
}

impl HashedEntry {
    pub fn new(entry: SignedEntry) -> Self {
        let bytes = encode(&entry).expect("a signed entry encodes");
        Self::with_bytes(entry, bytes)
    }

    fn with_bytes(entry: SignedEntry, bytes: Vec<u8>) -> Self {
        let cid = cid_of_dag_cbor_bytes(&bytes);
        Self {
            hash: to_base58btc(&cid),
            multihash: cid.hash().to_bytes(),
            bytes,
            entry,
        }
    }
}

/// Size first, then canonical form, then shape: an oversized or malformed
/// entry is dropped before any signature work (§2.8.3).
pub fn decode_signed_entry(bytes: &[u8]) -> ProtocolResult<HashedEntry> {
    assert_signed_entry_size(bytes)?;
    let value = decode_ipld(bytes)?;
    let entry = signed_entry_from_ipld(&value)?;
    Ok(HashedEntry::with_bytes(entry, bytes.to_vec()))
}

/// A signed entry given as JSON, as an announcement carries it (§5.3.2) or a
/// vector writes it: shape-checked, then re-encoded to its canonical bytes.
pub fn signed_entry_from_json(value: &serde_json::Value) -> ProtocolResult<HashedEntry> {
    let ipld = ipld_from_json(value).map_err(|error| ProtocolError::shape(error.to_string()))?;
    let entry = signed_entry_from_ipld(&ipld)?;
    Ok(HashedEntry::new(entry))
}

fn invalid(message: &str) -> ProtocolError {
    ProtocolError::shape(message)
}

fn pointers(value: Option<&Ipld>, label: &str) -> ProtocolResult<Vec<String>> {
    let items = value
        .and_then(as_list)
        .ok_or_else(|| ProtocolError::shape(format!("{label} must be an array")))?;
    if items.len() > MAX_ENTRY_POINTERS {
        return Err(ProtocolError::new(
            ErrorCode::SizeExceeded,
            format!(
                "{label} holds {} hashes, over the {MAX_ENTRY_POINTERS} fan-out cap",
                items.len()
            ),
        ));
    }
    // Each element is the parent's entry.hash as a plain string (§4.1.1).
    items
        .iter()
        .map(|item| match as_str(item) {
            Some(hash) if is_protocol_cid(hash) => Ok(hash.to_owned()),
            _ => Err(ProtocolError::shape(format!(
                "{label} elements must be base58btc entry hashes"
            ))),
        })
        .collect()
}

fn clock(value: Option<&Ipld>) -> ProtocolResult<Clock> {
    let map = value
        .and_then(as_map)
        .filter(|map| map.len() == 2)
        .ok_or_else(|| invalid("clock must be {id, time}"))?;
    let id = map
        .get("id")
        .and_then(as_str)
        .filter(|id| is_compressed_public_key_hex(id))
        .ok_or_else(|| invalid("clock.id must be a compressed pubkey hex"))?;
    let time = map
        .get("time")
        .and_then(as_uint)
        .ok_or_else(|| invalid("clock.time must be an unsigned integer"))?;
    Ok(Clock {
        id: id.to_owned(),
        time,
    })
}

/// The six signed fields of a decoded entry (§3.4.1, §4.1.1, §5.4.2).
pub fn unsigned_entry_from_map(map: &IpldMap) -> ProtocolResult<UnsignedEntry> {
    let id = map
        .get("id")
        .and_then(as_str)
        .ok_or_else(|| invalid("entry id must be a string"))?;
    let payload = map.get("payload").ok_or_else(|| invalid("entry payload is missing"))?;
    if !map.get("v").is_some_and(|v| is_integer(v, ENTRY_VERSION as i128)) {
        return Err(invalid("entry v must be 2"));
    }
    Ok(UnsignedEntry {
        id: id.to_owned(),
        payload: payload.clone(),
        next: pointers(map.get("next"), "next")?,
        refs: pointers(map.get("refs"), "refs")?,
        v: ENTRY_VERSION,
        clock: clock(map.get("clock"))?,
    })
}

/// The exact eight-field signed entry (§4.1.1).
pub fn signed_entry_from_ipld(value: &Ipld) -> ProtocolResult<SignedEntry> {
    let map = as_map(value).ok_or_else(|| invalid("a signed entry must be a map"))?;
    if !has_exact_fields(map, &SIGNED_ENTRY_FIELDS) {
        return Err(invalid(
            "a signed entry has exactly the fields id, payload, next, refs, v, clock, key, sig",
        ));
    }
    let key = map
        .get("key")
        .and_then(as_str)
        .filter(|key| is_compressed_public_key_hex(key))
        .ok_or_else(|| ProtocolError::new(ErrorCode::InvalidPublicKey, "entry.key is not a compressed pubkey hex"))?;
    let sig = map
        .get("sig")
        .and_then(as_str)
        .ok_or_else(|| invalid("entry.sig must be a string"))?;
    let unsigned = unsigned_entry_from_map(map)?;
    Ok(SignedEntry::from_unsigned(unsigned, key.to_owned(), sig.to_owned()))
}
