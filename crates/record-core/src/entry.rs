//! Log entries (§4.1): the six-field unsigned entry that is signed, and the
//! eight-field signed entry whose content ID is the entry hash.

use anyhow::Result;
use ipld_core::ipld::Ipld;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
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
    pub fn hash(&self) -> Result<String> {
        crate::content_id::content_id(self)
    }
}
