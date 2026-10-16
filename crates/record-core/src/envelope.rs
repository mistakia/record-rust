//! Envelopes (§2.2): the value of a PUT entry, pointing at its payload by
//! content ID.

use serde::{Deserialize, Serialize};

pub const ENVELOPE_VERSION: u64 = 1;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub id: String,
    pub timestamp: u64,
    pub v: u64,
    #[serde(rename = "type")]
    pub envelope_type: String,
    /// Content ID of the payload object.
    pub content: String,
    /// Track labels; present only on track envelopes that carry them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tags: Option<Vec<String>>,
}

/// An envelope id is the sha256 hex of its source: the fingerprint for a
/// track, the library address for a log or about entry.
pub fn envelope_id(id_source: &str) -> String {
    crate::content_id::sha256_hex(id_source.as_bytes())
}
