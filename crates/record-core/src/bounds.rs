//! Size and traversal bounds (§2.5, §2.8.3, §3.5.7, §3.5.9, §4.2, §5.3.2,
//! §5.4.1, §5.4.2). Size bounds are enforced at deserialization, before any
//! signature work.

use crate::error::{ErrorCode, ProtocolError, ProtocolResult};

/// A signed entry's dag-cbor bytes (§2.8.3).
pub const SIGNED_ENTRY_MAX_BYTES: usize = 256 * 1024;
/// A track payload's dag-cbor bytes (§2.8.3).
pub const PAYLOAD_MAX_BYTES: usize = 1024 * 1024;
/// A label's UTF-8 bytes (§2.5).
pub const LABEL_MAX_BYTES: usize = 128;
/// Hashes in an entry's `next` or `refs` (§5.4.2).
pub const MAX_ENTRY_POINTERS: usize = 256;
/// Heads a local append cites (§4.2).
pub const MAX_CITED_HEADS: usize = 256;
/// Capabilities in one delegation chain (§3.5.9).
pub const MAX_CHAIN_LENGTH: usize = 8;
/// Nesting depth of a FilterSpec (§3.5.7).
pub const MAX_SPEC_DEPTH: usize = 16;
/// A network message after JSON encoding (§5.3.2, §5.4.1).
pub const NETWORK_MESSAGE_MAX_BYTES: usize = 256 * 1024;

pub fn assert_max(size: usize, max: usize, label: &str) -> ProtocolResult<()> {
    if size > max {
        return Err(ProtocolError::new(
            ErrorCode::SizeExceeded,
            format!("{label} is {size} bytes, over the {max}-byte bound"),
        ));
    }
    Ok(())
}

pub fn assert_signed_entry_size(bytes: &[u8]) -> ProtocolResult<()> {
    assert_max(bytes.len(), SIGNED_ENTRY_MAX_BYTES, "signed entry")
}

pub fn assert_payload_size(bytes: &[u8]) -> ProtocolResult<()> {
    assert_max(bytes.len(), PAYLOAD_MAX_BYTES, "envelope payload")
}
