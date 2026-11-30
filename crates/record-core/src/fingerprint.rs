//! Chromaprint fingerprint rules (§6.1.6, §6.4.1 step 1): the decode of a
//! fingerprint string into its subfingerprint values, and the degeneracy
//! rule that rejects a silent or steady-tone fingerprint before it becomes
//! a track id.

use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use std::collections::HashMap;

/// A decoded fingerprint: the algorithm byte and its 32-bit values.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecodedFingerprint {
    pub algorithm: u8,
    pub values: Vec<u32>,
}

fn base64_digit(byte: u8) -> Option<u32> {
    Some(match byte {
        b'A'..=b'Z' => byte - b'A',
        b'a'..=b'z' => byte - b'a' + 26,
        b'0'..=b'9' => byte - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    } as u32)
}

/// fpcalc writes URL-safe base64 without padding. Decoding is lenient as
/// fpcalc's readers are: characters outside the alphabet are skipped, the
/// first `=` ends the data, and a trailing partial byte is dropped.
fn base64url_bytes(fingerprint: &str) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(fingerprint.len() * 3 / 4);
    let (mut buffer, mut bits) = (0u32, 0u32);
    for byte in fingerprint.bytes() {
        if byte == b'=' {
            break;
        }
        let Some(digit) = base64_digit(byte) else {
            continue;
        };
        buffer = (buffer << 6) | digit;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    bytes
}

fn malformed(message: &str) -> ProtocolError {
    ProtocolError::new(ErrorCode::InvalidFingerprint, message)
}

/// Chromaprint's compressed format: an algorithm byte, a 24-bit big-endian
/// value count, 3-bit packed deltas between the set bits of each value's
/// XOR with its predecessor (0 ends a value, 7 defers to the next 5-bit
/// exception), then the exceptions.
pub fn decode_fingerprint(fingerprint: &str) -> ProtocolResult<DecodedFingerprint> {
    let bytes = base64url_bytes(fingerprint);
    if bytes.len() < 4 {
        return Err(malformed("fingerprint is shorter than its header"));
    }
    let algorithm = bytes[0];
    let count = (usize::from(bytes[1]) << 16) | (usize::from(bytes[2]) << 8) | usize::from(bytes[3]);
    let body = &bytes[4..];
    let read = |position: usize, width: usize| -> u32 {
        (0..width).fold(0, |value, bit| {
            let index = position + bit;
            let set = body.get(index >> 3).map_or(0, |byte| (byte >> (index & 7)) & 1);
            value | (u32::from(set) << bit)
        })
    };
    let mut normal = Vec::new();
    let mut position = 0;
    let mut ends = 0;
    while ends < count {
        if position + 3 > body.len() * 8 {
            return Err(malformed("fingerprint is truncated"));
        }
        let value = read(position, 3);
        position += 3;
        normal.push(value);
        if value == 0 {
            ends += 1;
        }
    }
    let mut exception = position.div_ceil(8) * 8;
    let mut values = Vec::with_capacity(count);
    let (mut previous, mut xor, mut last_bit) = (0u32, 0u32, 0u32);
    for mut delta in normal {
        if delta == 7 {
            delta += read(exception, 5);
            exception += 5;
        }
        if delta == 0 {
            previous ^= xor;
            values.push(previous);
            xor = 0;
            last_bit = 0;
        } else {
            last_bit += delta;
            xor |= 1u32.wrapping_shl(last_bit - 1);
        }
    }
    Ok(DecodedFingerprint { algorithm, values })
}

/// The most common value's count among a fingerprint's values.
pub fn most_common_count(values: &[u32]) -> usize {
    let mut counts: HashMap<u32, usize> = HashMap::new();
    for value in values {
        *counts.entry(*value).or_default() += 1;
    }
    counts.into_values().max().unwrap_or(0)
}

/// §6.1.6: degenerate when it has no values, or one value fills at least 19
/// in 20 positions, as a silent or steady-tone window yields. A fingerprint
/// that does not decode (the empty string among them) rejects the ingest.
pub fn is_degenerate_fingerprint(fingerprint: &str) -> ProtocolResult<bool> {
    let DecodedFingerprint { values, .. } = decode_fingerprint(fingerprint)?;
    Ok(values.is_empty() || 20 * most_common_count(&values) >= 19 * values.len())
}
