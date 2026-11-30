//! Reading decoded IPLD values the way the protocol's shape rules read them.
//! A field is absent only when its key is missing: a present `null` is a
//! value, and a malformed one. A protocol integer is an IPLD integer within
//! JavaScript's safe range, the range every peer holds exactly.

use ipld_core::ipld::Ipld;
use std::collections::BTreeMap;

pub type IpldMap = BTreeMap<String, Ipld>;

/// Largest integer a JavaScript number holds exactly (2^53 - 1).
pub const MAX_SAFE_INTEGER: i128 = 9_007_199_254_740_991;

pub fn as_map(value: &Ipld) -> Option<&IpldMap> {
    match value {
        Ipld::Map(map) => Some(map),
        _ => None,
    }
}

pub fn as_list(value: &Ipld) -> Option<&[Ipld]> {
    match value {
        Ipld::List(items) => Some(items),
        _ => None,
    }
}

pub fn as_str(value: &Ipld) -> Option<&str> {
    match value {
        Ipld::String(text) => Some(text),
        _ => None,
    }
}

/// A safe integer, of any sign.
pub fn as_safe_integer(value: &Ipld) -> Option<i64> {
    match value {
        Ipld::Integer(integer) if integer.unsigned_abs() <= MAX_SAFE_INTEGER as u128 => Some(*integer as i64),
        _ => None,
    }
}

/// An unsigned safe integer: a timestamp, a clock time, a size.
pub fn as_uint(value: &Ipld) -> Option<u64> {
    as_safe_integer(value).and_then(|integer| u64::try_from(integer).ok())
}

/// The value as a JavaScript number: an integer in the safe range or a
/// float. A larger integer decodes to a bigint there, which is not a number.
pub fn as_number(value: &Ipld) -> Option<f64> {
    match value {
        Ipld::Float(float) => Some(*float),
        Ipld::Integer(_) => as_safe_integer(value).map(|integer| integer as f64),
        _ => None,
    }
}

pub fn field<'a>(map: &'a IpldMap, name: &str) -> Option<&'a Ipld> {
    map.get(name)
}

pub fn str_field<'a>(map: &'a IpldMap, name: &str) -> Option<&'a str> {
    map.get(name).and_then(as_str)
}

pub fn uint_field(map: &IpldMap, name: &str) -> Option<u64> {
    map.get(name).and_then(as_uint)
}

pub fn is_integer(value: &Ipld, wanted: i128) -> bool {
    matches!(value, Ipld::Integer(integer) if *integer == wanted)
}

pub fn has_extra_fields(map: &IpldMap, fields: &[&str]) -> bool {
    map.keys().any(|key| !fields.contains(&key.as_str()))
}

pub fn has_exact_fields(map: &IpldMap, fields: &[&str]) -> bool {
    map.len() == fields.len() && fields.iter().all(|field| map.contains_key(*field))
}

/// JavaScript scalar: null, string, number or boolean.
pub fn is_scalar(value: &Ipld) -> bool {
    matches!(value, Ipld::Null | Ipld::String(_) | Ipld::Bool(_)) || as_number(value).is_some()
}

/// `a === b` for the values a filter compares: same type and value, where
/// every number is one type. Containers are never equal.
pub fn strict_equal(a: &Ipld, b: &Ipld) -> bool {
    match (a, b) {
        (Ipld::Null, Ipld::Null) => true,
        (Ipld::String(a), Ipld::String(b)) => a == b,
        (Ipld::Bool(a), Ipld::Bool(b)) => a == b,
        _ => match (as_number(a), as_number(b)) {
            (Some(a), Some(b)) => a == b,
            (None, None) => matches!((a, b), (Ipld::Integer(a), Ipld::Integer(b)) if a == b),
            _ => false,
        },
    }
}

pub fn is_lower_hex(text: &str, length: usize) -> bool {
    text.len() == length
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// A 64-character lowercase hex id: a track id, an envelope id.
pub fn is_track_id(text: &str) -> bool {
    is_lower_hex(text, 64)
}
