//! Canonical DAG-CBOR encoding and the JSON-to-IPLD mapping that mirrors how
//! `@ipld/dag-cbor` encodes JavaScript values.

use crate::error::{ErrorCode, ProtocolError, ProtocolResult};
use anyhow::{bail, Result};
use ipld_core::ipld::Ipld;
use serde::{de::DeserializeOwned, Serialize};
use std::collections::BTreeMap;

/// Largest integer a JavaScript number holds exactly (2^53 - 1).
const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    Ok(serde_ipld_dagcbor::to_vec(value)?)
}

/// Decode and require the bytes to be canonical: re-encoding must reproduce
/// them exactly, as record-node's strict decode does.
pub fn decode_canonical<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<T> {
    let value: T = serde_ipld_dagcbor::from_slice(bytes)?;
    if encode(&value)? != bytes {
        bail!("dag-cbor bytes are not canonical");
    }
    Ok(value)
}

/// Decode bytes to IPLD and require them canonical (§2.1): readers reject
/// non-canonical input instead of re-encoding it.
pub fn decode_ipld(bytes: &[u8]) -> ProtocolResult<Ipld> {
    let value: Ipld = serde_ipld_dagcbor::from_slice(bytes).map_err(|error| {
        ProtocolError::new(ErrorCode::MalformedEncoding, format!("dag-cbor decode failed: {error}"))
    })?;
    let encoded = encode(&value).map_err(|error| {
        ProtocolError::new(
            ErrorCode::MalformedEncoding,
            format!("dag-cbor re-encode failed: {error}"),
        )
    })?;
    if encoded != bytes || has_integral_float(&value) {
        return Err(ProtocolError::new(
            ErrorCode::NonCanonicalEncoding,
            "input is not canonical dag-cbor",
        ));
    }
    Ok(value)
}

/// A float holding a safe integer: a JavaScript encoder writes that number
/// as an integer, so its float form is never the canonical encoding.
fn has_integral_float(value: &Ipld) -> bool {
    match value {
        Ipld::Float(float) => float.fract() == 0.0 && float.abs() <= MAX_SAFE_INTEGER,
        Ipld::List(items) => items.iter().any(has_integral_float),
        Ipld::Map(fields) => fields.values().any(has_integral_float),
        _ => false,
    }
}

/// Encode an IPLD value; every value the protocol builds encodes.
pub fn encode_ipld(value: &Ipld) -> Vec<u8> {
    serde_ipld_dagcbor::to_vec(value).expect("an IPLD value encodes as dag-cbor")
}

/// The JSON form of an IPLD value, map keys in dag-cbor order (length, then
/// bytes) as a decoded entry holds them. Bytes and links have no JSON form.
pub fn ipld_to_json(value: &Ipld) -> Result<serde_json::Value> {
    use serde_json::Value;
    Ok(match value {
        Ipld::Null => Value::Null,
        Ipld::Bool(flag) => Value::Bool(*flag),
        Ipld::Integer(integer) => match i64::try_from(*integer) {
            Ok(integer) => Value::from(integer),
            Err(_) => Value::from(u64::try_from(*integer)?),
        },
        Ipld::Float(float) => serde_json::Number::from_f64(*float)
            .map(Value::Number)
            .ok_or_else(|| anyhow::anyhow!("non-finite float has no JSON form"))?,
        Ipld::String(text) => Value::String(text.clone()),
        Ipld::List(items) => Value::Array(items.iter().map(ipld_to_json).collect::<Result<_>>()?),
        Ipld::Map(fields) => {
            let mut keys: Vec<&String> = fields.keys().collect();
            keys.sort_by(|a, b| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
            let mut object = serde_json::Map::new();
            for key in keys {
                object.insert(key.clone(), ipld_to_json(&fields[key])?);
            }
            Value::Object(object)
        }
        Ipld::Bytes(_) | Ipld::Link(_) => bail!("bytes and links have no JSON form"),
    })
}

/// Map a JSON value to IPLD the way a JavaScript encoder sees it: a number
/// with no fractional part inside the safe-integer range is an integer, any
/// other number a float.
pub fn ipld_from_json(value: &serde_json::Value) -> Result<Ipld> {
    use serde_json::Value;
    Ok(match value {
        Value::Null => Ipld::Null,
        Value::Bool(flag) => Ipld::Bool(*flag),
        Value::Number(number) => {
            // JavaScript holds every number as a float, so an integer literal
            // outside the safe range is already a float before it is encoded.
            let float = number.as_f64().unwrap_or(f64::NAN);
            if !float.is_finite() {
                bail!("non-finite number has no dag-cbor encoding");
            }
            let safe_integer = number
                .as_i64()
                .map(i128::from)
                .or_else(|| number.as_u64().map(i128::from));
            match safe_integer {
                Some(integer) if (integer.unsigned_abs() as f64) <= MAX_SAFE_INTEGER => Ipld::Integer(integer),
                _ if float.fract() == 0.0 && float.abs() <= MAX_SAFE_INTEGER => Ipld::Integer(float as i128),
                _ => Ipld::Float(float),
            }
        }
        Value::String(text) => Ipld::String(text.clone()),
        Value::Array(items) => Ipld::List(items.iter().map(ipld_from_json).collect::<Result<_>>()?),
        Value::Object(fields) => Ipld::Map(
            fields
                .iter()
                .map(|(key, item)| Ok((key.clone(), ipld_from_json(item)?)))
                .collect::<Result<BTreeMap<_, _>>>()?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_follow_javascript() {
        let parse = |text: &str| ipld_from_json(&serde_json::from_str(text).unwrap()).unwrap();
        assert_eq!(parse("1"), Ipld::Integer(1));
        assert_eq!(parse("1.0"), Ipld::Integer(1));
        assert_eq!(parse("270.5"), Ipld::Float(270.5));
        assert_eq!(parse("9007199254740991"), Ipld::Integer(9_007_199_254_740_991));
        assert_eq!(parse("9007199254740993"), Ipld::Float(9_007_199_254_740_992.0));
    }
}
