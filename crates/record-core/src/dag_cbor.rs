//! Canonical DAG-CBOR encoding and the JSON-to-IPLD mapping that mirrors how
//! `@ipld/dag-cbor` encodes JavaScript values.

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
