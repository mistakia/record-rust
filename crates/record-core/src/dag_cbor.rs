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
            if let Some(integer) = number.as_i64() {
                Ipld::Integer(integer.into())
            } else if let Some(integer) = number.as_u64() {
                Ipld::Integer(integer.into())
            } else {
                let float = number.as_f64().unwrap_or(f64::NAN);
                if !float.is_finite() {
                    bail!("non-finite number has no dag-cbor encoding");
                }
                if float.fract() == 0.0 && float.abs() <= MAX_SAFE_INTEGER {
                    Ipld::Integer(float as i128)
                } else {
                    Ipld::Float(float)
                }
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
