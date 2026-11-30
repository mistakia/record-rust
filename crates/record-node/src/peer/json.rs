//! Records as chapter 7 carries them: DAG-CBOR values out as JSON, and
//! request JSON in as DAG-CBOR values. A JSON number is an integer when it
//! is integral, as a JavaScript node encodes it, so a record written here
//! has the bytes and content ID record-node would give it.

use ipld_core::ipld::Ipld;
use serde_json::{Map, Number, Value};

const MAX_SAFE_INTEGER: f64 = 9_007_199_254_740_991.0;

pub fn ipld_to_json(value: &Ipld) -> Value {
    match value {
        Ipld::Null => Value::Null,
        Ipld::Bool(flag) => Value::Bool(*flag),
        Ipld::Integer(integer) => i64::try_from(*integer)
            .map(Value::from)
            .unwrap_or_else(|_| Value::from(*integer as f64)),
        Ipld::Float(float) => Number::from_f64(*float).map(Value::Number).unwrap_or(Value::Null),
        Ipld::String(text) => Value::String(text.clone()),
        Ipld::Bytes(bytes) => Value::String(hex::encode(bytes)),
        Ipld::List(items) => Value::Array(items.iter().map(ipld_to_json).collect()),
        Ipld::Map(map) => Value::Object(
            map.iter()
                .map(|(key, value)| (key.clone(), ipld_to_json(value)))
                .collect::<Map<_, _>>(),
        ),
        Ipld::Link(cid) => Value::String(cid.to_string()),
    }
}

pub fn json_to_ipld(value: &Value) -> Ipld {
    match value {
        Value::Null => Ipld::Null,
        Value::Bool(flag) => Ipld::Bool(*flag),
        Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                Ipld::Integer(integer.into())
            } else if let Some(integer) = number.as_u64() {
                Ipld::Integer(integer.into())
            } else {
                let float = number.as_f64().unwrap_or(f64::NAN);
                if float.fract() == 0.0 && float.abs() <= MAX_SAFE_INTEGER {
                    Ipld::Integer((float as i64).into())
                } else {
                    Ipld::Float(float)
                }
            }
        }
        Value::String(text) => Ipld::String(text.clone()),
        Value::Array(items) => Ipld::List(items.iter().map(json_to_ipld).collect()),
        Value::Object(map) => Ipld::Map(
            map.iter()
                .map(|(key, value)| (key.clone(), json_to_ipld(value)))
                .collect(),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn integral_numbers_are_integers_both_ways() {
        let value = json!({ "at": 1_796_000_000_000_u64, "bpm": 120.5, "whole": 2.0, "list": ["a", null, true] });
        let ipld = json_to_ipld(&value);
        let Ipld::Map(map) = &ipld else { panic!("a map") };
        assert_eq!(map["whole"], Ipld::Integer(2));
        assert_eq!(map["bpm"], Ipld::Float(120.5));
        assert_eq!(
            ipld_to_json(&ipld),
            json!({ "at": 1_796_000_000_000_u64, "bpm": 120.5, "list": ["a", null, true], "whole": 2 })
        );
    }
}
