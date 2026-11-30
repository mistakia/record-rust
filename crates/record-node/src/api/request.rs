//! A request as the routes read it: the path's decoded segments under
//! `/api`, the query's pairs, the headers, the body, and the access token it
//! presented. The checks here are the parts of 7-http-api.yaml's schema the
//! reference node's validator enforces before a handler runs.

use axum::body::Bytes;
use axum::http::{HeaderMap, Method};
use serde_json::{Map, Value};

use super::error::ApiError;

pub struct ApiRequest {
    pub method: Method,
    pub segments: Vec<String>,
    pub query: Vec<(String, String)>,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// The id of the access token the request presented, if any.
    pub token_id: Option<String>,
}

/// JavaScript's `string.length`: UTF-16 code units, as a schema's
/// `minLength` and `maxLength` count.
pub fn js_length(text: &str) -> usize {
    text.encode_utf16().count()
}

pub fn is_track_id(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
}

impl ApiRequest {
    pub fn query_all(&self, name: &str) -> Option<Vec<String>> {
        let values: Vec<String> = self
            .query
            .iter()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.clone())
            .collect();
        (!values.is_empty()).then_some(values)
    }

    pub fn query_one(&self, name: &str) -> Option<&str> {
        self.query
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    }

    pub fn query_integer(&self, name: &str, default: i64, min: i64, max: i64) -> Result<i64, ApiError> {
        let Some(text) = self.query_one(name) else {
            return Ok(default);
        };
        match text.trim().parse::<f64>() {
            Ok(number) if number.fract() == 0.0 && number >= min as f64 && number <= max as f64 => Ok(number as i64),
            _ => Err(ApiError::validation(
                &format!("/query/{name}"),
                format!("must be an integer from {min} to {max}"),
            )),
        }
    }

    pub fn query_boolean(&self, name: &str) -> Result<bool, ApiError> {
        match self.query_one(name) {
            None | Some("false") => Ok(false),
            Some("true") => Ok(true),
            Some(_) => Err(ApiError::validation(&format!("/query/{name}"), "must be boolean")),
        }
    }

    pub fn query_enum(&self, name: &str, allowed: &[&str], default: &str) -> Result<String, ApiError> {
        match self.query_one(name) {
            None => Ok(default.to_owned()),
            Some(value) if allowed.contains(&value) => Ok(value.to_owned()),
            Some(_) => Err(ApiError::validation(
                &format!("/query/{name}"),
                format!("must be one of {}", allowed.join(", ")),
            )),
        }
    }

    /// The `offset` and `limit` of a page: 0 and up, 1 to 500.
    pub fn page(&self) -> Result<(i64, i64), ApiError> {
        Ok((
            self.query_integer("offset", 0, 0, i64::MAX)?,
            self.query_integer("limit", 100, 1, 500)?,
        ))
    }

    fn parse_json(&self) -> Result<Option<Value>, ApiError> {
        if self.body.is_empty() {
            return Ok(None);
        }
        let is_json = self
            .headers
            .get(axum::http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.to_ascii_lowercase().contains("json"));
        if !is_json {
            return Ok(None);
        }
        serde_json::from_slice(&self.body)
            .map(Some)
            .map_err(|error| ApiError::validation("body", format!("not JSON: {error}")))
    }

    /// A required JSON object body.
    pub fn json(&self) -> Result<Map<String, Value>, ApiError> {
        match self.parse_json()? {
            Some(Value::Object(map)) => Ok(map),
            Some(_) => Err(ApiError::validation("/body", "must be object")),
            None => Err(ApiError::validation("/body", "request body is required")),
        }
    }

    /// An optional JSON object body.
    pub fn json_optional(&self) -> Result<Map<String, Value>, ApiError> {
        match self.parse_json()? {
            Some(Value::Object(map)) => Ok(map),
            Some(_) => Err(ApiError::validation("/body", "must be object")),
            None => Ok(Map::new()),
        }
    }
}

/// Typed reads of a JSON body's fields, refusing a field of the wrong type.
pub struct Fields<'a>(pub &'a Map<String, Value>);

impl Fields<'_> {
    pub fn string(&self, name: &str) -> Result<Option<String>, ApiError> {
        match self.0.get(name) {
            None => Ok(None),
            Some(Value::String(text)) => Ok(Some(text.clone())),
            Some(_) => Err(ApiError::validation(&format!("/body/{name}"), "must be string")),
        }
    }

    pub fn required_string(&self, name: &str) -> Result<String, ApiError> {
        self.string(name)?.ok_or_else(|| {
            ApiError::validation(
                &format!("/body/{name}"),
                format!("must have required property '{name}'"),
            )
        })
    }

    /// A string of `min` to `max` UTF-16 code units.
    pub fn bounded_string(&self, name: &str, min: usize, max: usize) -> Result<Option<String>, ApiError> {
        let value = self.string(name)?;
        if let Some(text) = &value {
            let length = js_length(text);
            if length < min || length > max {
                return Err(ApiError::validation(
                    &format!("/body/{name}"),
                    format!("must be {min} to {max} characters"),
                ));
            }
        }
        Ok(value)
    }

    pub fn track_id(&self, name: &str) -> Result<String, ApiError> {
        let value = self.required_string(name)?;
        if !is_track_id(&value) {
            return Err(ApiError::validation(
                &format!("/body/{name}"),
                "must match pattern \"^[a-f0-9]{64}$\"",
            ));
        }
        Ok(value)
    }

    /// An array of labels, each a string of 1 to 128 characters.
    pub fn labels(&self, name: &str) -> Result<Option<Vec<String>>, ApiError> {
        let Some(value) = self.0.get(name) else {
            return Ok(None);
        };
        let field = format!("/body/{name}");
        let items = value
            .as_array()
            .ok_or_else(|| ApiError::validation(&field, "must be array"))?;
        items
            .iter()
            .map(|item| match item.as_str() {
                Some(label) if (1..=128).contains(&js_length(label)) => Ok(label.to_owned()),
                _ => Err(ApiError::validation(
                    &field,
                    "items must be labels of 1 to 128 characters",
                )),
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Some)
    }

    pub fn object(&self, name: &str) -> Result<Option<&Map<String, Value>>, ApiError> {
        match self.0.get(name) {
            None => Ok(None),
            Some(Value::Object(map)) => Ok(Some(map)),
            Some(_) => Err(ApiError::validation(&format!("/body/{name}"), "must be object")),
        }
    }

    /// An object with a string `type`, as FilterSpec, GranteeSpec and
    /// ConditionSpec are.
    pub fn typed_object(&self, name: &str) -> Result<Option<&Map<String, Value>>, ApiError> {
        let value = self.object(name)?;
        if let Some(map) = value {
            if !map.get("type").is_some_and(Value::is_string) {
                return Err(ApiError::validation(
                    &format!("/body/{name}"),
                    "must have required property 'type'",
                ));
            }
        }
        Ok(value)
    }
}
