//! The error envelope every non-2xx response carries:
//! `{ error: { code, message, resolver_code?, details? } }`, with a code
//! from 7-http-api.yaml's enum.

use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use record_core::error::ProtocolError;
use serde_json::{json, Map, Value};

use crate::peer::PeerError;
use crate::resolver::ResolverError;

#[derive(Debug)]
pub struct ApiError {
    pub status: u16,
    pub code: &'static str,
    pub message: String,
    pub resolver_code: Option<&'static str>,
    pub details: Option<Vec<(String, String)>>,
}

impl ApiError {
    pub fn new(status: u16, code: &'static str, message: impl Into<String>) -> Self {
        Self {
            status,
            code,
            message: message.into(),
            resolver_code: None,
            details: None,
        }
    }

    /// A request that breaks 7-http-api.yaml's schema.
    pub fn validation(field: &str, message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            details: Some(vec![(field.to_owned(), message.clone())]),
            ..Self::new(400, "VALIDATION_ERROR", message)
        }
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(404, "NOT_FOUND", message)
    }
}

/// `invalid_shape` from `InvalidShape`: the reference node's code names.
fn snake_case(code: &impl std::fmt::Debug) -> String {
    let mut out = String::new();
    for (index, character) in format!("{code:?}").chars().enumerate() {
        if character.is_ascii_uppercase() {
            if index > 0 {
                out.push('_');
            }
            out.push(character.to_ascii_lowercase());
        } else {
            out.push(character);
        }
    }
    out
}

impl From<ProtocolError> for ApiError {
    fn from(error: ProtocolError) -> Self {
        Self {
            details: Some(vec![(snake_case(&error.code), error.message.clone())]),
            ..Self::new(400, "VALIDATION_ERROR", error.message)
        }
    }
}

impl From<PeerError> for ApiError {
    fn from(error: PeerError) -> Self {
        match error {
            PeerError::NotFound(message) => Self::new(404, "NOT_FOUND", message),
            PeerError::Conflict(message) => Self::new(409, "CONFLICT", message),
            PeerError::Forbidden(message) => Self::new(403, "FORBIDDEN", message),
            PeerError::CapabilityExpired(message) => Self::new(403, "CAPABILITY_EXPIRED", message),
            PeerError::CapabilityRevoked(message) => Self::new(403, "CAPABILITY_REVOKED", message),
            PeerError::Invalid(message) => Self::new(400, "VALIDATION_ERROR", message),
            PeerError::Protocol(error) => error.into(),
            PeerError::Internal(message) => {
                eprintln!("record-node: {message}");
                Self::new(500, "INTERNAL_ERROR", "internal error")
            }
        }
    }
}

impl From<ResolverError> for ApiError {
    fn from(error: ResolverError) -> Self {
        if error.code.is_input_error() {
            return Self::new(400, "VALIDATION_ERROR", error.message);
        }
        Self {
            resolver_code: Some(error.code.as_str()),
            ..Self::new(502, "RESOLVER_FAILED", error.message)
        }
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = Map::new();
        body.insert("code".into(), Value::from(self.code));
        body.insert("message".into(), Value::from(self.message));
        if let Some(code) = self.resolver_code {
            body.insert("resolver_code".into(), Value::from(code));
        }
        if let Some(details) = self.details {
            body.insert(
                "details".into(),
                Value::Array(
                    details
                        .into_iter()
                        .map(|(field, message)| json!({ "field": field, "message": message }))
                        .collect(),
                ),
            );
        }
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        json_response(status, &json!({ "error": body }))
    }
}

pub fn json_response(status: StatusCode, value: &Value) -> Response {
    let mut response = (status, value.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    response
}

pub type ApiResult = Result<Response, ApiError>;
