//! UniFFI surface of Record for Swift. At the spike stage it exposes one real
//! protocol call so the XCFramework build and the simulator run are proven.

uniffi::setup_scaffolding!();

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum RecordError {
    #[error("{message}")]
    Invalid { message: String },
}

/// The content ID of a protocol object given as JSON, where an
/// integer-valued number is a CBOR integer as in record-node.
#[uniffi::export]
pub fn content_id_of_json(json: String) -> Result<String, RecordError> {
    let value: serde_json::Value =
        serde_json::from_str(&json).map_err(|error| RecordError::Invalid {
            message: error.to_string(),
        })?;
    let ipld =
        record_core::dag_cbor::ipld_from_json(&value).map_err(|error| RecordError::Invalid {
            message: error.to_string(),
        })?;
    record_core::content_id::content_id(&ipld).map_err(|error| RecordError::Invalid {
        message: error.to_string(),
    })
}
