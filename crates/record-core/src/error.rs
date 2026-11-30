//! Identifiable protocol errors. Callers branch on `code`, never on message
//! text; the spec defines verdicts, not reason codes, so the codes are this
//! implementation's (they follow record-node's).

use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    MalformedEncoding,
    NonCanonicalEncoding,
    SizeExceeded,
    InvalidShape,
    InvalidCid,
    InvalidPublicKey,
    InvalidPrivateKey,
    TestKeyRefused,
    InvalidFingerprint,
    InvalidLibraryName,
    InvalidLibraryAddress,
    LibraryRejected,
    LibraryUnopenable,
    UnsupportedAcType,
    InvalidOperation,
    InvalidSignature,
    UnauthorisedWriter,
    InvalidClock,
    CapabilityDenied,
    CapabilityExpired,
    CapabilityRevoked,
    DuplicateEntry,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolError {
    pub code: ErrorCode,
    pub message: String,
}

impl ProtocolError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }

    pub fn shape(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidShape, message)
    }

    pub fn operation(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidOperation, message)
    }
}

impl fmt::Display for ProtocolError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ProtocolError {}

pub type ProtocolResult<T> = Result<T, ProtocolError>;
