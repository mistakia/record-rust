//! Content processing (chapter 6, feature `ingest`): the local file, URL
//! and re-derivation pipelines over the pinned ffmpeg 9.1 and fpcalc 1.6.2.
//!
//! The node spawns both tools directly. record-node runs them from a forked
//! helper process only because a Node spawn copies the whole node's page
//! tables; a Rust spawn is a `posix_spawn`/`vfork`-style exec that costs the
//! same at any resident size, so no helper is needed.
//!
//! Metadata comes from the pinned ffmpeg too (its `ffmetadata` dump, its
//! stream listing, and stream copies of attached pictures), so every field
//! is a function of the toolchain the spec pins rather than of a second
//! parser. `codec` and `container` carry ffmpeg's names, which §6.3.2
//! leaves uncontrolled.

mod decode;
mod download;
mod fingerprint;
mod imports;
mod metadata;
mod pipeline;
mod strip;
mod toolchain;
mod tools;

pub use decode::{decode_audio, DecodedAudio, StreamInfo};
pub use fingerprint::{compute_fingerprint, FPCALC_ARGS};
pub use imports::{Ingest, ResolvedSource, Upload};
pub use pipeline::Target;
pub use strip::{probe_stream_kinds, strip_tags, STRIP_ARGS};
pub use toolchain::{verify_toolchain, Toolchain, PINNED_FFMPEG_VERSION, PINNED_FPCALC_VERSION};

/// Why an ingest step refused or failed; `code` is record-node's ingest
/// error code, which an `import:error` message carries.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IngestCode {
    ToolchainUnavailable,
    ToolchainMismatch,
    ToolFailed,
    NoAudio,
    EmptyFingerprint,
    DegenerateFingerprint,
    InvalidDuration,
    NonAudioStream,
    TrackIdCollision,
    DownloadFailed,
}

impl IngestCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ToolchainUnavailable => "toolchain_unavailable",
            Self::ToolchainMismatch => "toolchain_mismatch",
            Self::ToolFailed => "tool_failed",
            Self::NoAudio => "no_audio",
            Self::EmptyFingerprint => "empty_fingerprint",
            Self::DegenerateFingerprint => "degenerate_fingerprint",
            Self::InvalidDuration => "invalid_duration",
            Self::NonAudioStream => "non_audio_stream",
            Self::TrackIdCollision => "track_id_collision",
            Self::DownloadFailed => "download_failed",
        }
    }

    /// The chapter 7 code an `import:error` carries: the two §6.4.1 names,
    /// an internal error for a tool or download failure, and a validation
    /// error for audio the pipeline refuses.
    pub fn api_code(self) -> &'static str {
        match self {
            Self::DegenerateFingerprint => "DEGENERATE_FINGERPRINT",
            Self::TrackIdCollision => "TRACK_ID_COLLISION",
            Self::ToolchainUnavailable | Self::ToolchainMismatch | Self::ToolFailed | Self::DownloadFailed => {
                "INTERNAL_ERROR"
            }
            _ => "VALIDATION_ERROR",
        }
    }
}

#[derive(Clone, Debug, thiserror::Error)]
#[error("{}: {message}", code.as_str())]
pub struct IngestError {
    pub code: IngestCode,
    pub message: String,
}

impl IngestError {
    pub fn new(code: IngestCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
        }
    }
}

pub type IngestResult<T> = Result<T, IngestError>;
