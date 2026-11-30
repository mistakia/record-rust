//! Chromaprint fingerprinting through fpcalc (§6.1). The §6.1.6 degeneracy
//! rule is record-core's (`record_core::fingerprint`).

use std::path::Path;

use super::tools::run_tool;
use super::{IngestCode, IngestError, IngestResult, Toolchain};

/// Algorithm 2 is requested explicitly whatever the tool default, and
/// nothing else that shapes the fingerprint is passed (§6.1.2); `-json` only
/// selects the output format.
pub const FPCALC_ARGS: [&str; 3] = ["-json", "-algorithm", "2"];

fn rejection(stderr: &str, exit_code: i32) -> IngestError {
    let trimmed = stderr.trim();
    let message = if trimmed.is_empty() {
        format!("fpcalc exited {exit_code}")
    } else {
        trimmed.to_owned()
    };
    let lower = message.to_lowercase();
    let code = if lower.contains("empty fingerprint") {
        IngestCode::EmptyFingerprint
    } else if lower.contains("audio stream") || lower.contains("invalid data") {
        IngestCode::NoAudio
    } else {
        IngestCode::ToolFailed
    };
    IngestError::new(code, message)
}

/// The fingerprint of the file as uploaded. Callers never pass the
/// tag-stripped copy (§6.1.2.1). An empty fingerprint, an error exit, or no
/// decodable audio refuses the ingest (§6.4.1 step 1).
pub async fn compute_fingerprint(file_path: &Path, toolchain: &Toolchain) -> IngestResult<String> {
    let mut args: Vec<&std::ffi::OsStr> = FPCALC_ARGS.iter().map(std::ffi::OsStr::new).collect();
    args.push(file_path.as_os_str());
    let output = run_tool(&toolchain.fpcalc_path, &args).await?;
    if output.exit_code != 0 {
        return Err(rejection(&output.stderr, output.exit_code));
    }
    let shown = file_path.display();
    let parsed: serde_json::Value = serde_json::from_slice(&output.stdout)
        .map_err(|_| IngestError::new(IngestCode::ToolFailed, format!("fpcalc printed no JSON for {shown}")))?;
    let fingerprint = parsed
        .get("fingerprint")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| {
            IngestError::new(
                IngestCode::ToolFailed,
                format!("fpcalc printed no fingerprint for {shown}"),
            )
        })?;
    if fingerprint.is_empty() {
        return Err(IngestError::new(
            IngestCode::EmptyFingerprint,
            format!("fpcalc produced an empty fingerprint for {shown}"),
        ));
    }
    Ok(fingerprint.to_owned())
}
