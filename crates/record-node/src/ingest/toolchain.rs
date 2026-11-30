//! The toolchain pins (§6.1.5, §6.2.4): the F7 vectors were produced by
//! exactly ffmpeg 9.1 and fpcalc 1.6.2, so ingest refuses any other version.
//! The binary paths (`ffmpeg_path`, `fpcalc_path`) are the only configurable
//! part (§6.1.2).

use super::tools::run_tool;
use super::{IngestCode, IngestError, IngestResult};

pub const PINNED_FFMPEG_VERSION: &str = "9.1";
pub const PINNED_FPCALC_VERSION: &str = "1.6.2";

/// A toolchain whose versions matched the pins. Only [`verify_toolchain`]
/// makes one, so no ingest runs on unchecked tools.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Toolchain {
    pub ffmpeg_path: String,
    pub fpcalc_path: String,
}

/// A distribution suffix on the pinned version (9.1-1ubuntu1) still matches.
fn matches_pin(found: &str, pinned: &str) -> bool {
    found == pinned || found.strip_prefix(pinned).is_some_and(|rest| rest.starts_with('-'))
}

/// The version word after `<tool> version ` on the first line, the tool
/// name matched without case (fpcalc prints `fpcalc version`).
fn version_of(first_line: &str, tool: &str) -> Option<String> {
    let prefix = format!("{tool} version ");
    let head = first_line.get(..prefix.len())?;
    if !head.eq_ignore_ascii_case(&prefix) {
        return None;
    }
    first_line[prefix.len()..].split_whitespace().next().map(str::to_owned)
}

async fn read_version(path: &str, tool: &str) -> IngestResult<String> {
    let output = run_tool(path, &["-version"]).await?;
    let stdout = String::from_utf8_lossy(&output.stdout);
    let first_line = stdout.lines().next().unwrap_or_default();
    match version_of(first_line, tool) {
        Some(version) if output.exit_code == 0 => Ok(version),
        _ => Err(IngestError::new(
            IngestCode::ToolchainUnavailable,
            format!(
                "{tool} at {path} did not report a version (exit {}): {first_line}",
                output.exit_code
            ),
        )),
    }
}

pub async fn verify_toolchain(ffmpeg_path: &str, fpcalc_path: &str) -> IngestResult<Toolchain> {
    let ffmpeg_version = read_version(ffmpeg_path, "ffmpeg").await?;
    let fpcalc_version = read_version(fpcalc_path, "fpcalc").await?;
    let mismatches: Vec<String> = [
        ("ffmpeg", &ffmpeg_version, PINNED_FFMPEG_VERSION),
        ("fpcalc", &fpcalc_version, PINNED_FPCALC_VERSION),
    ]
    .into_iter()
    .filter(|(_, found, pinned)| !matches_pin(found, pinned))
    .map(|(tool, found, pinned)| format!("{tool} {found} (pinned {pinned})"))
    .collect();
    if !mismatches.is_empty() {
        return Err(IngestError::new(
            IngestCode::ToolchainMismatch,
            format!("ingest refuses an unpinned toolchain: {}", mismatches.join(", ")),
        ));
    }
    Ok(Toolchain {
        ffmpeg_path: ffmpeg_path.to_owned(),
        fpcalc_path: fpcalc_path.to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_and_pins() {
        assert_eq!(
            version_of("ffmpeg version 9.1 Copyright (c) 2000-2026", "ffmpeg").as_deref(),
            Some("9.1")
        );
        assert_eq!(version_of("fpcalc version 1.6.2", "fpcalc").as_deref(), Some("1.6.2"));
        assert_eq!(version_of("FPCALC VERSION 1.6.2", "fpcalc").as_deref(), Some("1.6.2"));
        assert_eq!(version_of("something else", "ffmpeg"), None);
        assert!(matches_pin("9.1", "9.1"));
        assert!(matches_pin("9.1-1ubuntu1", "9.1"));
        assert!(!matches_pin("9.10", "9.1"));
        assert!(!matches_pin("7.1.1", "9.1"));
    }
}
