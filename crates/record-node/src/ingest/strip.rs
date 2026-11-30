//! Tag stripping through ffmpeg (§6.2, §6.3.4).

use std::path::Path;

use super::tools::run_tool;
use super::{IngestCode, IngestError, IngestResult, Toolchain};

/// The §6.2.3 reference flags: audio streams only, stream copy with no
/// re-encode, no encoder-version tag, no metadata.
pub const STRIP_ARGS: [&str; 7] = ["-map", "0:a", "-codec:a", "copy", "-bitexact", "-map_metadata", "-1"];

const QUIET_ARGS: [&str; 4] = ["-hide_banner", "-nostdin", "-loglevel", "error"];

/// The stream kinds ffmpeg lists for a file, in order (`Audio`, `Video`).
/// ffmpeg exits non-zero here because no output is named; the listing is
/// on stderr.
pub async fn probe_stream_kinds(file_path: &Path, toolchain: &Toolchain) -> IngestResult<Vec<String>> {
    let args: Vec<&std::ffi::OsStr> = ["-hide_banner", "-nostdin", "-i"]
        .iter()
        .map(std::ffi::OsStr::new)
        .chain(std::iter::once(file_path.as_os_str()))
        .collect();
    let output = run_tool(&toolchain.ffmpeg_path, &args).await?;
    Ok(output
        .stderr
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("Stream #")?;
            let mut parts = rest.splitn(3, ": ");
            parts.next()?;
            let kind = parts.next()?;
            kind.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_')
                .then(|| kind.to_owned())
        })
        .collect())
}

/// Writes the tag-stripped copy of `input` to `output`, whose extension
/// selects the container (the caller keeps the source's), then checks the
/// copy holds audio streams only, so embedded artwork never reaches the blob.
pub async fn strip_tags(input: &Path, output: &Path, toolchain: &Toolchain) -> IngestResult<()> {
    let mut args: Vec<&std::ffi::OsStr> = QUIET_ARGS.iter().map(std::ffi::OsStr::new).collect();
    args.extend(["-y", "-i"].iter().map(std::ffi::OsStr::new));
    args.push(input.as_os_str());
    args.extend(STRIP_ARGS.iter().map(std::ffi::OsStr::new));
    args.push(output.as_os_str());
    let result = run_tool(&toolchain.ffmpeg_path, &args).await?;
    if result.exit_code != 0 {
        let reason = result.stderr.trim();
        return Err(IngestError::new(
            IngestCode::ToolFailed,
            format!(
                "ffmpeg tag strip failed for {}: {}",
                input.display(),
                if reason.is_empty() {
                    format!("exit {}", result.exit_code)
                } else {
                    reason.to_owned()
                }
            ),
        ));
    }
    let kinds = probe_stream_kinds(output, toolchain).await?;
    if kinds.is_empty() {
        return Err(IngestError::new(
            IngestCode::NoAudio,
            format!("tag-stripped copy of {} has no audio stream", input.display()),
        ));
    }
    let foreign: Vec<&str> = kinds
        .iter()
        .map(String::as_str)
        .filter(|kind| *kind != "Audio")
        .collect();
    if !foreign.is_empty() {
        return Err(IngestError::new(
            IngestCode::NonAudioStream,
            format!(
                "tag-stripped copy of {} carries {} streams",
                input.display(),
                foreign.join(", ")
            ),
        ));
    }
    Ok(())
}
