//! yt-dlp: the arguments, one run with a timeout and a stderr tail, and the
//! `--dump-json` output as raw info objects (record-resolver `yt-dlp.ts`).

use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Command;

use super::{error, ResolverError, ResolverErrorCode};

/// The yt-dlp release this resolver is tested against, and the SHA-256 of
/// that release's platform-independent `yt-dlp` zipapp asset. Callers supply
/// the binary; nothing here downloads it. A different installed version is a
/// warning from `check_ytdlp_version`, not a failure.
pub const YTDLP_VERSION: &str = "2026.08.19";
pub const YTDLP_SHA256: &str = "1fa6733c37ea6fb51c99ad8fe785e7b7e5f3246c9b980230329d4fb72ed8d4d6";

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// Audio only, m4a first (the legacy preference), and always a direct HTTP(S)
/// file: an HLS or DASH manifest URL cannot be fetched as a single download.
pub const FORMAT_SELECTOR: &str =
    "bestaudio[ext=m4a][protocol~='^https?$']/bestaudio[protocol~='^https?$']/best[protocol~='^https?$']";

const STDERR_LIMIT: usize = 8192;

/// How long the pipes may stay open after yt-dlp is killed, in case a child
/// of its own still holds them.
const DRAIN_AFTER_KILL: Duration = Duration::from_secs(2);

/// The binary: `binary_path`, else `YTDLP_PATH` when set and non-empty, else
/// `yt-dlp` on PATH.
pub fn resolve_binary_path(binary_path: Option<&str>) -> String {
    binary_path_from(binary_path, std::env::var("YTDLP_PATH").ok().as_deref())
}

pub(crate) fn binary_path_from(binary_path: Option<&str>, env_path: Option<&str>) -> String {
    binary_path
        .or(env_path.filter(|path| !path.is_empty()))
        .unwrap_or("yt-dlp")
        .to_owned()
}

/// `--ignore-config` keeps a user or system yt-dlp config from changing the
/// output. `--flat-playlist` is deliberately absent: it omits the streaming
/// url. `--proxy` names a guarded proxy; yt-dlp never runs without one.
pub fn build_ytdlp_args(url: &str, proxy_url: &str, playlist: bool) -> Vec<String> {
    [
        "--ignore-config",
        "--proxy",
        proxy_url,
        "--dump-json",
        "--no-warnings",
        "--no-progress",
        if playlist { "--yes-playlist" } else { "--no-playlist" },
        "--format",
        FORMAT_SELECTOR,
        "--",
        url,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect()
}

struct RunResult {
    exit_code: Option<i32>,
    stdout: Vec<u8>,
    stderr: String,
}

async fn read_all(mut pipe: impl AsyncRead + Unpin) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = pipe.read_to_end(&mut out).await;
    out
}

/// The last STDERR_LIMIT bytes of a pipe, cut at a character boundary.
async fn read_tail(mut pipe: impl AsyncRead + Unpin) -> String {
    let mut tail = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(read) = pipe.read(&mut chunk).await {
        if read == 0 {
            break;
        }
        tail.extend_from_slice(&chunk[..read]);
        if tail.len() > 2 * STDERR_LIMIT {
            tail.drain(..tail.len() - STDERR_LIMIT);
        }
    }
    let text = String::from_utf8_lossy(&tail).into_owned();
    let mut start = text.len().saturating_sub(STDERR_LIMIT);
    while !text.is_char_boundary(start) {
        start += 1;
    }
    text[start..].to_owned()
}

async fn run(
    binary_path: &str,
    args: &[String],
    timeout: Duration,
    url: Option<&str>,
) -> Result<RunResult, ResolverError> {
    let mut child = Command::new(binary_path)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|spawn_error| match spawn_error.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => error(
                ResolverErrorCode::YtdlpNotFound,
                format!("yt-dlp not runnable at {binary_path}: {spawn_error}"),
            )
            .with_url(url),
            _ => error(
                ResolverErrorCode::YtdlpFailed,
                format!("yt-dlp failed to start: {spawn_error}"),
            )
            .with_url(url),
        })?;
    let stdout = tokio::spawn(read_all(child.stdout.take().expect("piped stdout")));
    let stderr = tokio::spawn(read_tail(child.stderr.take().expect("piped stderr")));
    let status = tokio::select! {
        status = child.wait() => Some(status),
        () = tokio::time::sleep(timeout) => None,
    };
    let Some(status) = status else {
        let _ = child.start_kill();
        let _ = child.wait().await;
        let stderr = tokio::time::timeout(DRAIN_AFTER_KILL, stderr)
            .await
            .ok()
            .and_then(Result::ok)
            .unwrap_or_default();
        stdout.abort();
        return Err(error(
            ResolverErrorCode::YtdlpTimeout,
            format!("yt-dlp did not finish within {}ms", timeout.as_millis()),
        )
        .with_url(url)
        .with_stderr(stderr));
    };
    let status = status.map_err(|wait_error| {
        error(ResolverErrorCode::YtdlpFailed, format!("yt-dlp failed: {wait_error}")).with_url(url)
    })?;
    let stdout = stdout.await.unwrap_or_default();
    let stderr = stderr.await.unwrap_or_default();
    Ok(RunResult {
        exit_code: status.code(),
        stdout,
        stderr,
    })
}

fn last_error_line(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.trim().split('\n').collect();
    lines
        .iter()
        .rev()
        .find(|line| line.starts_with("ERROR:"))
        .or(lines.last())
        .map(|line| (*line).to_owned())
        .unwrap_or_default()
}

fn exit_text(exit_code: Option<i32>) -> String {
    exit_code
        .map(|code| code.to_string())
        .unwrap_or_else(|| "by signal".to_owned())
}

/// Runs yt-dlp `--dump-json` through the proxy at `proxy_url` and returns one
/// raw info object per resolved entry. `binary_path` of `None` reads
/// `YTDLP_PATH`, then `yt-dlp` on PATH.
pub async fn dump_json(
    url: &str,
    proxy_url: &str,
    binary_path: Option<&str>,
    timeout: Duration,
    playlist: bool,
) -> Result<Vec<Value>, ResolverError> {
    let result = run(
        &resolve_binary_path(binary_path),
        &build_ytdlp_args(url, proxy_url, playlist),
        timeout,
        Some(url),
    )
    .await?;
    if result.exit_code != Some(0) {
        let reason = last_error_line(&result.stderr);
        let (code, message) = if reason.starts_with("ERROR: Unsupported URL") {
            (
                ResolverErrorCode::UnsupportedUrl,
                format!("no extractor supports {url}"),
            )
        } else {
            (
                ResolverErrorCode::YtdlpFailed,
                format!("yt-dlp exited {}: {reason}", exit_text(result.exit_code)),
            )
        };
        return Err(error(code, message).with_url(Some(url)).with_stderr(result.stderr));
    }
    String::from_utf8_lossy(&result.stdout)
        .split('\n')
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line).map_err(|_| {
                error(
                    ResolverErrorCode::YtdlpInvalidOutput,
                    "yt-dlp printed a line that is not JSON",
                )
                .with_url(Some(url))
            })
        })
        .collect()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct YtdlpVersionCheck {
    pub version: String,
    pub pinned: String,
    pub matches: bool,
}

/// The installed yt-dlp version against the pin. Call it once at startup and
/// warn on a mismatch.
pub async fn check_ytdlp_version(
    binary_path: Option<&str>,
    timeout: Duration,
) -> Result<YtdlpVersionCheck, ResolverError> {
    let args = ["--ignore-config".to_owned(), "--version".to_owned()];
    let result = run(&resolve_binary_path(binary_path), &args, timeout, None).await?;
    if result.exit_code != Some(0) {
        return Err(error(
            ResolverErrorCode::YtdlpFailed,
            format!("yt-dlp --version exited {}", exit_text(result.exit_code)),
        )
        .with_stderr(result.stderr));
    }
    let version = String::from_utf8_lossy(&result.stdout).trim().to_owned();
    Ok(YtdlpVersionCheck {
        matches: version == YTDLP_VERSION,
        version,
        pinned: YTDLP_VERSION.to_owned(),
    })
}
