//! URL resolution (§6.4.2 step 1), after record-resolver: the URL must be
//! http(s), its host must resolve only to public addresses, and yt-dlp
//! (`ytdlp_path`, else `YTDLP_PATH`, else `yt-dlp` on PATH) prints one JSON
//! record per line, each reduced to a source pointer and its display fields.
//! An input the resolver refuses is the caller's error; anything else is the
//! resolver's failure, with its code.
//!
//! record-resolver also runs yt-dlp behind a loopback proxy that re-checks
//! every connection's destination, so a name re-resolved to a private
//! address mid-download is refused too; that proxy is ported with the rest of
//! the resolver in the ingest phase.

pub mod destination;

use std::process::Stdio;
use std::time::Duration;

use serde_json::{Map, Value};
use tokio::io::AsyncReadExt;
use tokio::process::Command;

pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
pub const FORMAT_SELECTOR: &str =
    "bestaudio[ext=m4a][protocol~='^https?$']/bestaudio[protocol~='^https?$']/best[protocol~='^https?$']";
const STDERR_LIMIT: usize = 8192;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResolverErrorCode {
    MissingUrl,
    InvalidUrl,
    BlockedDestination,
    UnsupportedUrl,
    YtdlpNotFound,
    YtdlpFailed,
    YtdlpTimeout,
    YtdlpInvalidOutput,
}

impl ResolverErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::MissingUrl => "MISSING_URL",
            Self::InvalidUrl => "INVALID_URL",
            Self::BlockedDestination => "BLOCKED_DESTINATION",
            Self::UnsupportedUrl => "UNSUPPORTED_URL",
            Self::YtdlpNotFound => "YTDLP_NOT_FOUND",
            Self::YtdlpFailed => "YTDLP_FAILED",
            Self::YtdlpTimeout => "YTDLP_TIMEOUT",
            Self::YtdlpInvalidOutput => "YTDLP_INVALID_OUTPUT",
        }
    }

    /// An error in the caller's input, as opposed to the resolver's.
    pub fn is_input_error(self) -> bool {
        matches!(
            self,
            Self::MissingUrl | Self::InvalidUrl | Self::BlockedDestination | Self::UnsupportedUrl
        )
    }
}

#[derive(Clone, Debug, thiserror::Error)]
#[error("{message}")]
pub struct ResolverError {
    pub code: ResolverErrorCode,
    pub message: String,
}

fn error(code: ResolverErrorCode, message: impl Into<String>) -> ResolverError {
    ResolverError {
        code,
        message: message.into(),
    }
}

/// A non-empty http or https URL, trimmed.
pub fn validate_url(url: Option<&str>) -> Result<String, ResolverError> {
    let trimmed = url.map(str::trim).unwrap_or_default();
    if trimmed.is_empty() {
        return Err(error(ResolverErrorCode::MissingUrl, "missing url"));
    }
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| error(ResolverErrorCode::InvalidUrl, format!("not a valid url: {trimmed}")))?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(error(
            ResolverErrorCode::InvalidUrl,
            format!("not an http(s) url: {trimmed}"),
        ));
    }
    Ok(trimmed.to_owned())
}

fn text(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|text| !text.is_empty())
        .map(str::to_owned)
}

fn text_list(value: Option<&Value>) -> Option<String> {
    let items: Vec<String> = value?.as_array()?.iter().filter_map(|item| text(Some(item))).collect();
    text(Some(&Value::from(items.join(", "))))
}

/// One yt-dlp record as a resolver entry: `extractor`, `id` and the direct
/// `url` required, display fields when present. The streaming `url` and
/// `http_headers` are for a download only and never reach the API.
pub fn format_entry(raw: &Value) -> Option<Map<String, Value>> {
    let info = raw.as_object()?;
    let extractor = text(info.get("extractor"))
        .or_else(|| text(info.get("extractor_key")))?
        .to_lowercase();
    let id = match info.get("id") {
        Some(Value::Number(number)) if number.as_f64().is_some_and(f64::is_finite) => number.to_string(),
        other => text(other)?,
    };
    let url = text(info.get("url"))?;
    let mut entry = Map::new();
    entry.insert("extractor".into(), Value::from(extractor));
    entry.insert("id".into(), Value::from(id));
    entry.insert("url".into(), Value::from(url));
    let fields = [
        (
            "fulltitle",
            text(info.get("fulltitle")).or_else(|| text(info.get("title"))),
        ),
        ("thumbnail", text(info.get("thumbnail"))),
        (
            "artist",
            text(info.get("artist"))
                .or_else(|| text_list(info.get("artists")))
                .or_else(|| text(info.get("creator")))
                .or_else(|| text_list(info.get("creators")))
                .or_else(|| text(info.get("uploader"))),
        ),
        (
            "alt_title",
            text(info.get("alt_title")).or_else(|| text(info.get("track"))),
        ),
        ("upload_date", text(info.get("upload_date"))),
        ("webpage_url", text(info.get("webpage_url"))),
    ];
    for (name, value) in fields {
        if let Some(value) = value {
            entry.insert(name.into(), Value::from(value));
        }
    }
    if let Some(duration) = info
        .get("duration")
        .and_then(Value::as_f64)
        .filter(|d| d.is_finite() && *d >= 0.0)
    {
        entry.insert("duration".into(), crate::index::reads::js_number(duration));
    }
    Some(entry)
}

/// The API ResolverEntry: the source pointer and display fields only.
pub fn to_resolver_entry(entry: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for field in [
        "extractor",
        "id",
        "fulltitle",
        "thumbnail",
        "artist",
        "alt_title",
        "upload_date",
        "webpage_url",
        "duration",
    ] {
        if let Some(value) = entry.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    out
}

pub fn ytdlp_args(url: &str) -> Vec<String> {
    [
        "--ignore-config",
        "--dump-json",
        "--no-warnings",
        "--no-progress",
        "--no-playlist",
        "--format",
        FORMAT_SELECTOR,
        "--",
        url,
    ]
    .iter()
    .map(|arg| (*arg).to_owned())
    .collect()
}

fn last_error_line(stderr: &str) -> String {
    let lines: Vec<&str> = stderr.trim().lines().collect();
    lines
        .iter()
        .rev()
        .find(|line| line.starts_with("ERROR:"))
        .or(lines.last())
        .map(|line| (*line).to_owned())
        .unwrap_or_default()
}

pub struct Resolver {
    binary: String,
    timeout: Duration,
}

impl Resolver {
    pub fn new(ytdlp_path: Option<&str>) -> Self {
        let binary = ytdlp_path
            .map(str::to_owned)
            .or_else(|| std::env::var("YTDLP_PATH").ok().filter(|path| !path.is_empty()))
            .unwrap_or_else(|| "yt-dlp".to_owned());
        Self {
            binary,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Resolve a URL to its entries.
    pub async fn resolve(&self, url: Option<&str>) -> Result<Vec<Map<String, Value>>, ResolverError> {
        let url = validate_url(url)?;
        destination::assert_public_destination(&url).await?;
        let raw = self.dump_json(&url).await?;
        raw.iter()
            .enumerate()
            .map(|(index, raw)| {
                format_entry(raw).ok_or_else(|| {
                    error(
                        ResolverErrorCode::YtdlpInvalidOutput,
                        format!("yt-dlp entry {index} lacks an extractor, id or direct url"),
                    )
                })
            })
            .collect()
    }

    async fn dump_json(&self, url: &str) -> Result<Vec<Value>, ResolverError> {
        let mut child = Command::new(&self.binary)
            .args(ytdlp_args(url))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|spawn_error| match spawn_error.kind() {
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => error(
                    ResolverErrorCode::YtdlpNotFound,
                    format!("yt-dlp not runnable at {}: {spawn_error}", self.binary),
                ),
                _ => error(
                    ResolverErrorCode::YtdlpFailed,
                    format!("yt-dlp failed to start: {spawn_error}"),
                ),
            })?;
        let mut stdout = child.stdout.take().expect("piped");
        let mut stderr = child.stderr.take().expect("piped");
        let run = async {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let (read_out, read_err, status) =
                tokio::join!(stdout.read_to_end(&mut out), stderr.read_to_end(&mut err), child.wait());
            read_out.and(read_err).and(status).map(|status| (status, out, err))
        };
        let (status, out, err) = match tokio::time::timeout(self.timeout, run).await {
            Err(_) => {
                return Err(error(
                    ResolverErrorCode::YtdlpTimeout,
                    format!("yt-dlp did not finish within {}ms", self.timeout.as_millis()),
                ))
            }
            Ok(Err(io_error)) => return Err(error(ResolverErrorCode::YtdlpFailed, io_error.to_string())),
            Ok(Ok(result)) => result,
        };
        let stderr_text = String::from_utf8_lossy(&err);
        let stderr_text = &stderr_text[stderr_text.len().saturating_sub(STDERR_LIMIT)..];
        if !status.success() {
            let reason = last_error_line(stderr_text);
            if reason.starts_with("ERROR: Unsupported URL") {
                return Err(error(
                    ResolverErrorCode::UnsupportedUrl,
                    format!("no extractor supports {url}"),
                ));
            }
            let code = status
                .code()
                .map(|code| code.to_string())
                .unwrap_or_else(|| "by signal".to_owned());
            return Err(error(
                ResolverErrorCode::YtdlpFailed,
                format!("yt-dlp exited {code}: {reason}"),
            ));
        }
        String::from_utf8_lossy(&out)
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str(line).map_err(|_| {
                    error(
                        ResolverErrorCode::YtdlpInvalidOutput,
                        "yt-dlp printed a line that is not JSON",
                    )
                })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn urls_must_be_http() {
        assert_eq!(validate_url(None).unwrap_err().code, ResolverErrorCode::MissingUrl);
        assert_eq!(
            validate_url(Some("ftp://example.com/x")).unwrap_err().code,
            ResolverErrorCode::InvalidUrl
        );
        assert_eq!(
            validate_url(Some(" https://example.com/x ")).unwrap(),
            "https://example.com/x"
        );
    }

    #[test]
    fn entries_need_extractor_id_and_url() {
        let entry = format_entry(&json!({
            "extractor": "Conformance", "id": "c1", "url": "http://x/stream", "title": "T", "duration": 5,
            "http_headers": { "User-Agent": "x" }
        }))
        .unwrap();
        let api = to_resolver_entry(&entry);
        assert_eq!(
            api,
            json!({ "extractor": "conformance", "id": "c1", "fulltitle": "T", "duration": 5 })
                .as_object()
                .unwrap()
                .clone()
        );
        assert!(format_entry(&json!({ "extractor": "x", "url": "http://x" })).is_none());
    }
}
