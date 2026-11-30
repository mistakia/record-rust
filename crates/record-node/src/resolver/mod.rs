//! URL resolution (§6.4.2 step 1), ported from record-resolver: the URL must
//! be http(s), its host must resolve only to public addresses, and yt-dlp
//! (`binary_path`, else `YTDLP_PATH`, else `yt-dlp` on PATH) prints one JSON
//! record per line, each reduced to a resolved entry. yt-dlp runs only
//! through a guarded loopback proxy (`guarded_proxy`), so a redirect or an
//! extractor fetch to a non-public host is refused too. An input the resolver
//! refuses is the caller's error; anything else is the resolver's failure,
//! with its code.

pub mod destination;
pub mod guarded_proxy;
pub mod ytdlp;

#[cfg(test)]
mod tests;

use std::time::Duration;

use serde_json::{Map, Value};

pub use destination::{
    address_class, assert_public_addresses, assert_public_destination, guarded, guarded_lookup, ip_class,
    system_lookup, AddressClass, GuardedLookup, LookupAll,
};
pub use guarded_proxy::{with_guarded_proxy, GuardedProxy};
pub use ytdlp::{
    build_ytdlp_args, check_ytdlp_version, dump_json, resolve_binary_path, YtdlpVersionCheck, DEFAULT_TIMEOUT,
    FORMAT_SELECTOR, YTDLP_SHA256, YTDLP_VERSION,
};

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

/// A resolver failure: its code, a message, the URL it concerns, yt-dlp's
/// stderr tail when yt-dlp ran, and the failure it relabels, if any.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
#[error("{message}")]
pub struct ResolverError {
    pub code: ResolverErrorCode,
    pub message: String,
    pub url: Option<String>,
    pub stderr: Option<String>,
    pub cause: Option<Box<ResolverError>>,
}

impl ResolverError {
    pub fn new(code: ResolverErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            url: None,
            stderr: None,
            cause: None,
        }
    }

    pub fn with_url(mut self, url: Option<&str>) -> Self {
        self.url = url.map(str::to_owned);
        self
    }

    pub fn with_stderr(mut self, stderr: impl Into<String>) -> Self {
        self.stderr = Some(stderr.into());
        self
    }
}

fn error(code: ResolverErrorCode, message: impl Into<String>) -> ResolverError {
    ResolverError::new(code, message)
}

/// A non-empty http or https URL, trimmed.
pub fn validate_url(url: Option<&str>) -> Result<String, ResolverError> {
    let trimmed = url.map(str::trim).unwrap_or_default();
    if trimmed.is_empty() {
        return Err(error(ResolverErrorCode::MissingUrl, "missing url"));
    }
    let parsed = url::Url::parse(trimmed).map_err(|_| {
        error(ResolverErrorCode::InvalidUrl, format!("not a valid url: {trimmed}")).with_url(Some(trimmed))
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(
            error(ResolverErrorCode::InvalidUrl, format!("not an http(s) url: {trimmed}")).with_url(Some(trimmed)),
        );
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

fn headers(value: Option<&Value>) -> Option<Map<String, Value>> {
    let headers: Map<String, Value> = value?
        .as_object()?
        .iter()
        .filter(|(_, value)| value.is_string())
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    (!headers.is_empty()).then_some(headers)
}

/// The persistable §2.4.2 fields, in order.
pub const SPEC_FIELDS: [&str; 9] = [
    "extractor",
    "id",
    "fulltitle",
    "thumbnail",
    "artist",
    "alt_title",
    "upload_date",
    "webpage_url",
    "duration",
];

/// One yt-dlp info object as a resolved entry: `extractor`, `id` and the
/// direct `url` required, the display fields when present, and the
/// download-only `ext` and string-valued `http_headers`. `None` when the
/// object lacks the extractor, id or direct url. Absent fields are omitted.
pub fn format_entry(raw: &Value) -> Option<Map<String, Value>> {
    let info = raw.as_object()?;
    // `extractor` before `extractor_key`: it matches the legacy keys and the
    // §2.4.2 examples ("youtube", "bandcamp").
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
    if let Some(ext) = text(info.get("ext")) {
        entry.insert("ext".into(), Value::from(ext));
    }
    if let Some(headers) = headers(info.get("http_headers")) {
        entry.insert("http_headers".into(), Value::Object(headers));
    }
    Some(entry)
}

/// The persistable §2.4.2 entry. Copies only the spec fields, so the streaming
/// url, the download headers and anything else ephemeral never reach the log.
pub fn to_resolver_entry(entry: &Map<String, Value>) -> Map<String, Value> {
    let mut out = Map::new();
    for field in SPEC_FIELDS {
        if let Some(value) = entry.get(field) {
            out.insert(field.into(), value.clone());
        }
    }
    out
}

/// How one resolution runs.
#[derive(Clone)]
pub struct ResolveOptions {
    /// yt-dlp binary; `None` reads `YTDLP_PATH`, then `yt-dlp` on PATH, at
    /// each resolution.
    pub binary_path: Option<String>,
    /// Kill yt-dlp after this long.
    pub timeout: Duration,
    /// Resolve every entry of a URL that names both an item and its playlist.
    /// A URL that names only a playlist resolves to all its entries either way.
    pub playlist: bool,
    /// DNS lookup for the input URL's destination check; `None` is the system
    /// resolver. yt-dlp's own connections always go through `guarded_lookup`.
    pub lookup: Option<LookupAll>,
}

impl Default for ResolveOptions {
    fn default() -> Self {
        Self {
            binary_path: None,
            timeout: DEFAULT_TIMEOUT,
            playlist: false,
            lookup: None,
        }
    }
}

/// Resolves a URL to one entry per audio item it names (spec §6.4.2 step 1).
/// Every entry carries a direct `url` for the download step; strip it with
/// `to_resolver_entry` before persisting (§2.4.2). A URL whose host is not
/// public is refused before yt-dlp runs, and yt-dlp connects only through a
/// guarded proxy. The direct urls are not checked here: the caller that
/// fetches one checks it, on every redirect hop, through `guarded_lookup`.
pub async fn resolve_url(
    url: Option<&str>,
    options: &ResolveOptions,
) -> Result<Vec<Map<String, Value>>, ResolverError> {
    let valid_url = validate_url(url)?;
    assert_public_destination(&valid_url, options.lookup.as_ref()).await?;
    let target = valid_url.as_str();
    let raw_entries = with_guarded_proxy(None, |proxy_url| async move {
        dump_json(
            target,
            &proxy_url,
            options.binary_path.as_deref(),
            options.timeout,
            options.playlist,
        )
        .await
    })
    .await?;
    raw_entries
        .iter()
        .enumerate()
        .map(|(index, raw)| {
            format_entry(raw).ok_or_else(|| {
                error(
                    ResolverErrorCode::YtdlpInvalidOutput,
                    format!("yt-dlp entry {index} lacks an extractor, id or direct url"),
                )
                .with_url(Some(&valid_url))
            })
        })
        .collect()
}

/// The resolver a node holds: its options, applied to every resolution.
pub struct Resolver {
    options: ResolveOptions,
}

impl Resolver {
    /// `ytdlp_path` of `None` falls back to `YTDLP_PATH`, then `yt-dlp`.
    pub fn new(ytdlp_path: Option<&str>) -> Self {
        Self::with_options(ResolveOptions {
            binary_path: ytdlp_path.map(str::to_owned),
            ..ResolveOptions::default()
        })
    }

    pub fn with_options(options: ResolveOptions) -> Self {
        Self { options }
    }

    /// Resolve a URL to its entries.
    pub async fn resolve(&self, url: Option<&str>) -> Result<Vec<Map<String, Value>>, ResolverError> {
        resolve_url(url, &self.options).await
    }
}
