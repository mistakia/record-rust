//! The §6.4.2 step 3 download: stream a resolved audio URL to a file.
//!
//! The URL comes from yt-dlp, so it is untrusted: every hop, the first and
//! each redirect, must reach a public address. Redirects are followed by
//! hand so each hop is checked, and a named host resolves through the
//! resolver's guarded lookup, so the address checked is the address
//! connected to. A response that breaks off resumes with a Range request at
//! the byte the file ends on, as media hosts cut long responses.

use std::net::{IpAddr, SocketAddr};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use futures::StreamExt;
use reqwest::dns::{Addrs, Name, Resolve, Resolving};
use reqwest::header::{HeaderMap, HeaderName, HeaderValue, CONTENT_RANGE, LOCATION, RANGE};
use reqwest::{redirect, Client, Response, StatusCode};
use serde_json::{Map, Value};
use tokio::io::AsyncWriteExt;

use super::{IngestCode, IngestError, IngestResult};
use crate::resolver::destination::{address_class, guarded_lookup};

const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(10 * 60);
const MAX_REDIRECTS: usize = 10;
const MAX_RESUMES: usize = 8;
/// Credentials yt-dlp gathered for one origin are not sent to another.
const ORIGIN_BOUND_HEADERS: [&str; 2] = ["authorization", "cookie"];

fn failed(message: impl std::fmt::Display) -> IngestError {
    IngestError::new(
        IngestCode::DownloadFailed,
        format!("download of the resolved audio {message}"),
    )
}

/// Resolves every name through the guarded lookup, refusing one with any
/// non-public address.
struct GuardedResolver;

impl Resolve for GuardedResolver {
    fn resolve(&self, name: Name) -> Resolving {
        Box::pin(async move {
            let addresses: Vec<IpAddr> = guarded_lookup(name.as_str())
                .await
                .map_err(|error| -> Box<dyn std::error::Error + Send + Sync> { Box::new(error) })?;
            let addrs: Addrs = Box::new(addresses.into_iter().map(|address| SocketAddr::new(address, 0)));
            Ok(addrs)
        })
    }
}

fn client() -> IngestResult<Client> {
    Client::builder()
        .redirect(redirect::Policy::none())
        .dns_resolver(Arc::new(GuardedResolver))
        .timeout(DOWNLOAD_TIMEOUT)
        .build()
        .map_err(|error| failed(format!("could not start: {error}")))
}

fn header_map(headers: &Map<String, Value>) -> HeaderMap {
    let mut map = HeaderMap::new();
    for (name, value) in headers {
        let (Ok(name), Some(Ok(value))) = (
            HeaderName::from_bytes(name.as_bytes()),
            value.as_str().map(HeaderValue::from_str),
        ) else {
            continue;
        };
        map.insert(name, value);
    }
    map
}

fn origin(url: &url::Url) -> url::Origin {
    url.origin()
}

/// One hop: an http(s) URL whose literal host, if any, is public.
async fn get(client: &Client, url: &url::Url, headers: &HeaderMap) -> IngestResult<Response> {
    if url.scheme() != "http" && url.scheme() != "https" {
        return Err(failed(format!("was redirected to a non-http(s) url: {url}")));
    }
    let literal = match url.host() {
        Some(url::Host::Ipv4(address)) => Some(IpAddr::V4(address)),
        Some(url::Host::Ipv6(address)) => Some(IpAddr::V6(address)),
        _ => None,
    };
    if let Some(address) = literal {
        if let Some(class) = address_class(&address.to_string()) {
            return Err(failed(format!("was refused: {address} is a {class} address")));
        }
    }
    client
        .get(url.clone())
        .headers(headers.clone())
        .send()
        .await
        .map_err(|error| {
            let refused = std::error::Error::source(&error)
                .map(|source| format!("{source:?}"))
                .is_some_and(|text| text.contains("BLOCKED_DESTINATION") || text.contains("BlockedDestination"));
            if refused {
                failed(format!("was refused: {error}"))
            } else {
                failed(format!("failed: {error}"))
            }
        })
}

/// The final 2xx response for `url`, following redirects by hand.
async fn follow(client: &Client, url: &url::Url, headers: &HeaderMap) -> IngestResult<Response> {
    let mut current = url.clone();
    let mut hop_headers = headers.clone();
    for hops in 0.. {
        let response = get(client, &current, &hop_headers).await?;
        let status = response.status();
        if status.is_redirection() && status != StatusCode::NOT_MODIFIED {
            if let Some(location) = response.headers().get(LOCATION).and_then(|value| value.to_str().ok()) {
                if hops == MAX_REDIRECTS {
                    return Err(failed(format!("redirected more than {MAX_REDIRECTS} times")));
                }
                let next = current
                    .join(location)
                    .map_err(|_| failed(format!("was redirected to an invalid url: {location}")))?;
                if origin(&next) != origin(&current) {
                    for name in ORIGIN_BOUND_HEADERS {
                        hop_headers.remove(name);
                    }
                }
                current = next;
                continue;
            }
        }
        if !status.is_success() {
            return Err(failed(format!("answered {}", status.as_u16())));
        }
        return Ok(response);
    }
    unreachable!("the redirect loop returns")
}

/// Whether a resumed response continues at exactly `offset`.
fn resumes_at(response: &Response, offset: u64) -> bool {
    response.status() == StatusCode::PARTIAL_CONTENT
        && response
            .headers()
            .get(CONTENT_RANGE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.strip_prefix("bytes "))
            .and_then(|value| value.split('-').next())
            .and_then(|start| start.parse::<u64>().ok())
            == Some(offset)
}

/// Downloads `url` with the resolver record's `http_headers` to `output`.
pub async fn download(url: &str, headers: &Map<String, Value>, output: &Path) -> IngestResult<()> {
    let source = url::Url::parse(url).map_err(|_| failed(format!("has an invalid url: {url}")))?;
    let client = client()?;
    let base_headers = header_map(headers);
    let io = |error: std::io::Error| failed(format!("could not be written: {error}"));
    let mut file = tokio::fs::File::create(output).await.map_err(io)?;
    let mut written = 0u64;
    for resumes in 0.. {
        let mut hop_headers = base_headers.clone();
        if written > 0 {
            if let Ok(range) = HeaderValue::from_str(&format!("bytes={written}-")) {
                hop_headers.insert(RANGE, range);
            }
        }
        let response = follow(&client, &source, &hop_headers).await?;
        if written > 0 && !resumes_at(&response, written) {
            return Err(failed(format!(
                "broke off at byte {written}, and the source did not resume there"
            )));
        }
        let mut body = response.bytes_stream();
        let mut broke = None;
        while let Some(chunk) = body.next().await {
            match chunk {
                Ok(chunk) => {
                    file.write_all(&chunk).await.map_err(io)?;
                    written += chunk.len() as u64;
                }
                Err(error) => {
                    broke = Some(error);
                    break;
                }
            }
        }
        match broke {
            None => {
                file.flush().await.map_err(io)?;
                return Ok(());
            }
            Some(error) if resumes == MAX_RESUMES || error.is_timeout() => {
                return Err(failed(format!("broke off: {error}")));
            }
            Some(_) => continue,
        }
    }
    unreachable!("the resume loop returns")
}
