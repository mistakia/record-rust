//! The chapter 7 API (feature `http_api`): 7-http-api.yaml under `/api` and
//! the WebSocket bridge at `/api/ws`, served on the tokenless loopback
//! listener and, when the config names one, on a remote listener that
//! requires a bearer token from the access-token store on every request
//! (§8.7.3). Both listeners know a presented token, so a node-managed label
//! library's token writes it on either. Routing is by decoded path segment,
//! so a library address travels percent-encoded as one segment.

mod audio;
mod error;
mod request;
mod routes;
mod sniff;
mod tokens;
mod websocket;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::to_bytes;
use axum::extract::{Request, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Router;
use percent_encoding::percent_decode_str;
use tokio::net::TcpListener;
use tokio::sync::watch;

pub use error::ApiError;
use request::ApiRequest;

use crate::peer::census::Census;
use crate::peer::Peer;
use crate::resolver::Resolver;

/// The largest request body read: an image upload's 16 MiB file and its
/// multipart framing, with room to answer a larger file 413.
const BODY_LIMIT: usize = 17 * 1024 * 1024;
const DRAIN_TIMEOUT: Duration = Duration::from_secs(5);
const TOKEN_POLL_INTERVAL: Duration = Duration::from_secs(1);

pub struct App {
    pub peer: Arc<Peer>,
    pub census: Option<Arc<Census>>,
    pub resolver: Resolver,
    pub cors_origins: Vec<String>,
    pub managed_label_libraries: BTreeMap<String, String>,
    #[cfg(feature = "ingest")]
    pub ingest: Arc<crate::ingest::Ingest>,
    tokens: tokens::Tokens,
    clients: websocket::Clients,
}

impl App {
    pub fn new(
        peer: Arc<Peer>,
        census: Option<Arc<Census>>,
        cors_origins: Vec<String>,
        managed_label_libraries: BTreeMap<String, String>,
        tokens_path: std::path::PathBuf,
    ) -> Arc<Self> {
        let resolver = Resolver::new(peer.config().ytdlp_path.as_deref());
        #[cfg(feature = "ingest")]
        let ingest = {
            let ingest = crate::ingest::Ingest::new(Arc::clone(&peer));
            // The toolchain preflight runs at start, so a missing or unpinned
            // tool is reported then, not at the first import.
            let preflight = Arc::clone(&ingest);
            tokio::spawn(async move {
                let _ = preflight.toolchain().await;
            });
            ingest
        };
        Arc::new(Self {
            peer,
            census,
            resolver,
            cors_origins,
            managed_label_libraries,
            #[cfg(feature = "ingest")]
            ingest,
            tokens: tokens::Tokens::new(tokens_path),
            clients: websocket::Clients::default(),
        })
    }

    /// Re-read the token store every second; when it changed, close the
    /// sockets whose token it revoked.
    pub fn watch_tokens(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let app = Arc::clone(self);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(TOKEN_POLL_INTERVAL);
            loop {
                interval.tick().await;
                if app.tokens.poll() {
                    app.clients.revalidate(&app.tokens);
                }
            }
        })
    }

    /// Close every WebSocket, as a stop does before the listeners close.
    pub async fn close_sockets(&self) {
        self.clients.close_all();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
        while !self.clients.is_empty() && tokio::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[derive(Clone, Copy)]
pub struct Listener {
    pub requires_token: bool,
}

/// Whether a request's Origin may use the API: only those listed, never
/// `null`; a request with no Origin is not from a browser page.
pub fn origin_allowed(cors_origins: &[String], origin: Option<&str>) -> bool {
    match origin {
        None => true,
        Some("null") => false,
        Some(origin) => cors_origins.iter().any(|allowed| allowed == origin),
    }
}

fn bearer_token(request: &Request) -> Option<String> {
    let value = request.headers().get(header::AUTHORIZATION)?.to_str().ok()?;
    let (scheme, token) = value.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty()).then(|| token.to_owned())
}

async fn handle(State((app, listener)): State<(Arc<App>, Listener)>, request: Request) -> Response {
    let origin = request
        .headers()
        .get(header::ORIGIN)
        .and_then(|value| value.to_str().ok())
        .map(str::to_owned);
    if !origin_allowed(&app.cors_origins, origin.as_deref()) {
        return ApiError::new(
            403,
            "FORBIDDEN",
            format!("origin not allowed: {}", origin.unwrap_or_default()),
        )
        .into_response();
    }
    let mut response = dispatch(&app, listener, request).await;
    let headers = response.headers_mut();
    if let Some(origin) = origin.and_then(|origin| HeaderValue::from_str(&origin).ok()) {
        headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
            HeaderValue::from_static("true"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static("GET, POST, PUT, DELETE, OPTIONS"),
        );
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static("Origin, X-Requested-With, Content-Type, Accept, Authorization, Range"),
        );
        headers.insert(
            header::ACCESS_CONTROL_EXPOSE_HEADERS,
            HeaderValue::from_static("Content-Range, Content-Length, Accept-Ranges"),
        );
        headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    }
    response
}

async fn dispatch(app: &Arc<App>, listener: Listener, request: Request) -> Response {
    if request.method() == Method::OPTIONS {
        return StatusCode::NO_CONTENT.into_response();
    }
    let path = request.uri().path().to_owned();
    if path == "/api/ws" && request.headers().contains_key(header::UPGRADE) {
        let (parts, _) = request.into_parts();
        return websocket::upgrade(Arc::clone(app), listener, parts).await;
    }
    let Some(rest) = path
        .strip_prefix("/api/")
        .or(if path == "/api" { Some("") } else { None })
    else {
        return ApiError::not_found(format!("no route for {path}")).into_response();
    };
    let token = bearer_token(&request);
    if listener.requires_token {
        match app.tokens.authenticate(token.as_deref()) {
            Ok(true) => {}
            Ok(false) => return ApiError::new(401, "UNAUTHORIZED", "a valid bearer token is required").into_response(),
            Err(error) => return error.into_response(),
        }
    }
    let token_id = match &token {
        None => None,
        Some(token) => match app.tokens.identify(token) {
            Ok(Some(id)) => Some(id),
            Ok(None) => {
                return ApiError::new(401, "UNAUTHORIZED", "the bearer token is not a valid access token")
                    .into_response()
            }
            Err(error) => return error.into_response(),
        },
    };
    let segments: Vec<String> = rest
        .split('/')
        .filter(|segment| !segment.is_empty())
        .map(|segment| percent_decode_str(segment).decode_utf8_lossy().into_owned())
        .collect();
    let query = request
        .uri()
        .query()
        .map(|query| {
            query
                .split('&')
                .filter(|pair| !pair.is_empty())
                .map(|pair| {
                    let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
                    let decode = |text: &str| {
                        percent_decode_str(&text.replace('+', " "))
                            .decode_utf8_lossy()
                            .into_owned()
                    };
                    (decode(name), decode(value))
                })
                .collect()
        })
        .unwrap_or_default();
    let (parts, body) = request.into_parts();
    // An import's uploads stream to disk, so they bypass the body limit.
    if parts.method == Method::POST && segments == ["import", "file"] {
        return with_cache_control(match routes::import_files(app, &parts.headers, body).await {
            Ok(response) => response,
            Err(error) => error.into_response(),
        });
    }
    let body = match to_bytes(body, BODY_LIMIT).await {
        Ok(body) => body,
        Err(_) => return ApiError::new(413, "VALIDATION_ERROR", "the request body is too large").into_response(),
    };
    let api_request = ApiRequest {
        method: parts.method,
        segments,
        query,
        headers: parts.headers,
        body,
        token_id,
    };
    with_cache_control(match routes::route(app, api_request).await {
        Ok(response) => response,
        Err(error) => error.into_response(),
    })
}

fn with_cache_control(mut response: Response) -> Response {
    if !response.headers().contains_key(header::CACHE_CONTROL) {
        response.headers_mut().insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("no-cache, must-revalidate"),
        );
    }
    response
}

pub fn router(app: Arc<App>, listener: Listener) -> Router {
    Router::new().fallback(handle).with_state((app, listener))
}

/// A bound listener and the task serving it until `stop` fires; the task
/// ends after in-flight requests drain or the drain timeout passes.
pub struct Server {
    pub address: SocketAddr,
    task: tokio::task::JoinHandle<()>,
}

impl Server {
    pub async fn bind(
        app: Arc<App>,
        listener: Listener,
        host: &str,
        port: u16,
        stop: watch::Receiver<bool>,
    ) -> std::io::Result<Self> {
        let socket = TcpListener::bind((host, port)).await?;
        let address = socket.local_addr()?;
        let service = router(app, listener).into_make_service();
        let task = tokio::spawn(async move {
            let mut stop = stop;
            let shutdown = async move {
                let _ = stop.wait_for(|stopping| *stopping).await;
            };
            let _ = axum::serve(socket, service).with_graceful_shutdown(shutdown).await;
        });
        Ok(Self { address, task })
    }

    pub async fn stopped(self) {
        let abort = self.task.abort_handle();
        if tokio::time::timeout(DRAIN_TIMEOUT, self.task).await.is_err() {
            abort.abort();
        }
    }
}
