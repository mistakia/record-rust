//! The HTTP proxy every yt-dlp run goes through (record-resolver
//! `guarded-proxy.ts`). yt-dlp resolves hosts and follows redirects itself,
//! so checking the input URL alone does not bind what it connects to. This
//! proxy listens on loopback for the length of one run, resolves each target
//! through a guarded lookup, refuses a non-public destination with 403, and
//! connects only to an address that lookup approved, so no second resolution
//! can rebind the name. It serves CONNECT, for https, and absolute-form plain
//! http requests.

use std::future::Future;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use super::destination::{assert_public_addresses, guarded, parse_literal, GuardedLookup};
use super::{error, ResolverError, ResolverErrorCode};

/// How long one approved address gets to accept the connection before the
/// next is tried, so a host whose IPv6 route is a black hole still falls back
/// to IPv4.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Headers that describe the hop to this proxy, not the request to the origin.
const HOP_HEADERS: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// The largest request or response head the proxy reads.
const HEAD_LIMIT: usize = 64 * 1024;

/// How long a refused client may keep sending before its connection closes,
/// so unread request bytes do not reset the connection under the reply.
const DRAIN_TIMEOUT: Duration = Duration::from_secs(2);

struct Shared {
    lookup: GuardedLookup,
    nonce: String,
    refusals: Mutex<Vec<ResolverError>>,
    closed: AtomicBool,
    connections: Mutex<Vec<JoinHandle<()>>>,
}

impl Shared {
    /// Each refusal's 403 carries a reason phrase naming it, which yt-dlp
    /// echoes in its error ("HTTP Error 403: ..." or "Tunnel connection
    /// failed: 403 ..."). The nonce keeps an origin's own 403 from passing for
    /// one.
    fn reason_of(&self, index: usize) -> String {
        format!("Forbidden (record-resolver refusal {}-{index})", self.nonce)
    }

    /// The status line and body for a failed open: 403 for a refusal, which
    /// is recorded, and 502 for anything else, such as a name that does not
    /// resolve.
    fn failure_of(&self, failure: OpenError) -> (u16, String, String) {
        match failure {
            OpenError::Refused(refusal) => {
                let body = format!("{}\n", refusal.message);
                let mut refusals = self.refusals.lock().expect("refusals lock");
                refusals.push(refusal);
                (403, self.reason_of(refusals.len() - 1), body)
            }
            OpenError::Failed(message) => (502, "Bad Gateway".to_owned(), format!("{message}\n")),
        }
    }
}

enum OpenError {
    Refused(ResolverError),
    Failed(String),
}

/// A loopback proxy for one yt-dlp run. Dropping it without `close` still
/// aborts every connection.
pub struct GuardedProxy {
    url: String,
    shared: Arc<Shared>,
    accept: Mutex<Option<JoinHandle<()>>>,
    closing: tokio::sync::Mutex<()>,
}

impl GuardedProxy {
    /// Starts a proxy on a random loopback port. `lookup` is the resolver it
    /// connects through; `None` is `guarded_lookup`, and anything else is for
    /// tests.
    pub async fn start(lookup: Option<GuardedLookup>) -> std::io::Result<Self> {
        let listener = TcpListener::bind(SocketAddr::from(([127, 0, 0, 1], 0))).await?;
        let port = listener.local_addr()?.port();
        let shared = Arc::new(Shared {
            lookup: lookup.unwrap_or_else(guarded),
            nonce: hex::encode(rand::random::<[u8; 6]>()),
            refusals: Mutex::new(Vec::new()),
            closed: AtomicBool::new(false),
            connections: Mutex::new(Vec::new()),
        });
        let accept = tokio::spawn(accept_loop(listener, shared.clone()));
        Ok(Self {
            url: format!("http://127.0.0.1:{port}"),
            shared,
            accept: Mutex::new(Some(accept)),
            closing: tokio::sync::Mutex::new(()),
        })
    }

    /// `http://127.0.0.1:<port>`, for yt-dlp `--proxy`.
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Every BLOCKED_DESTINATION the proxy answered, in order.
    pub fn refusals(&self) -> Vec<ResolverError> {
        self.shared.refusals.lock().expect("refusals lock").clone()
    }

    /// The refusal an `ERROR:` line of yt-dlp's stderr names, if any.
    pub fn refusal_in(&self, stderr: &str) -> Option<ResolverError> {
        let error_lines: Vec<&str> = stderr.split('\n').filter(|line| line.starts_with("ERROR:")).collect();
        let refusals = self.shared.refusals.lock().expect("refusals lock");
        refusals
            .iter()
            .enumerate()
            .find(|(index, _)| {
                let reason = self.shared.reason_of(*index);
                error_lines.iter().any(|line| line.contains(&reason))
            })
            .map(|(_, refusal)| refusal.clone())
    }

    /// Stops listening and destroys every open connection, both sides.
    /// Idempotent.
    pub async fn close(&self) {
        let _closing = self.closing.lock().await;
        self.shared.closed.store(true, Ordering::SeqCst);
        let accept = self.accept.lock().expect("accept lock").take();
        if let Some(accept) = accept {
            accept.abort();
            let _ = accept.await;
        }
        let connections = std::mem::take(&mut *self.shared.connections.lock().expect("connections lock"));
        for connection in &connections {
            connection.abort();
        }
        for connection in connections {
            let _ = connection.await;
        }
    }
}

impl Drop for GuardedProxy {
    fn drop(&mut self) {
        self.shared.closed.store(true, Ordering::SeqCst);
        if let Some(accept) = self.accept.get_mut().expect("accept lock").take() {
            accept.abort();
        }
        for connection in self.shared.connections.lock().expect("connections lock").drain(..) {
            connection.abort();
        }
    }
}

async fn accept_loop(listener: TcpListener, shared: Arc<Shared>) {
    loop {
        let client = match listener.accept().await {
            Ok((client, _)) => client,
            Err(_) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
                continue;
            }
        };
        if shared.closed.load(Ordering::SeqCst) {
            continue;
        }
        let connection = tokio::spawn(serve(shared.clone(), client));
        let mut connections = shared.connections.lock().expect("connections lock");
        connections.retain(|connection| !connection.is_finished());
        connections.push(connection);
    }
}

struct Head {
    method: String,
    target: String,
    headers: Vec<(String, String)>,
}

enum HeadRead {
    Head(Vec<u8>, Vec<u8>),
    Closed,
    Malformed,
}

/// Bytes up to and including the blank line that ends a head, and whatever
/// arrived after it.
async fn read_head(stream: &mut (impl AsyncRead + Unpin)) -> HeadRead {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(end) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(end + 4);
            return HeadRead::Head(buffer, rest);
        }
        if buffer.len() > HEAD_LIMIT {
            return HeadRead::Malformed;
        }
        match stream.read(&mut chunk).await {
            Ok(0) | Err(_) if buffer.is_empty() => return HeadRead::Closed,
            Ok(0) | Err(_) => return HeadRead::Malformed,
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
        }
    }
}

/// The request line and headers of a head, or `None` when malformed.
fn parse_head(head: &[u8]) -> Option<Head> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.trim_end_matches("\r\n").split("\r\n");
    let mut request_line = lines.next()?.split(' ');
    let (method, target, version) = (request_line.next()?, request_line.next()?, request_line.next()?);
    if request_line.next().is_some() || method.is_empty() || target.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut headers = Vec::new();
    for line in lines {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || name.contains([' ', '\t']) {
            return None;
        }
        headers.push((name.to_owned(), value.trim().to_owned()));
    }
    Some(Head {
        method: method.to_owned(),
        target: target.to_owned(),
        headers,
    })
}

/// `host:port`, with an IPv6 host in brackets. Returns the bare host.
fn parse_authority(authority: &str) -> Option<(String, u16)> {
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, port) = bracketed.split_once("]:")?;
        (!host.is_empty() && !host.contains([']', '['])).then_some((host, port))?
    } else {
        let (host, port) = authority.split_once(':')?;
        (!host.is_empty() && !host.contains(['[', ']'])).then_some((host, port))?
    };
    if port.is_empty() || port.len() > 5 || !port.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let port: u32 = port.parse().ok()?;
    (1..=65535).contains(&port).then(|| (host.to_owned(), port as u16))
}

fn unsupported_scheme(target: &url::Url) -> ResolverError {
    error(
        ResolverErrorCode::BlockedDestination,
        format!("unsupported scheme {}: in {target}", target.scheme()),
    )
    .with_url(Some(target.as_str()))
}

/// Writes a complete response, closes the write side, and lets the client's
/// remaining bytes drain before the connection drops.
async fn reply(client: &mut TcpStream, (status, reason, body): (u16, String, String)) {
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = client.write_all(response.as_bytes()).await;
    let _ = client.shutdown().await;
    let _ = tokio::time::timeout(DRAIN_TIMEOUT, async {
        let mut chunk = [0u8; 4096];
        while let Ok(read) = client.read(&mut chunk).await {
            if read == 0 {
                break;
            }
        }
    })
    .await;
}

fn bad_request(body: &str) -> (u16, String, String) {
    (400, "Bad Request".to_owned(), body.to_owned())
}

/// The addresses a target may be connected to. An IP literal is checked
/// directly; a name goes through the lookup, which refuses it unless every
/// address is public.
async fn approved_addresses(shared: &Shared, host: &str) -> Result<Vec<IpAddr>, OpenError> {
    if let Some(literal) = parse_literal(host) {
        assert_public_addresses(host, &[literal], None).map_err(OpenError::Refused)?;
        return Ok(vec![literal]);
    }
    (shared.lookup)(host.to_owned()).await.map_err(|failure| {
        if failure.code == ResolverErrorCode::BlockedDestination {
            OpenError::Refused(failure)
        } else {
            OpenError::Failed(failure.message)
        }
    })
}

/// Connects to the first approved address that accepts, in lookup order.
async fn open(shared: &Shared, host: &str, port: u16) -> Result<TcpStream, OpenError> {
    let addresses = approved_addresses(shared, host).await?;
    if shared.closed.load(Ordering::SeqCst) {
        return Err(OpenError::Failed("proxy closed".to_owned()));
    }
    let mut last_error = "no address to connect to".to_owned();
    for address in addresses {
        match tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((address, port))).await {
            Ok(Ok(upstream)) => return Ok(upstream),
            Ok(Err(connect_error)) => last_error = format!("connect to {address} failed: {connect_error}"),
            Err(_) => last_error = format!("connect to {address} timed out"),
        }
    }
    Err(OpenError::Failed(last_error))
}

async fn serve(shared: Arc<Shared>, mut client: TcpStream) {
    let (head, rest) = match read_head(&mut client).await {
        HeadRead::Head(head, rest) => (head, rest),
        HeadRead::Closed => return,
        HeadRead::Malformed => {
            reply(&mut client, bad_request("malformed request\n")).await;
            return;
        }
    };
    let Some(head) = parse_head(&head) else {
        reply(&mut client, bad_request("malformed request\n")).await;
        return;
    };
    if head.method.eq_ignore_ascii_case("CONNECT") {
        tunnel(&shared, client, &head, rest).await;
    } else {
        forward(&shared, client, head, rest).await;
    }
}

async fn tunnel(shared: &Shared, mut client: TcpStream, head: &Head, rest: Vec<u8>) {
    let Some((host, port)) = parse_authority(&head.target) else {
        reply(&mut client, bad_request("CONNECT needs host:port\n")).await;
        return;
    };
    let mut upstream = match open(shared, &host, port).await {
        Ok(upstream) => upstream,
        Err(failure) => {
            reply(&mut client, shared.failure_of(failure)).await;
            return;
        }
    };
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }
    if !rest.is_empty() && upstream.write_all(&rest).await.is_err() {
        return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
}

fn is_hop_header(name: &str) -> bool {
    HOP_HEADERS.iter().any(|hop| hop.eq_ignore_ascii_case(name))
}

/// Copies an origin response to the client with its hop headers replaced by
/// `Connection: close`, then the body as it arrives until the origin closes.
async fn relay_response(
    upstream: &mut (impl AsyncRead + Unpin),
    client: &mut (impl AsyncWrite + Unpin),
) -> std::io::Result<()> {
    let HeadRead::Head(head, rest) = read_head(upstream).await else {
        let body = "the origin sent no response\n";
        let response = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        return client.write_all(response.as_bytes()).await;
    };
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.trim_end_matches("\r\n").split("\r\n");
    let mut out = format!("{}\r\n", lines.next().unwrap_or_default());
    for line in lines {
        let name = line.split_once(':').map(|(name, _)| name).unwrap_or(line);
        if !is_hop_header(name.trim()) {
            out.push_str(line);
            out.push_str("\r\n");
        }
    }
    out.push_str("Connection: close\r\n\r\n");
    client.write_all(out.as_bytes()).await?;
    client.write_all(&rest).await?;
    tokio::io::copy(upstream, client).await?;
    Ok(())
}

async fn forward(shared: &Shared, mut client: TcpStream, head: Head, rest: Vec<u8>) {
    let Ok(target) = url::Url::parse(&head.target) else {
        reply(
            &mut client,
            bad_request("only absolute-form http requests and CONNECT are proxied\n"),
        )
        .await;
        return;
    };
    if target.scheme() != "http" {
        let failure = OpenError::Refused(unsupported_scheme(&target));
        reply(&mut client, shared.failure_of(failure)).await;
        return;
    }
    let host = target.host_str().unwrap_or_default();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    let port = target.port_or_known_default().unwrap_or(80);
    let mut upstream = match open(shared, host, port).await {
        Ok(upstream) => upstream,
        Err(failure) => {
            reply(&mut client, shared.failure_of(failure)).await;
            return;
        }
    };

    let path = match target.query() {
        Some(query) if !query.is_empty() => format!("{}?{query}", target.path()),
        _ => target.path().to_owned(),
    };
    let mut request = format!("{} {path} HTTP/1.1\r\n", head.method);
    if !head.headers.iter().any(|(name, _)| name.eq_ignore_ascii_case("host")) {
        let authority = match target.port() {
            Some(port) => format!("{}:{port}", target.host_str().unwrap_or_default()),
            None => target.host_str().unwrap_or_default().to_owned(),
        };
        request.push_str(&format!("Host: {authority}\r\n"));
    }
    for (name, value) in &head.headers {
        if !is_hop_header(name) {
            request.push_str(&format!("{name}: {value}\r\n"));
        }
    }
    request.push_str("Connection: close\r\n\r\n");
    if upstream.write_all(request.as_bytes()).await.is_err() || upstream.write_all(&rest).await.is_err() {
        return;
    }

    // The request body streams to the origin while the response streams
    // back; the exchange ends when the origin's response does.
    let (mut client_read, mut client_write) = client.split();
    let (mut upstream_read, mut upstream_write) = upstream.split();
    let request_body = async {
        let _ = tokio::io::copy(&mut client_read, &mut upstream_write).await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        _ = relay_response(&mut upstream_read, &mut client_write) => {}
        () = request_body => {}
    }
    let _ = client_write.shutdown().await;
}

/// The yt-dlp failures a refused connection can surface as.
fn refusable(code: ResolverErrorCode) -> bool {
    matches!(code, ResolverErrorCode::YtdlpFailed | ResolverErrorCode::UnsupportedUrl)
}

/// Runs `run` with a fresh proxy's URL and closes the proxy when it settles.
/// A yt-dlp failure is reported as BLOCKED_DESTINATION only when yt-dlp's own
/// `ERROR:` line names a refusal, so a refused incidental fetch, or a refusal
/// another local client provoked, cannot relabel an unrelated failure.
/// `lookup` of `None` is `guarded_lookup`.
pub async fn with_guarded_proxy<T, F, Fut>(lookup: Option<GuardedLookup>, run: F) -> Result<T, ResolverError>
where
    F: FnOnce(String) -> Fut,
    Fut: Future<Output = Result<T, ResolverError>>,
{
    let proxy = GuardedProxy::start(lookup).await.map_err(|start_error| {
        error(
            ResolverErrorCode::YtdlpFailed,
            format!("could not start the guarded proxy: {start_error}"),
        )
    })?;
    let result = run(proxy.url().to_owned()).await.map_err(|failure| {
        let refusal = refusable(failure.code)
            .then(|| proxy.refusal_in(failure.stderr.as_deref().unwrap_or_default()))
            .flatten();
        match refusal {
            Some(refusal) => ResolverError {
                code: ResolverErrorCode::BlockedDestination,
                message: format!("yt-dlp was refused a connection: {}", refusal.message),
                url: failure.url.clone(),
                stderr: failure.stderr.clone(),
                cause: Some(Box::new(failure)),
            },
            None => failure,
        }
    });
    proxy.close().await;
    result
}
