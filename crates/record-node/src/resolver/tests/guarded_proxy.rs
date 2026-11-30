//! record-resolver `test/guarded-proxy.test.ts`: local origin servers, and a
//! lookup that answers a public name with 127.0.0.1.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures::FutureExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{answers_with, connect_to, exchange, get, port_of, rejection, still_listening, Origin};
use crate::resolver::{with_guarded_proxy, GuardedLookup, GuardedProxy, ResolverError, ResolverErrorCode};

const TUNNELED_GET: &str = "GET /tunneled HTTP/1.1\r\nHost: public.test\r\nConnection: close\r\n\r\n";

async fn setup(lookup: Option<GuardedLookup>) -> (Origin, GuardedProxy) {
    let origin = Origin::start(None).await;
    let proxy = GuardedProxy::start(lookup).await.unwrap();
    (origin, proxy)
}

fn codes(proxy: &GuardedProxy) -> Vec<ResolverErrorCode> {
    proxy.refusals().iter().map(|refusal| refusal.code).collect()
}

fn status_line(response: &str) -> &str {
    response.split("\r\n").next().unwrap_or_default()
}

// Refuses a non-public destination.

#[tokio::test]
async fn connect_to_a_loopback_literal() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), &connect_to(&format!("127.0.0.1:{}", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403 Forbidden"), "{response}");
    assert!(response.contains("127.0.0.1 is a loopback address"), "{response}");
    assert!(origin.hits().is_empty());
    assert_eq!(codes(&proxy), [ResolverErrorCode::BlockedDestination]);
    proxy.close().await;
}

#[tokio::test]
async fn connect_to_an_ipv6_loopback_literal() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), &connect_to(&format!("[::1]:{}", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    proxy.close().await;
}

#[tokio::test]
async fn connect_to_a_name_that_resolves_to_loopback() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), &connect_to(&format!("localhost:{}", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(
        response.contains("localhost resolves to a loopback address"),
        "{response}"
    );
    proxy.close().await;
}

#[tokio::test]
async fn plain_get_to_a_loopback_literal() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), &get(&format!("http://127.0.0.1:{}/secret", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(origin.hits().is_empty());
    assert_eq!(proxy.refusals().len(), 1);
    proxy.close().await;
}

#[tokio::test]
async fn plain_get_to_an_ipv4_mapped_ipv6_loopback_literal() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(
        proxy.url(),
        &get(&format!("http://[::ffff:127.0.0.1]:{}/", origin.port)),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    proxy.close().await;
}

#[tokio::test]
async fn plain_get_to_a_name_that_resolves_to_loopback() {
    let (origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), &get(&format!("http://localhost:{}/", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(origin.hits().is_empty());
    proxy.close().await;
}

#[tokio::test]
async fn an_absolute_form_request_with_a_scheme_other_than_http() {
    let (origin, proxy) = setup(Some(answers_with(&["127.0.0.1"]))).await;
    let response = exchange(proxy.url(), &get(&format!("ftp://127.0.0.1:{}/", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let response = exchange(proxy.url(), &get("https://public.test/")).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let messages: Vec<String> = proxy.refusals().into_iter().map(|refusal| refusal.message).collect();
    assert_eq!(
        messages,
        [
            format!("unsupported scheme ftp: in ftp://127.0.0.1:{}/", origin.port),
            "unsupported scheme https: in https://public.test/".to_owned(),
        ]
    );
    assert!(origin.hits().is_empty());
    proxy.close().await;
}

#[tokio::test]
async fn names_each_refusal_in_its_reason_phrase() {
    let (origin, proxy) = setup(None).await;
    let first = exchange(proxy.url(), &connect_to(&format!("127.0.0.1:{}", origin.port))).await;
    let second = exchange(proxy.url(), &get(&format!("http://10.0.0.5:{}/", origin.port))).await;
    let pattern = |line: &str, index: usize| {
        let rest = line
            .strip_prefix("HTTP/1.1 403 Forbidden (record-resolver refusal ")
            .unwrap_or_else(|| panic!("{line}"));
        let (nonce, tail) = rest.split_at(12);
        assert!(
            nonce
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase()),
            "{line}"
        );
        assert_eq!(tail, format!("-{index})"), "{line}");
    };
    pattern(status_line(&first), 0);
    pattern(status_line(&second), 1);
    let reason = &status_line(&second)["HTTP/1.1 403 ".len()..];
    assert_eq!(
        proxy.refusal_in(&format!("ERROR: Unable to download webpage: HTTP Error 403: {reason}")),
        Some(proxy.refusals()[1].clone())
    );
    assert_eq!(proxy.refusal_in("ERROR: HTTP Error 403: Forbidden"), None);
    // Only an ERROR line counts.
    assert_eq!(proxy.refusal_in(&format!("WARNING: HTTP Error 403: {reason}")), None);
    proxy.close().await;
}

#[tokio::test]
async fn checks_an_ip_literal_itself_whatever_the_lookup_answers() {
    let (origin, proxy) = setup(Some(answers_with(&["127.0.0.1"]))).await;
    let response = exchange(proxy.url(), &connect_to(&format!("127.0.0.1:{}", origin.port))).await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    let response = exchange(
        proxy.url(),
        &get(&format!("http://169.254.169.254:{}/latest/meta-data/", origin.port)),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 403"), "{response}");
    assert!(origin.hits().is_empty());
    proxy.close().await;
}

// Allows a public-resolving destination: answers_with approves the name and
// answers with the loopback origin's address.

#[tokio::test]
async fn plain_get_is_forwarded_in_origin_form_without_the_proxy_headers() {
    let seen = Arc::new(Mutex::new(String::new()));
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = tokio::spawn({
        let seen = seen.clone();
        async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut chunk = [0u8; 4096];
            while !head.windows(4).any(|window| window == b"\r\n\r\n") {
                let read = socket.read(&mut chunk).await.unwrap();
                assert!(read > 0);
                head.extend_from_slice(&chunk[..read]);
            }
            *seen.lock().unwrap() = String::from_utf8_lossy(&head).into_owned();
            socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nKeep-Alive: timeout=5\r\n\r\nreached")
                .await
                .unwrap();
        }
    });
    let proxy = GuardedProxy::start(Some(answers_with(&["127.0.0.1"]))).await.unwrap();
    let response = exchange(proxy.url(), &get(&format!("http://public.test:{port}/page?q=1"))).await;
    origin.await.unwrap();
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("reached"), "{response}");
    assert!(!response.to_ascii_lowercase().contains("keep-alive"), "{response}");
    let seen = seen.lock().unwrap().clone();
    assert!(seen.starts_with("GET /page?q=1 HTTP/1.1\r\n"), "{seen}");
    assert!(seen.contains(&format!("Host: public.test:{port}\r\n")), "{seen}");
    assert!(!seen.to_ascii_lowercase().contains("proxy-connection"), "{seen}");
    assert_eq!(seen.to_ascii_lowercase().matches("connection:").count(), 1, "{seen}");
    assert!(proxy.refusals().is_empty());
    proxy.close().await;
}

#[tokio::test]
async fn plain_get_records_the_origin_hit() {
    let (origin, proxy) = setup(Some(answers_with(&["127.0.0.1"]))).await;
    let response = exchange(
        proxy.url(),
        &get(&format!("http://public.test:{}/page?q=1", origin.port)),
    )
    .await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.ends_with("reached"), "{response}");
    assert_eq!(origin.hits(), [format!("public.test:{} /page?q=1", origin.port)]);
    assert!(proxy.refusals().is_empty());
    proxy.close().await;
}

#[tokio::test]
async fn connect_tunnels_bytes_both_ways() {
    let (origin, proxy) = setup(Some(answers_with(&["127.0.0.1"]))).await;
    let response = exchange(
        proxy.url(),
        &format!("{}{TUNNELED_GET}", connect_to(&format!("public.test:{}", origin.port))),
    )
    .await;
    assert!(
        response.starts_with("HTTP/1.1 200 Connection Established\r\n\r\nHTTP/1.1 200 OK"),
        "{response}"
    );
    assert!(response.ends_with("reached"), "{response}");
    assert_eq!(origin.hits(), ["public.test /tunneled"]);
    proxy.close().await;
}

#[tokio::test]
async fn falls_back_to_the_next_approved_address_when_one_refuses() {
    let (origin, proxy) = setup(Some(answers_with(&["::1", "127.0.0.1"]))).await;
    let response = exchange(proxy.url(), &get(&format!("http://public.test:{}/", origin.port))).await;
    assert!(response.ends_with("reached"), "{response}");
    proxy.close().await;
}

// Rejects what it does not proxy.

#[tokio::test]
async fn bad_request_for_an_origin_form_request() {
    let (_origin, proxy) = setup(None).await;
    let response = exchange(proxy.url(), "GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    let response = exchange(proxy.url(), "nonsense\r\n\r\n").await;
    assert!(response.starts_with("HTTP/1.1 400"), "{response}");
    proxy.close().await;
}

#[tokio::test]
async fn bad_request_for_a_connect_without_a_valid_port() {
    let (_origin, proxy) = setup(None).await;
    for authority in [
        "public.test",
        "public.test:0",
        "public.test:65536",
        "[::1]",
        "public.test:x",
    ] {
        let response = exchange(proxy.url(), &connect_to(authority)).await;
        assert!(response.starts_with("HTTP/1.1 400"), "{authority}: {response}");
    }
    assert!(proxy.refusals().is_empty());
    proxy.close().await;
}

#[tokio::test]
async fn bad_gateway_for_a_name_that_does_not_resolve_which_is_not_a_refusal() {
    let lookup: GuardedLookup = Arc::new(|host: String| {
        async move {
            Err(ResolverError::new(
                ResolverErrorCode::InvalidUrl,
                format!("could not resolve {host}: getaddrinfo ENOTFOUND"),
            ))
        }
        .boxed()
    });
    let (_origin, proxy) = setup(Some(lookup)).await;
    let response = exchange(proxy.url(), &connect_to("nowhere.invalid:443")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(proxy.refusals().is_empty());
    proxy.close().await;
}

// Closing the proxy.

#[tokio::test]
async fn closing_tears_down_an_open_tunnel_on_both_sides_and_stops_listening() {
    let held = Arc::new(tokio::sync::Mutex::new(Vec::<TcpStream>::new()));
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let accepted = tokio::spawn({
        let held = held.clone();
        async move {
            let (socket, _) = origin.accept().await.unwrap();
            held.lock().await.push(socket);
        }
    });
    let proxy = GuardedProxy::start(Some(answers_with(&["127.0.0.1"]))).await.unwrap();
    let port = port_of(proxy.url());

    let mut client = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    client
        .write_all(connect_to(&format!("public.test:{origin_port}")).as_bytes())
        .await
        .unwrap();
    let mut chunk = [0u8; 1024];
    let read = client.read(&mut chunk).await.unwrap();
    assert!(String::from_utf8_lossy(&chunk[..read]).starts_with("HTTP/1.1 200 Connection Established"));
    accepted.await.unwrap();

    proxy.close().await;
    let closed = |result: std::io::Result<usize>| matches!(result, Ok(0) | Err(_));
    let client_read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut chunk)).await;
    assert!(closed(client_read.expect("client side closed")));
    let mut origin_side = held.lock().await.pop().unwrap();
    let origin_read = tokio::time::timeout(Duration::from_secs(5), origin_side.read(&mut chunk)).await;
    assert!(closed(origin_read.expect("origin side closed")));
    assert!(!still_listening(&proxy).await);
}

#[tokio::test]
async fn close_is_idempotent() {
    let proxy = GuardedProxy::start(None).await.unwrap();
    assert!(still_listening(&proxy).await);
    tokio::join!(proxy.close(), proxy.close());
    proxy.close().await;
    assert!(!still_listening(&proxy).await);
}

// with_guarded_proxy.

fn failed_with(reason: &str) -> ResolverError {
    ResolverError::new(
        ResolverErrorCode::YtdlpFailed,
        format!("yt-dlp exited 1: ERROR: HTTP Error 403: {reason}"),
    )
    .with_url(Some("https://public.test/"))
    .with_stderr(format!(
        "[generic] Downloading webpage\nERROR: HTTP Error 403: {reason}\n"
    ))
}

fn reason_in(response: &str) -> String {
    status_line(response)["HTTP/1.1 403 ".len()..].to_owned()
}

#[tokio::test]
async fn reports_a_ytdlp_failure_whose_error_line_names_a_refusal_as_blocked_destination() {
    let cause = Arc::new(Mutex::new(None));
    let error = rejection(with_guarded_proxy(None, |proxy_url| {
        let cause = cause.clone();
        async move {
            exchange(&proxy_url, &connect_to("127.0.0.1:443")).await;
            let failure = failed_with(&reason_in(&exchange(&proxy_url, &get("http://10.0.0.5/")).await));
            *cause.lock().unwrap() = Some(failure.clone());
            Err::<(), _>(failure)
        }
    }))
    .await;
    let cause = cause.lock().unwrap().clone().unwrap();
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
    assert_eq!(
        error.message,
        "yt-dlp was refused a connection: 10.0.0.5 is a private address"
    );
    assert_eq!(error.url.as_deref(), Some("https://public.test/"));
    assert_eq!(error.stderr, cause.stderr);
    assert_eq!(error.cause.as_deref(), Some(&cause));
}

#[tokio::test]
async fn leaves_a_failure_that_names_no_refusal_as_it_is_even_after_one() {
    let failed = failed_with("Forbidden");
    let error = rejection(with_guarded_proxy(None, |proxy_url| {
        let failed = failed.clone();
        async move {
            exchange(&proxy_url, &get("http://10.0.0.5/")).await;
            Err::<(), _>(failed)
        }
    }))
    .await;
    assert_eq!(error, failed);
}

#[tokio::test]
async fn leaves_a_failure_without_a_refusal_as_it_is() {
    let failed = failed_with("Forbidden");
    let error = rejection(with_guarded_proxy(None, |_| {
        let failed = failed.clone();
        async move { Err::<(), _>(failed) }
    }))
    .await;
    assert_eq!(error, failed);
}

#[tokio::test]
async fn leaves_a_timeout_as_a_timeout_even_when_its_stderr_names_a_refusal() {
    let error = rejection(with_guarded_proxy(None, |proxy_url| async move {
        let reason = reason_in(&exchange(&proxy_url, &connect_to("127.0.0.1:443")).await);
        Err::<(), _>(
            ResolverError::new(ResolverErrorCode::YtdlpTimeout, "yt-dlp did not finish within 1ms")
                .with_stderr(format!("ERROR: Tunnel connection failed: 403 {reason}")),
        )
    }))
    .await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpTimeout);
    assert_eq!(error.cause, None);
}

#[tokio::test]
async fn closes_the_proxy_when_run_fails() {
    // A tunnel held open across the failure must be torn down with the proxy.
    let origin = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let origin_port = origin.local_addr().unwrap().port();
    let held = Arc::new(tokio::sync::Mutex::new(None::<TcpStream>));
    rejection(with_guarded_proxy(Some(answers_with(&["127.0.0.1"])), |proxy_url| {
        let held = held.clone();
        async move {
            let mut client = TcpStream::connect(("127.0.0.1", port_of(&proxy_url))).await.unwrap();
            client
                .write_all(connect_to(&format!("public.test:{origin_port}")).as_bytes())
                .await
                .unwrap();
            let mut chunk = [0u8; 1024];
            let read = client.read(&mut chunk).await.unwrap();
            assert!(String::from_utf8_lossy(&chunk[..read]).starts_with("HTTP/1.1 200"));
            *held.lock().await = Some(client);
            Err::<(), _>(failed_with("Forbidden"))
        }
    }))
    .await;
    let mut client = held.lock().await.take().unwrap();
    let mut chunk = [0u8; 16];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut chunk))
        .await
        .expect("tunnel closed");
    assert!(matches!(read, Ok(0) | Err(_)));
}
