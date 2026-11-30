//! record-resolver `test/yt-dlp-proxy.test.ts`: a real yt-dlp through the
//! guarded proxy, against loopback servers only, so it needs no network. Each
//! test runs when a yt-dlp is runnable from `YTDLP_PATH` or PATH and passes
//! as skipped otherwise.

use std::sync::Arc;
use std::time::Duration;

use super::{answers_with, http_response, rejection, Origin};
use crate::resolver::{check_ytdlp_version, dump_json, with_guarded_proxy, ResolverErrorCode, DEFAULT_TIMEOUT};

const TIMEOUT: Duration = Duration::from_secs(30);

async fn installed() -> bool {
    match check_ytdlp_version(None, DEFAULT_TIMEOUT).await {
        Ok(_) => true,
        Err(_) => {
            eprintln!("skipped: no runnable yt-dlp on YTDLP_PATH or PATH");
            false
        }
    }
}

async fn origin() -> Origin {
    Origin::start(Some(Arc::new(|path: &str, port: u16| {
        if path == "/start" {
            http_response(
                "302 Found",
                &format!("Location: http://127.0.0.1:{port}/secret\r\n"),
                "",
            )
        } else {
            http_response(
                "200 OK",
                "Content-Type: text/html\r\n",
                "<html><head><title>no media</title></head><body></body></html>",
            )
        }
    })))
    .await
}

/// public.test stands in for a public name: the stub lookup approves it and
/// answers with the loopback origin. Every other host goes through the guard.
async fn resolve_through_proxy(url: &str) -> Result<Vec<serde_json::Value>, crate::resolver::ResolverError> {
    with_guarded_proxy(Some(answers_with(&["127.0.0.1"])), |proxy_url| async move {
        dump_json(url, &proxy_url, None, TIMEOUT, false).await
    })
    .await
}

fn secret_hits(origin: &Origin) -> Vec<String> {
    origin
        .hits()
        .into_iter()
        .filter(|hit| hit.ends_with("/secret"))
        .collect()
}

#[tokio::test]
async fn reaches_a_public_resolving_page_only_through_the_proxy() {
    if !installed().await {
        return;
    }
    let origin = origin().await;
    let error = rejection(resolve_through_proxy(&format!(
        "http://public.test:{}/page",
        origin.port
    )))
    .await;
    assert_eq!(error.code, ResolverErrorCode::UnsupportedUrl, "{error:?}");
    assert!(origin.hits().contains(&format!("public.test:{} /page", origin.port)));
}

#[tokio::test]
async fn a_redirect_from_a_public_page_to_loopback_is_refused() {
    if !installed().await {
        return;
    }
    let origin = origin().await;
    let error = rejection(resolve_through_proxy(&format!(
        "http://public.test:{}/start",
        origin.port
    )))
    .await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination, "{error:?}");
    assert_eq!(
        error.message,
        "yt-dlp was refused a connection: 127.0.0.1 is a loopback address"
    );
    assert!(origin.hits().contains(&format!("public.test:{} /start", origin.port)));
    assert!(secret_hits(&origin).is_empty());
}

#[tokio::test]
async fn an_https_loopback_url_is_refused_at_connect() {
    if !installed().await {
        return;
    }
    let origin = origin().await;
    let error = rejection(resolve_through_proxy(&format!(
        "https://127.0.0.1:{}/secret",
        origin.port
    )))
    .await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination, "{error:?}");
    assert!(secret_hits(&origin).is_empty());
}

#[tokio::test]
async fn a_name_that_resolves_to_loopback_is_refused() {
    if !installed().await {
        return;
    }
    let origin = origin().await;
    let url = format!("http://localhost:{}/secret", origin.port);
    let error = rejection(with_guarded_proxy(None, |proxy_url| {
        let url = url.clone();
        async move { dump_json(&url, &proxy_url, None, TIMEOUT, false).await }
    }))
    .await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination, "{error:?}");
    assert!(
        error.message.contains("localhost resolves to a loopback address"),
        "{}",
        error.message
    );
    assert!(secret_hits(&origin).is_empty());
}
