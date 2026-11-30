//! record-resolver `test/resolve.test.ts`, with the fake yt-dlp. Every host
//! resolves to one public address, so the suite needs no DNS.

use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures::FutureExt;
use serde_json::{Map, Value};

use super::{fixture_path, load_fixture, rejection, FakeMode, FakeYtdlp};
use crate::resolver::ytdlp::binary_path_from;
use crate::resolver::{
    check_ytdlp_version, format_entry, resolve_url, validate_url, LookupAll, ResolveOptions, Resolver,
    ResolverErrorCode, YtdlpVersionCheck, DEFAULT_TIMEOUT, FORMAT_SELECTOR, YTDLP_VERSION,
};

const URL_UNDER_TEST: &str = "https://soundcloud.com/skrillex/with-you-friends-long-drive";

fn public_lookup() -> LookupAll {
    Arc::new(|_host: String| async { Ok(vec!["93.184.215.14".parse::<IpAddr>().unwrap()]) }.boxed())
}

fn options(binary_path: &str) -> ResolveOptions {
    ResolveOptions {
        binary_path: Some(binary_path.to_owned()),
        lookup: Some(public_lookup()),
        ..ResolveOptions::default()
    }
}

async fn resolve(
    url: &str,
    options: &ResolveOptions,
) -> Result<Vec<Map<String, Value>>, crate::resolver::ResolverError> {
    resolve_url(Some(url), options).await
}

#[tokio::test]
async fn returns_the_formatted_fixture_entries() {
    let fake = FakeYtdlp::new(FakeMode::Fixture("soundcloud-track"));
    let entries = resolve(URL_UNDER_TEST, &options(&fake.path())).await.unwrap();
    let expected: Vec<Map<String, Value>> = load_fixture("soundcloud-track")
        .iter()
        .map(|raw| format_entry(raw).unwrap())
        .collect();
    assert_eq!(entries, expected);
}

#[tokio::test]
async fn resolves_every_playlist_entry() {
    let fake = FakeYtdlp::new(FakeMode::Fixture("bandcamp-album"));
    let entries = resolve(
        "https://blazo.bandcamp.com/album/jazz-format-mixtape-vol-1",
        &ResolveOptions {
            playlist: true,
            ..options(&fake.path())
        },
    )
    .await
    .unwrap();
    assert_eq!(entries.len(), 22);
    let ids: HashSet<&Value> = entries.iter().map(|entry| &entry["id"]).collect();
    assert_eq!(ids.len(), 22);
    assert!(entries.iter().all(|entry| entry["extractor"] == "bandcamp"));
}

#[tokio::test]
async fn resolver_resolves_through_its_options() {
    let fake = FakeYtdlp::new(FakeMode::Fixture("youtube-video"));
    let resolver = Resolver::with_options(options(&fake.path()));
    let entries = resolver
        .resolve(Some("https://www.youtube.com/watch?v=iODdvJGpfIA"))
        .await
        .unwrap();
    assert_eq!(entries[0]["id"], "iODdvJGpfIA");
}

#[test]
fn falls_back_to_ytdlp_path_and_treats_an_empty_one_as_unset() {
    assert_eq!(binary_path_from(None, Some("/opt/yt-dlp")), "/opt/yt-dlp");
    assert_eq!(binary_path_from(None, Some("")), "yt-dlp");
    assert_eq!(binary_path_from(None, None), "yt-dlp");
    assert_eq!(binary_path_from(Some("/given"), Some("/opt/yt-dlp")), "/given");
}

#[tokio::test]
async fn trims_surrounding_whitespace_from_the_url() {
    let fake = FakeYtdlp::new(FakeMode::Fixture("soundcloud-track"));
    let entries = resolve(&format!("  {URL_UNDER_TEST}\n"), &options(&fake.path()))
        .await
        .unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(fake.argv().last().map(String::as_str), Some(URL_UNDER_TEST));
}

async fn argv_for(playlist: bool) -> Vec<String> {
    let fake = FakeYtdlp::new(FakeMode::Fixture("soundcloud-track"));
    resolve(
        URL_UNDER_TEST,
        &ResolveOptions {
            playlist,
            ..options(&fake.path())
        },
    )
    .await
    .unwrap();
    fake.argv()
}

#[tokio::test]
async fn single_entry_by_default_with_the_audio_format_selector_and_the_url_last() {
    let argv = argv_for(false).await;
    let has = |arg: &str| argv.iter().any(|item| item == arg);
    assert!(has("--ignore-config") && has("--dump-json") && has("--no-playlist"));
    assert!(!has("--yes-playlist") && !has("--flat-playlist"));
    let after = |flag: &str| argv[argv.iter().position(|item| item == flag).unwrap() + 1].clone();
    assert_eq!(after("--format"), FORMAT_SELECTOR);
    let proxy = after("--proxy");
    let port = proxy.strip_prefix("http://127.0.0.1:").expect(&proxy);
    assert!(port.parse::<u16>().is_ok(), "{proxy}");
    assert_eq!(argv[argv.len() - 2..], ["--".to_owned(), URL_UNDER_TEST.to_owned()]);
}

#[tokio::test]
async fn yes_playlist_when_playlist_is_set() {
    let argv = argv_for(true).await;
    assert!(argv.iter().any(|item| item == "--yes-playlist"));
    assert!(!argv.iter().any(|item| item == "--no-playlist"));
}

#[tokio::test]
async fn missing_url_for_an_empty_or_absent_url() {
    let options = options("/nonexistent/yt-dlp");
    for url in [Some(""), Some("   "), None] {
        let error = rejection(resolve_url(url, &options)).await;
        assert_eq!(error.code, ResolverErrorCode::MissingUrl, "{url:?}");
    }
}

#[tokio::test]
async fn invalid_url_for_an_unparseable_or_non_http_url_before_ytdlp_runs() {
    let options = options("/nonexistent/yt-dlp");
    for url in [
        "not a url",
        "file:///etc/passwd",
        "ftp://example.com/a.mp3",
        "javascript:alert(1)",
    ] {
        assert_eq!(
            rejection(resolve(url, &options)).await.code,
            ResolverErrorCode::InvalidUrl,
            "{url}"
        );
    }
    assert_eq!(
        validate_url(Some(" https://example.com/x ")).unwrap(),
        "https://example.com/x"
    );
}

#[tokio::test]
async fn ytdlp_not_found_for_a_missing_binary() {
    let error = rejection(resolve(URL_UNDER_TEST, &options("/nonexistent/yt-dlp"))).await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpNotFound);
    assert!(error.message.contains("at /nonexistent/yt-dlp:"), "{}", error.message);
}

#[tokio::test]
async fn ytdlp_not_found_for_a_file_that_is_not_executable() {
    let path = fixture_path("soundcloud-track").display().to_string();
    let error = rejection(resolve(URL_UNDER_TEST, &options(&path))).await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpNotFound);
}

#[tokio::test]
async fn unsupported_url_when_no_extractor_matches() {
    let fake = FakeYtdlp::new(FakeMode::Unsupported);
    let error = rejection(resolve("https://example.com/", &options(&fake.path()))).await;
    assert_eq!(error.code, ResolverErrorCode::UnsupportedUrl);
    assert_eq!(error.url.as_deref(), Some("https://example.com/"));
}

#[tokio::test]
async fn ytdlp_failed_carries_the_last_error_line_and_stderr() {
    let fake = FakeYtdlp::new(FakeMode::Fail);
    let error = rejection(resolve(URL_UNDER_TEST, &options(&fake.path()))).await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpFailed);
    assert!(
        error.message.contains("ERROR: [youtube] x: Video unavailable"),
        "{}",
        error.message
    );
    assert!(error.stderr.unwrap_or_default().contains("Downloading webpage"));
}

#[tokio::test]
async fn ytdlp_timeout_kills_a_hung_ytdlp() {
    let fake = FakeYtdlp::new(FakeMode::Hang);
    let started = Instant::now();
    let error = rejection(resolve(
        URL_UNDER_TEST,
        &ResolveOptions {
            timeout: Duration::from_millis(300),
            ..options(&fake.path())
        },
    ))
    .await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpTimeout);
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn ytdlp_invalid_output_for_output_that_is_not_json() {
    let fake = FakeYtdlp::new(FakeMode::Garbage);
    let error = rejection(resolve(URL_UNDER_TEST, &options(&fake.path()))).await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpInvalidOutput);
}

#[tokio::test]
async fn ytdlp_invalid_output_for_an_entry_without_a_direct_url() {
    let fake = FakeYtdlp::new(FakeMode::StripUrl("bandcamp-album"));
    let error = rejection(resolve(
        URL_UNDER_TEST,
        &ResolveOptions {
            playlist: true,
            ..options(&fake.path())
        },
    ))
    .await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpInvalidOutput);
}

#[tokio::test]
async fn check_ytdlp_version_matches_the_pinned_version() {
    let fake = FakeYtdlp::new(FakeMode::Fixture("soundcloud-track"));
    assert_eq!(
        check_ytdlp_version(Some(&fake.path()), DEFAULT_TIMEOUT).await.unwrap(),
        YtdlpVersionCheck {
            version: YTDLP_VERSION.into(),
            pinned: YTDLP_VERSION.into(),
            matches: true
        }
    );
}

#[tokio::test]
async fn check_ytdlp_version_reports_a_mismatch_without_failing() {
    let fake = FakeYtdlp::with_version(FakeMode::Fixture("soundcloud-track"), "2025.01.01");
    assert_eq!(
        check_ytdlp_version(Some(&fake.path()), DEFAULT_TIMEOUT).await.unwrap(),
        YtdlpVersionCheck {
            version: "2025.01.01".into(),
            pinned: YTDLP_VERSION.into(),
            matches: false
        }
    );
}

#[tokio::test]
async fn check_ytdlp_version_not_found_for_a_missing_binary() {
    let error = rejection(check_ytdlp_version(Some("/nonexistent/yt-dlp"), DEFAULT_TIMEOUT)).await;
    assert_eq!(error.code, ResolverErrorCode::YtdlpNotFound);
}
