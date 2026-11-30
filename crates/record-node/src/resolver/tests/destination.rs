//! record-resolver `test/destination.test.ts`.

use std::net::IpAddr;
use std::sync::Arc;

use futures::FutureExt;

use super::rejection;
use crate::resolver::{
    address_class, assert_public_destination, guarded_lookup, resolve_url, AddressClass, LookupAll, ResolveOptions,
    ResolverErrorCode,
};

fn resolves_to(addresses: &[&str]) -> LookupAll {
    let addresses: Vec<IpAddr> = addresses.iter().map(|address| address.parse().unwrap()).collect();
    Arc::new(move |_host: String| {
        let addresses = addresses.clone();
        async move { Ok(addresses) }.boxed()
    })
}

#[test]
fn address_class_cases() {
    use AddressClass::*;
    for (address, expected) in [
        ("0.0.0.0", Unspecified),
        ("::", Unspecified),
        ("127.0.0.1", Loopback),
        ("127.255.0.9", Loopback),
        ("::1", Loopback),
        ("10.1.2.3", Private),
        ("172.16.0.1", Private),
        ("172.31.255.255", Private),
        ("192.168.1.1", Private),
        ("100.64.0.1", Shared),
        ("100.127.255.255", Shared),
        ("169.254.169.254", LinkLocal),
        ("fe80::1", LinkLocal),
        ("fe80::1%en0", LinkLocal),
        ("fc00::1", UniqueLocal),
        ("fd12:3456::1", UniqueLocal),
        ("fec0::1", SiteLocal),
        ("224.0.0.1", Multicast),
        ("239.255.255.250", Multicast),
        ("ff02::1", Multicast),
        ("255.255.255.255", Reserved),
        ("::ffff:127.0.0.1", Loopback),
        ("::ffff:7f00:1", Loopback),
        ("::ffff:10.0.0.1", Private),
        ("::ffff:169.254.169.254", LinkLocal),
        ("64:ff9b::7f00:1", Loopback),
        ("2002:c0a8:101::1", Private),
        ("[::1]", Loopback),
        ("localhost", Reserved),
    ] {
        assert_eq!(address_class(address), Some(expected), "{address}");
        assert_eq!(expected.as_str(), expected.to_string());
    }
}

#[test]
fn address_class_public() {
    for address in [
        "93.184.215.14",
        "8.8.8.8",
        "172.32.0.1",
        "100.128.0.1",
        "2606:4700::1111",
        "::ffff:93.184.215.14",
        "2002:5db8:d70e::1",
    ] {
        assert_eq!(address_class(address), None, "{address}");
    }
}

#[tokio::test]
async fn passes_a_host_whose_every_address_is_public() {
    let lookup = resolves_to(&["93.184.215.14", "2606:2800:21f:cb07:6820:80da:af6b:8b2c"]);
    assert_public_destination("https://example.com/a", Some(&lookup))
        .await
        .unwrap();
}

#[tokio::test]
async fn refuses_a_host_when_any_one_resolved_address_is_not_public() {
    let lookup = resolves_to(&["93.184.215.14", "10.0.0.5"]);
    let error = rejection(assert_public_destination("https://example.com/a", Some(&lookup))).await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
    assert_eq!(error.message, "example.com resolves to a private address, 10.0.0.5");
    assert_eq!(error.url.as_deref(), Some("https://example.com/a"));
}

#[tokio::test]
async fn refuses_an_ip_literal_without_a_lookup() {
    let lookup: LookupAll = Arc::new(|_host: String| async { panic!("looked up a literal") }.boxed());
    for url in [
        "http://127.0.0.1:5001/api",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://0x7f.1/",
        "http://169.254.169.254/latest/meta-data/",
    ] {
        let error = rejection(assert_public_destination(url, Some(&lookup))).await;
        assert_eq!(error.code, ResolverErrorCode::BlockedDestination, "{url}");
    }
}

#[tokio::test]
async fn invalid_url_for_a_host_that_does_not_resolve() {
    let lookup: LookupAll =
        Arc::new(|_host: String| async { Err(std::io::Error::other("getaddrinfo ENOTFOUND")) }.boxed());
    let error = rejection(assert_public_destination("https://nowhere.invalid/", Some(&lookup))).await;
    assert_eq!(error.code, ResolverErrorCode::InvalidUrl);
    assert!(error.message.contains("ENOTFOUND"), "{}", error.message);
}

#[tokio::test]
async fn invalid_url_for_a_host_that_resolves_to_nothing() {
    let lookup = resolves_to(&[]);
    let error = rejection(assert_public_destination("https://empty.example/", Some(&lookup))).await;
    assert_eq!(error.code, ResolverErrorCode::InvalidUrl);
    assert_eq!(error.message, "empty.example resolves to no address");
}

#[tokio::test]
async fn resolve_url_refuses_a_host_that_resolves_inward_before_ytdlp_runs() {
    let options = ResolveOptions {
        binary_path: Some("/nonexistent/yt-dlp".into()),
        lookup: Some(resolves_to(&["192.168.1.10"])),
        ..ResolveOptions::default()
    };
    let error = rejection(resolve_url(Some("https://internal.example/"), &options)).await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
}

#[tokio::test]
async fn resolve_url_refuses_localhost_through_the_system_resolver() {
    let options = ResolveOptions {
        binary_path: Some("/nonexistent/yt-dlp".into()),
        ..ResolveOptions::default()
    };
    let error = rejection(resolve_url(Some("http://localhost:8080/"), &options)).await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
}

#[tokio::test]
async fn guarded_lookup_refuses_a_host_that_resolves_to_loopback() {
    let error = rejection(guarded_lookup("localhost")).await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
    assert!(
        error.message.starts_with("localhost resolves to a loopback address"),
        "{}",
        error.message
    );
}

#[tokio::test]
async fn guarded_lookup_checks_an_ip_literal_as_itself() {
    let error = rejection(guarded_lookup("[::1]")).await;
    assert_eq!(error.code, ResolverErrorCode::BlockedDestination);
    assert_eq!(error.message, "[::1] is a loopback address");
    assert_eq!(
        guarded_lookup("93.184.215.14").await.unwrap(),
        vec!["93.184.215.14".parse::<IpAddr>().unwrap()]
    );
}
