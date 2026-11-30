//! The destination check: a URL the node fetches, or hands to yt-dlp, must
//! name a public host. Private, loopback, link-local and the other non-global
//! ranges below are refused after DNS resolution, for every resolved address,
//! so a public name pointing inward is caught as well as a literal. The
//! classes are record-resolver's (`destination.ts`).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

use futures::future::BoxFuture;
use futures::FutureExt;

use super::{error, ResolverError, ResolverErrorCode};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AddressClass {
    Unspecified,
    Loopback,
    Private,
    Shared,
    LinkLocal,
    UniqueLocal,
    SiteLocal,
    Multicast,
    Reserved,
}

impl AddressClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Unspecified => "unspecified",
            Self::Loopback => "loopback",
            Self::Private => "private",
            Self::Shared => "shared",
            Self::LinkLocal => "link-local",
            Self::UniqueLocal => "unique-local",
            Self::SiteLocal => "site-local",
            Self::Multicast => "multicast",
            Self::Reserved => "reserved",
        }
    }
}

impl fmt::Display for AddressClass {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Every address a hostname resolves to, unchecked. The input URL's check
/// takes one so a test can stand in for DNS.
pub type LookupAll = Arc<dyn Fn(String) -> BoxFuture<'static, std::io::Result<Vec<IpAddr>>> + Send + Sync>;

/// The addresses a hostname may be connected to: a refusal
/// (BLOCKED_DESTINATION) unless every address is public. The guarded proxy
/// takes one; `guarded_lookup` is the production one.
pub type GuardedLookup = Arc<dyn Fn(String) -> BoxFuture<'static, Result<Vec<IpAddr>, ResolverError>> + Send + Sync>;

fn ipv4_class(address: Ipv4Addr) -> Option<AddressClass> {
    use AddressClass::*;
    const RANGES: [([u8; 4], u32, AddressClass); 11] = [
        ([0, 0, 0, 0], 8, Unspecified),
        ([10, 0, 0, 0], 8, Private),
        ([100, 64, 0, 0], 10, Shared),
        ([127, 0, 0, 0], 8, Loopback),
        ([169, 254, 0, 0], 16, LinkLocal),
        ([172, 16, 0, 0], 12, Private),
        ([192, 0, 0, 0], 24, Reserved),
        ([192, 168, 0, 0], 16, Private),
        ([198, 18, 0, 0], 15, Reserved),
        ([224, 0, 0, 0], 4, Multicast),
        ([240, 0, 0, 0], 4, Reserved),
    ];
    let value = u32::from(address);
    RANGES.iter().find_map(|(base, bits, class)| {
        let mask = u32::MAX << (32 - bits);
        (value & mask == u32::from_be_bytes(*base) & mask).then_some(*class)
    })
}

fn ipv6_class(address: Ipv6Addr) -> Option<AddressClass> {
    let bytes = address.octets();
    let embedded =
        |offset: usize| Ipv4Addr::new(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
    let zero_until = |end: usize| bytes[..end].iter().all(|byte| *byte == 0);
    if zero_until(16) {
        return Some(AddressClass::Unspecified);
    }
    if zero_until(15) && bytes[15] == 1 {
        return Some(AddressClass::Loopback);
    }
    // IPv4-mapped ::ffff:0:0/96 and the NAT64 well-known prefix 64:ff9b::/96
    // reach the embedded IPv4 address, so they take its class.
    if zero_until(10) && bytes[10] == 0xff && bytes[11] == 0xff {
        return ipv4_class(embedded(12));
    }
    if bytes[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
        return ipv4_class(embedded(12));
    }
    // 6to4 2002::/16 carries its IPv4 address in bytes 2 to 5.
    if bytes[0] == 0x20 && bytes[1] == 0x02 {
        return ipv4_class(embedded(2));
    }
    match (bytes[0], bytes[1]) {
        (0, _) => Some(AddressClass::Reserved),
        (0xff, _) => Some(AddressClass::Multicast),
        (first, _) if first & 0xfe == 0xfc => Some(AddressClass::UniqueLocal),
        (0xfe, second) if second & 0xc0 == 0x80 => Some(AddressClass::LinkLocal),
        (0xfe, second) if second & 0xc0 == 0xc0 => Some(AddressClass::SiteLocal),
        _ => None,
    }
}

/// The non-public class of an IP address, or `None` for a public one.
pub fn ip_class(address: IpAddr) -> Option<AddressClass> {
    match address {
        IpAddr::V4(address) => ipv4_class(address),
        IpAddr::V6(address) => ipv6_class(address),
    }
}

/// An IP literal, bracketed or not, with any zone index (`fe80::1%en0`)
/// dropped; `None` for anything else.
pub(crate) fn parse_literal(address: &str) -> Option<IpAddr> {
    let bare = address.strip_prefix('[').unwrap_or(address);
    let bare = bare.strip_suffix(']').unwrap_or(bare);
    bare.split('%').next().unwrap_or_default().parse().ok()
}

/// The non-public class of an address string, or `None` for a public one. A
/// string that is not an IP address is refused as reserved.
pub fn address_class(address: &str) -> Option<AddressClass> {
    match parse_literal(address) {
        Some(address) => ip_class(address),
        None => Some(AddressClass::Reserved),
    }
}

fn blocked(host: &str, address: IpAddr, class: AddressClass, url: Option<&str>) -> ResolverError {
    let message = if parse_literal(host) == Some(address) {
        format!("{host} is a {class} address")
    } else {
        format!("{host} resolves to a {class} address, {address}")
    };
    error(ResolverErrorCode::BlockedDestination, message).with_url(url)
}

/// BLOCKED_DESTINATION when any address in the list is not public.
pub fn assert_public_addresses(host: &str, addresses: &[IpAddr], url: Option<&str>) -> Result<(), ResolverError> {
    for address in addresses {
        if let Some(class) = ip_class(*address) {
            return Err(blocked(host, *address, class, url));
        }
    }
    Ok(())
}

async fn resolve_host(host: &str) -> std::io::Result<Vec<IpAddr>> {
    Ok(tokio::net::lookup_host((host, 0))
        .await?
        .map(|socket| socket.ip())
        .collect())
}

/// The system resolver as a `LookupAll`.
pub fn system_lookup() -> LookupAll {
    Arc::new(|host: String| async move { resolve_host(&host).await }.boxed())
}

/// Resolves the URL's host and refuses it (BLOCKED_DESTINATION) unless every
/// address is public. A host that does not resolve is INVALID_URL; an IP
/// literal is checked without a lookup. `lookup` of `None` is the system
/// resolver. This checks a URL before another process, such as yt-dlp,
/// fetches it and resolves again itself; bind that process's connections with
/// `guarded_proxy`. For a fetch made in this process, connect only to what
/// `guarded_lookup` returns, so the checked address is the one connected to.
pub async fn assert_public_destination(url: &str, lookup: Option<&LookupAll>) -> Result<(), ResolverError> {
    let parsed = url::Url::parse(url)
        .map_err(|_| error(ResolverErrorCode::InvalidUrl, format!("not a valid url: {url}")).with_url(Some(url)))?;
    let host = parsed.host_str().unwrap_or_default();
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty() {
        return Err(error(ResolverErrorCode::InvalidUrl, format!("no host in {url}")).with_url(Some(url)));
    }
    if let Some(literal) = parse_literal(host) {
        return assert_public_addresses(host, &[literal], Some(url));
    }
    let found = match lookup {
        Some(lookup) => lookup(host.to_owned()).await,
        None => resolve_host(host).await,
    };
    let addresses = found.map_err(|lookup_error| {
        error(
            ResolverErrorCode::InvalidUrl,
            format!("could not resolve {host}: {lookup_error}"),
        )
        .with_url(Some(url))
    })?;
    if addresses.is_empty() {
        return Err(error(ResolverErrorCode::InvalidUrl, format!("{host} resolves to no address")).with_url(Some(url)));
    }
    assert_public_addresses(host, &addresses, Some(url))
}

/// Every address `host` resolves to, in resolver order, refused
/// (BLOCKED_DESTINATION) unless every one is public. A host that does not
/// resolve, or resolves to nothing, is INVALID_URL. An HTTP client connects
/// only to an address this returned, so a DNS answer that changes between
/// check and connect cannot slip through. An IP literal is checked as itself.
pub async fn guarded_lookup(host: &str) -> Result<Vec<IpAddr>, ResolverError> {
    if let Some(literal) = parse_literal(host) {
        assert_public_addresses(host, &[literal], None)?;
        return Ok(vec![literal]);
    }
    let addresses = resolve_host(host).await.map_err(|lookup_error| {
        error(
            ResolverErrorCode::InvalidUrl,
            format!("could not resolve {host}: {lookup_error}"),
        )
    })?;
    if addresses.is_empty() {
        return Err(error(
            ResolverErrorCode::InvalidUrl,
            format!("{host} resolves to no address"),
        ));
    }
    assert_public_addresses(host, &addresses, None)?;
    Ok(addresses)
}

/// `guarded_lookup` as a `GuardedLookup`.
pub fn guarded() -> GuardedLookup {
    Arc::new(|host: String| async move { guarded_lookup(&host).await }.boxed())
}
