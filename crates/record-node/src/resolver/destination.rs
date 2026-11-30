//! The destination guard: a URL's host must resolve only to public
//! addresses, so the resolver is never pointed at the node's own host or
//! network. The address classes are record-resolver's (`destination.ts`).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use super::{error, ResolverError, ResolverErrorCode};

fn ipv4_class(address: Ipv4Addr) -> Option<&'static str> {
    const RANGES: [([u8; 4], u32, &str); 11] = [
        ([0, 0, 0, 0], 8, "unspecified"),
        ([10, 0, 0, 0], 8, "private"),
        ([100, 64, 0, 0], 10, "shared"),
        ([127, 0, 0, 0], 8, "loopback"),
        ([169, 254, 0, 0], 16, "link-local"),
        ([172, 16, 0, 0], 12, "private"),
        ([192, 0, 0, 0], 24, "reserved"),
        ([192, 168, 0, 0], 16, "private"),
        ([198, 18, 0, 0], 15, "reserved"),
        ([224, 0, 0, 0], 4, "multicast"),
        ([240, 0, 0, 0], 4, "reserved"),
    ];
    let value = u32::from(address);
    RANGES.iter().find_map(|(base, bits, class)| {
        let mask = u32::MAX << (32 - bits);
        (value & mask == u32::from_be_bytes(*base) & mask).then_some(*class)
    })
}

fn ipv6_class(address: Ipv6Addr) -> Option<&'static str> {
    let bytes = address.octets();
    let embedded =
        |offset: usize| Ipv4Addr::new(bytes[offset], bytes[offset + 1], bytes[offset + 2], bytes[offset + 3]);
    if bytes.iter().all(|byte| *byte == 0) {
        return Some("unspecified");
    }
    if bytes[..15].iter().all(|byte| *byte == 0) && bytes[15] == 1 {
        return Some("loopback");
    }
    if bytes[..10].iter().all(|byte| *byte == 0) && bytes[10] == 0xff && bytes[11] == 0xff {
        return ipv4_class(embedded(12));
    }
    if bytes[..12] == [0, 0x64, 0xff, 0x9b, 0, 0, 0, 0, 0, 0, 0, 0] {
        return ipv4_class(embedded(12));
    }
    if bytes[0] == 0x20 && bytes[1] == 0x02 {
        return ipv4_class(embedded(2));
    }
    match (bytes[0], bytes[1]) {
        (0, _) => Some("reserved"),
        (0xff, _) => Some("multicast"),
        (first, _) if first & 0xfe == 0xfc => Some("unique-local"),
        (0xfe, second) if second & 0xc0 == 0x80 => Some("link-local"),
        (0xfe, second) if second & 0xc0 == 0xc0 => Some("site-local"),
        _ => None,
    }
}

/// The class of a non-public address, or `None` for a public one.
pub fn address_class(address: IpAddr) -> Option<&'static str> {
    match address {
        IpAddr::V4(address) => ipv4_class(address),
        IpAddr::V6(address) => ipv6_class(address),
    }
}

fn blocked(host: &str, address: IpAddr, class: &str) -> ResolverError {
    let message = if host == address.to_string() {
        format!("{host} is a {class} address")
    } else {
        format!("{host} resolves to a {class} address, {address}")
    };
    error(ResolverErrorCode::BlockedDestination, message)
}

/// Refuse a URL whose host is, or resolves to, any non-public address.
pub async fn assert_public_destination(url: &str) -> Result<(), ResolverError> {
    let parsed =
        url::Url::parse(url).map_err(|_| error(ResolverErrorCode::InvalidUrl, format!("not a valid url: {url}")))?;
    let addresses: Vec<IpAddr> = match parsed.host() {
        Some(url::Host::Ipv4(address)) => vec![IpAddr::V4(address)],
        Some(url::Host::Ipv6(address)) => vec![IpAddr::V6(address)],
        Some(url::Host::Domain(name)) => {
            let found = tokio::net::lookup_host((name, 0)).await.map_err(|lookup_error| {
                error(
                    ResolverErrorCode::InvalidUrl,
                    format!("could not resolve {name}: {lookup_error}"),
                )
            })?;
            let addresses: Vec<IpAddr> = found.map(|socket| socket.ip()).collect();
            if addresses.is_empty() {
                return Err(error(
                    ResolverErrorCode::InvalidUrl,
                    format!("{name} resolves to no address"),
                ));
            }
            addresses
        }
        None => return Err(error(ResolverErrorCode::InvalidUrl, format!("no host in {url}"))),
    };
    let host = parsed
        .host_str()
        .unwrap_or_default()
        .trim_matches(['[', ']'])
        .to_owned();
    for address in addresses {
        if let Some(class) = address_class(address) {
            return Err(blocked(&host, address, class));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes() {
        for (address, class) in [
            ("127.0.0.1", Some("loopback")),
            ("10.1.2.3", Some("private")),
            ("100.64.0.1", Some("shared")),
            ("93.184.215.14", None),
            ("::1", Some("loopback")),
            ("::ffff:192.168.1.1", Some("private")),
            ("fd00::1", Some("unique-local")),
            ("fe80::1", Some("link-local")),
            ("2606:4700::1111", None),
        ] {
            assert_eq!(address_class(address.parse().unwrap()), class, "{address}");
        }
    }

    #[tokio::test]
    async fn loopback_names_and_literals_are_blocked() {
        for url in [
            "http://127.0.0.1/track",
            "http://[::1]/track",
            "http://localhost:8080/track",
        ] {
            assert_eq!(
                assert_public_destination(url).await.unwrap_err().code,
                ResolverErrorCode::BlockedDestination,
                "{url}"
            );
        }
        assert!(assert_public_destination("http://93.184.215.14/x").await.is_ok());
    }
}
