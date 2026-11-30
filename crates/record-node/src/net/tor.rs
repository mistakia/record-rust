//! The §5.6.2 masked transport: TCP whose every socket a Tor SOCKS5 proxy
//! opens, after which the connection is upgraded like any other (pre-shared
//! key, noise, yamux). Outbound only: listening as an onion service is not
//! defined. A hostname goes to the proxy unresolved, so Tor resolves it and
//! the local resolver never sees it. Tor isolates streams by SOCKS
//! credentials, so each destination gets its own circuit and exit (user
//! `host:port`, password `record`), and peers cannot link the node's
//! connections by exit address. record-node 908a4fb's `tor-transport.ts` is
//! the port target.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use futures::future::BoxFuture;
use futures::FutureExt;
use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::Transport;
use libp2p::multiaddr::Protocol;
use libp2p::tcp::tokio::TcpStream;
use libp2p::Multiaddr;
use tokio_socks::tcp::Socks5Stream;

/// A Tor circuit often takes longer to open than a direct dial.
pub const SOCKS_TIMEOUT: Duration = Duration::from_secs(60);

/// The password every destination's SOCKS credentials carry.
pub const SOCKS_PASSWORD: &str = "record";

/// The dial target of a direct TCP multiaddr: `/ip4`, `/ip6`, `/dns`, `/dns4`
/// or `/dns6`, then `/tcp`, then at most a `/p2p` peer id.
pub fn socks_destination(address: &Multiaddr) -> Option<(String, u16)> {
    let mut parts = address.iter();
    let host = match parts.next()? {
        Protocol::Ip4(ip) => ip.to_string(),
        Protocol::Ip6(ip) => ip.to_string(),
        Protocol::Dns(name) | Protocol::Dns4(name) | Protocol::Dns6(name) => name.into_owned(),
        _ => return None,
    };
    let Protocol::Tcp(port) = parts.next()? else {
        return None;
    };
    match (parts.next(), parts.next()) {
        (None, _) | (Some(Protocol::P2p(_)), None) => Some((host, port)),
        _ => None,
    }
}

/// The SOCKS username isolating this destination: `host:port`, as
/// record-node writes it (an IPv6 host unbracketed).
fn isolation_user(host: &str, port: u16) -> String {
    format!("{host}:{port}")
}

#[derive(Clone, Debug)]
pub struct TorTransport {
    proxy: (String, u16),
    timeout: Duration,
}

impl TorTransport {
    pub fn new(proxy: (String, u16)) -> Self {
        Self {
            proxy,
            timeout: SOCKS_TIMEOUT,
        }
    }
}

async fn socks_connect(proxy: (String, u16), host: String, port: u16, timeout: Duration) -> io::Result<TcpStream> {
    let connect = async {
        let socket = tokio::net::TcpStream::connect((proxy.0.as_str(), proxy.1)).await?;
        socket.set_nodelay(true)?;
        let user = isolation_user(&host, port);
        let stream = Socks5Stream::connect_with_password_and_socket(socket, (host, port), &user, SOCKS_PASSWORD)
            .await
            .map_err(io::Error::other)?;
        Ok::<_, io::Error>(TcpStream(stream.into_inner()))
    };
    tokio::time::timeout(timeout, connect)
        .await
        .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the Tor SOCKS5 proxy did not connect in time"))?
}

impl Transport for TorTransport {
    type Output = TcpStream;
    type Error = io::Error;
    type ListenerUpgrade = futures::future::Pending<Result<Self::Output, Self::Error>>;
    type Dial = BoxFuture<'static, Result<Self::Output, Self::Error>>;

    fn listen_on(&mut self, _: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        Err(TransportError::MultiaddrNotSupported(addr))
    }

    fn remove_listener(&mut self, _: ListenerId) -> bool {
        false
    }

    fn dial(&mut self, addr: Multiaddr, _: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        let Some((host, port)) = socks_destination(&addr) else {
            return Err(TransportError::MultiaddrNotSupported(addr));
        };
        Ok(socks_connect(self.proxy.clone(), host, port, self.timeout).boxed())
    }

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        Poll::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socks_destination_takes_direct_tcp_addresses_only() {
        let peer = "12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5";
        let of = |text: &str| socks_destination(&text.parse().unwrap());
        assert_eq!(of("/ip4/1.2.3.4/tcp/4100"), Some(("1.2.3.4".into(), 4100)));
        assert_eq!(
            of(&format!("/dns4/node.example/tcp/443/p2p/{peer}")),
            Some(("node.example".into(), 443))
        );
        assert_eq!(of("/ip6/2a01::1/tcp/1"), Some(("2a01::1".into(), 1)));
        assert_eq!(of("/ip4/1.2.3.4/udp/4100"), None);
        assert_eq!(of(&format!("/ip4/1.2.3.4/tcp/1/p2p/{peer}/p2p-circuit")), None);
        assert_eq!(of("/dnsaddr/example.org"), None);
    }
}
