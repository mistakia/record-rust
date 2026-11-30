//! The connection gate (§5.6): the dials a mode refuses, the peer
//! allowlist, and which peers a relay server reserves for. record-node
//! 908a4fb's `create_connection_gater` is the port target.
//!
//! - `relayed` dials only the named relay, by host and port, and circuit
//!   addresses through it, so no remote peer can steer it into dialing its
//!   own network.
//! - `masked` refuses a private or LAN address, circuit addresses judged by
//!   their relay part: a Tor exit cannot reach one, and asking it to leaks.
//! - `peer_allowlist` refuses every other peer once its id is known, the
//!   relay always allowed, or nothing could reach it.
//! - A relay server whose `allowed_peer_ids` is non-empty reserves only for
//!   those peers.
//!
//! The dial rules are enforced in the transport ([`GatedTransport`]), before
//! any socket or SOCKS connection opens; the peer rules in [`PeerGate`], a
//! behaviour that denies a connection as soon as the remote peer id is known.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use libp2p::core::transport::{DialOpts, ListenerId, TransportError, TransportEvent};
use libp2p::core::{Endpoint, Transport};
use libp2p::multiaddr::Protocol;
use libp2p::swarm::{
    dummy, ConnectionDenied, ConnectionId, FromSwarm, NetworkBehaviour, THandler, THandlerInEvent, THandlerOutEvent,
    ToSwarm,
};
use libp2p::{Multiaddr, PeerId};

use crate::config::{NetworkConfig, NetworkMode};

/// The named relay of a relayed or allowlisting node: its peer id and the
/// address it was named by.
#[derive(Clone, Debug)]
struct Relay {
    peer_id: PeerId,
    address: Multiaddr,
}

#[derive(Clone, Debug)]
pub struct Gate {
    mode: NetworkMode,
    relay: Option<Relay>,
    /// `None` admits every peer.
    allowlist: Option<HashSet<PeerId>>,
    /// `None` reserves for every peer.
    reservation_allowlist: Option<HashSet<PeerId>>,
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct GateError(String);

fn peer_ids(list: &[String], field: &str) -> Result<HashSet<PeerId>, GateError> {
    list.iter()
        .map(|text| {
            text.parse::<PeerId>()
                .map_err(|error| GateError(format!("{field} holds an invalid peer id {text}: {error}")))
        })
        .collect()
}

impl Gate {
    pub fn from_config(config: &NetworkConfig) -> Result<Self, GateError> {
        let relay = match &config.relay_address {
            Some(text) => {
                let address: Multiaddr = text
                    .parse()
                    .map_err(|error| GateError(format!("network.relay_address: {error}")))?;
                let peer_id = last_peer_id(&address)
                    .ok_or_else(|| GateError("network.relay_address names no /p2p peer id".to_owned()))?;
                Some(Relay { peer_id, address })
            }
            None => None,
        };
        let allowlist = match &config.peer_allowlist {
            Some(list) => {
                let mut listed = peer_ids(list, "network.peer_allowlist")?;
                listed.extend(relay.as_ref().map(|relay| relay.peer_id));
                Some(listed)
            }
            None => None,
        };
        let reservation_allowlist = match &config.relay_server {
            Some(list) if !list.is_empty() => Some(peer_ids(list, "network.relay_server.allowed_peer_ids")?),
            _ => None,
        };
        Ok(Self {
            mode: config.mode,
            relay,
            allowlist,
            reservation_allowlist,
        })
    }

    /// Whether the mode lets the node dial this address.
    pub fn allows_dial(&self, address: &Multiaddr) -> bool {
        match self.mode {
            NetworkMode::Public => true,
            NetworkMode::Masked => !is_private(&relay_part(address)),
            NetworkMode::Relayed => {
                let Some(relay) = &self.relay else { return false };
                if is_circuit(address) {
                    relay_part(address).iter().last() == Some(Protocol::P2p(relay.peer_id))
                } else {
                    same_host_and_port(address, &relay.address)
                }
            }
        }
    }

    /// Whether the allowlist admits this peer, the relay always included.
    pub fn allows_peer(&self, peer: &PeerId) -> bool {
        self.allowlist.as_ref().is_none_or(|listed| listed.contains(peer))
    }

    /// Whether this node's relay server reserves for this peer.
    pub fn allows_reservation(&self, peer: &PeerId) -> bool {
        self.reservation_allowlist
            .as_ref()
            .is_none_or(|allowed| allowed.contains(peer))
    }

    /// Whether the relay server reserves only for listed peers, which lifts
    /// its per-circuit limits.
    pub fn limits_reservations(&self) -> bool {
        self.reservation_allowlist.is_some()
    }
}

pub fn is_circuit(address: &Multiaddr) -> bool {
    address.iter().any(|protocol| protocol == Protocol::P2pCircuit)
}

/// The address before `/p2p-circuit`, or the whole address when direct.
pub fn relay_part(address: &Multiaddr) -> Multiaddr {
    address
        .iter()
        .take_while(|protocol| *protocol != Protocol::P2pCircuit)
        .collect()
}

pub fn last_peer_id(address: &Multiaddr) -> Option<PeerId> {
    address.iter().fold(None, |found, protocol| match protocol {
        Protocol::P2p(peer_id) => Some(peer_id),
        _ => found,
    })
}

fn same_host_and_port(left: &Multiaddr, right: &Multiaddr) -> bool {
    let mut left = left.iter();
    let mut right = right.iter();
    let (left_host, right_host) = (left.next(), right.next());
    match (left.next(), right.next()) {
        (Some(Protocol::Tcp(left_port)), Some(Protocol::Tcp(right_port))) => {
            left_host.is_some() && left_host == right_host && left_port == right_port
        }
        _ => false,
    }
}

/// js-libp2p's `isPrivate`: an IP in a private, reserved or documentation
/// range, or the host `localhost`; any other name is not private.
pub fn is_private(address: &Multiaddr) -> bool {
    match address.iter().next() {
        Some(Protocol::Ip4(ip)) => is_private_ipv4(ip),
        Some(Protocol::Ip6(ip)) => is_private_ipv6(ip),
        Some(Protocol::Dns(host) | Protocol::Dns4(host) | Protocol::Dns6(host) | Protocol::Dnsaddr(host)) => {
            host == "localhost"
        }
        _ => false,
    }
}

pub fn is_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => is_private_ipv4(ip),
        IpAddr::V6(ip) => is_private_ipv6(ip),
    }
}

/// `@libp2p/utils` `PRIVATE_IP_RANGES`.
const PRIVATE_IPV4_RANGES: [([u8; 4], u8); 18] = [
    ([0, 0, 0, 0], 8),
    ([10, 0, 0, 0], 8),
    ([100, 64, 0, 0], 10),
    ([127, 0, 0, 0], 8),
    ([169, 254, 0, 0], 16),
    ([172, 16, 0, 0], 12),
    ([192, 0, 0, 0], 24),
    ([192, 0, 2, 0], 24),
    ([192, 31, 196, 0], 24),
    ([192, 52, 193, 0], 24),
    ([192, 88, 99, 0], 24),
    ([192, 168, 0, 0], 16),
    ([192, 175, 48, 0], 24),
    ([198, 18, 0, 0], 15),
    ([198, 51, 100, 0], 24),
    ([203, 0, 113, 0], 24),
    ([240, 0, 0, 0], 4),
    ([255, 255, 255, 255], 32),
];

fn is_private_ipv4(ip: Ipv4Addr) -> bool {
    let ip = u32::from(ip);
    PRIVATE_IPV4_RANGES.iter().any(|(base, bits)| {
        let mask = u32::MAX.checked_shl(32 - u32::from(*bits)).unwrap_or(0);
        ip & mask == u32::from_be_bytes(*base) & mask
    })
}

/// `@libp2p/utils` `ipv6Check`, by prefix instead of by text.
fn is_private_ipv6(ip: Ipv6Addr) -> bool {
    if let Some(mapped) = ip.to_ipv4_mapped() {
        return is_private_ipv4(mapped);
    }
    let segments = ip.segments();
    ip.is_unspecified()
        || ip.is_loopback()
        // 64:ff9b::/96, NAT64
        || segments[..6] == [0x64, 0xff9b, 0, 0, 0, 0]
        // 100::/64, discard-only
        || segments[..4] == [0x100, 0, 0, 0]
        // 2001::/32 (Teredo), 2001:20::/28 (ORCHIDv2), 2001:db8::/32 (documentation)
        || (segments[0] == 0x2001 && (segments[1] == 0 || segments[1] & 0xfff0 == 0x20 || segments[1] == 0xdb8))
        // 2002::/16, 6to4
        || segments[0] == 0x2002
        // fc00::/7 unique local, fe80::/10 link-local, ff00::/8 multicast
        || segments[0] & 0xfe00 == 0xfc00
        || segments[0] & 0xffc0 == 0xfe80
        || segments[0] & 0xff00 == 0xff00
}

/// A transport that refuses a dial the gate refuses, before the inner
/// transport opens anything.
pub struct GatedTransport<T> {
    inner: T,
    gate: Arc<Gate>,
}

impl<T> GatedTransport<T> {
    pub fn new(inner: T, gate: Arc<Gate>) -> Self {
        Self { inner, gate }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GatedError<E> {
    #[error("the network mode refuses to dial {0}")]
    Refused(Multiaddr),
    #[error(transparent)]
    Inner(E),
}

impl<T> Transport for GatedTransport<T>
where
    T: Transport + Unpin,
    T::Error: 'static,
    T::Dial: Send + 'static,
    T::ListenerUpgrade: Send + 'static,
{
    type Output = T::Output;
    type Error = GatedError<T::Error>;
    type ListenerUpgrade = futures::future::MapErr<T::ListenerUpgrade, fn(T::Error) -> Self::Error>;
    type Dial = futures::future::MapErr<T::Dial, fn(T::Error) -> Self::Error>;

    fn listen_on(&mut self, id: ListenerId, addr: Multiaddr) -> Result<(), TransportError<Self::Error>> {
        self.inner
            .listen_on(id, addr)
            .map_err(|error| error.map(GatedError::Inner))
    }

    fn remove_listener(&mut self, id: ListenerId) -> bool {
        self.inner.remove_listener(id)
    }

    fn dial(&mut self, addr: Multiaddr, opts: DialOpts) -> Result<Self::Dial, TransportError<Self::Error>> {
        use futures::TryFutureExt;
        if !self.gate.allows_dial(&addr) {
            return Err(TransportError::Other(GatedError::Refused(addr)));
        }
        let dial = self
            .inner
            .dial(addr, opts)
            .map_err(|error| error.map(GatedError::Inner))?;
        Ok(dial.map_err(GatedError::Inner as fn(T::Error) -> Self::Error))
    }

    fn poll(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<TransportEvent<Self::ListenerUpgrade, Self::Error>> {
        use futures::TryFutureExt;
        Pin::new(&mut self.inner).poll(cx).map(|event| {
            event
                .map_upgrade(|upgrade| upgrade.map_err(GatedError::Inner as fn(T::Error) -> Self::Error))
                .map_err(GatedError::Inner)
        })
    }
}

/// The peer allowlist as a behaviour: a connection to or from an unlisted
/// peer is denied as soon as its peer id is known, so it never opens a
/// stream.
pub struct PeerGate {
    gate: Arc<Gate>,
}

impl PeerGate {
    pub fn new(gate: Arc<Gate>) -> Self {
        Self { gate }
    }

    fn check(&self, peer: &PeerId) -> Result<(), ConnectionDenied> {
        if self.gate.allows_peer(peer) {
            Ok(())
        } else {
            Err(ConnectionDenied::new(GateError(format!(
                "{peer} is not on network.peer_allowlist"
            ))))
        }
    }
}

impl NetworkBehaviour for PeerGate {
    type ConnectionHandler = dummy::ConnectionHandler;
    type ToSwarm = std::convert::Infallible;

    fn handle_pending_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: Option<PeerId>,
        _: &[Multiaddr],
        _: Endpoint,
    ) -> Result<Vec<Multiaddr>, ConnectionDenied> {
        if let Some(peer) = peer {
            self.check(&peer)?;
        }
        Ok(Vec::new())
    }

    fn handle_established_inbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: &Multiaddr,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(&peer)?;
        Ok(dummy::ConnectionHandler)
    }

    fn handle_established_outbound_connection(
        &mut self,
        _: ConnectionId,
        peer: PeerId,
        _: &Multiaddr,
        _: Endpoint,
        _: libp2p::core::transport::PortUse,
    ) -> Result<THandler<Self>, ConnectionDenied> {
        self.check(&peer)?;
        Ok(dummy::ConnectionHandler)
    }

    fn on_swarm_event(&mut self, _: FromSwarm) {}

    fn on_connection_handler_event(&mut self, _: PeerId, _: ConnectionId, event: THandlerOutEvent<Self>) {
        libp2p::core::util::unreachable(event)
    }

    fn poll(&mut self, _: &mut Context<'_>) -> Poll<ToSwarm<Self::ToSwarm, THandlerInEvent<Self>>> {
        Poll::Pending
    }
}

/// The relay server's reservation rule as a rate limiter, the only hook
/// libp2p-relay offers: an unlisted peer is never granted a reservation.
pub struct ReservationGate(pub Arc<Gate>);

impl libp2p::relay::RateLimiter for ReservationGate {
    fn try_next(&mut self, peer: PeerId, _: &Multiaddr, _: std::time::Instant) -> bool {
        self.0.allows_reservation(&peer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const RELAY: &str = "12D3KooWQLvRR8WUAsgQWaduVRtSwKTheBtGCnNtm9QF1ZNvFvy5";
    const OTHER: &str = "12D3KooWSa5aniKs5M5r2gdq3jKEBoYS94beA19SKJZK9EQfiwPt";

    fn config(mode: NetworkMode) -> NetworkConfig {
        NetworkConfig {
            mode,
            listen: Vec::new(),
            announce_addresses: Vec::new(),
            bootstrap: Vec::new(),
            mdns: false,
            dht: false,
            upnp: false,
            mainline_rendezvous: None,
            relay_server: None,
            relay_address: None,
            tor_socks_address: None,
            peer_allowlist: None,
        }
    }

    fn address(text: &str) -> Multiaddr {
        text.parse().unwrap()
    }

    #[test]
    fn relayed_dials_only_the_relay_and_circuits_through_it() {
        let gate = Gate::from_config(&NetworkConfig {
            relay_address: Some(format!("/ip4/203.0.113.9/tcp/4100/p2p/{RELAY}")),
            ..config(NetworkMode::Relayed)
        })
        .unwrap();
        assert!(gate.allows_dial(&address(&format!("/ip4/203.0.113.9/tcp/4100/p2p/{RELAY}"))));
        assert!(gate.allows_dial(&address("/ip4/203.0.113.9/tcp/4100")));
        assert!(gate.allows_dial(&address(&format!(
            "/ip4/203.0.113.9/tcp/4100/p2p/{RELAY}/p2p-circuit/p2p/{OTHER}"
        ))));
        assert!(!gate.allows_dial(&address("/ip4/203.0.113.9/tcp/4101")));
        assert!(!gate.allows_dial(&address("/ip4/192.168.1.10/tcp/4100")));
        assert!(!gate.allows_dial(&address(&format!("/ip4/198.51.7.1/tcp/4100/p2p/{OTHER}"))));
        assert!(!gate.allows_dial(&address(&format!(
            "/ip4/198.51.7.1/tcp/4100/p2p/{OTHER}/p2p-circuit/p2p/{RELAY}"
        ))));
        assert!(!gate.allows_dial(&address("/dnsaddr/example.org")));
    }

    #[test]
    fn masked_refuses_private_addresses_and_circuits_through_them() {
        let gate = Gate::from_config(&NetworkConfig {
            tor_socks_address: Some("127.0.0.1:9050".to_owned()),
            ..config(NetworkMode::Masked)
        })
        .unwrap();
        for private in [
            "/ip4/127.0.0.1/tcp/4100",
            "/ip4/10.1.2.3/tcp/4100",
            "/ip4/172.20.0.1/tcp/4100",
            "/ip4/192.168.0.5/tcp/4100",
            "/ip4/100.100.1.1/tcp/4100",
            "/ip4/169.254.3.3/tcp/4100",
            "/ip6/::1/tcp/4100",
            "/ip6/fd00::1/tcp/4100",
            "/ip6/fe80::1/tcp/4100",
            "/ip6/::ffff:10.0.0.1/tcp/4100",
            "/dns4/localhost/tcp/4100",
        ] {
            assert!(!gate.allows_dial(&address(private)), "{private} is private");
        }
        assert!(!gate.allows_dial(&address(&format!(
            "/ip4/10.0.0.1/tcp/4100/p2p/{RELAY}/p2p-circuit/p2p/{OTHER}"
        ))));
        assert!(gate.allows_dial(&address("/ip4/178.18.253.104/tcp/4100")));
        assert!(gate.allows_dial(&address("/ip6/2a01:4f8::1/tcp/4100")));
        assert!(gate.allows_dial(&address("/dns4/node.example.org/tcp/4100")));
        assert!(gate.allows_dial(&address(&format!(
            "/ip4/178.18.253.104/tcp/4100/p2p/{RELAY}/p2p-circuit/p2p/{OTHER}"
        ))));
    }

    #[test]
    fn public_dials_anything() {
        let gate = Gate::from_config(&config(NetworkMode::Public)).unwrap();
        assert!(gate.allows_dial(&address("/ip4/127.0.0.1/tcp/4100")));
        assert!(gate.allows_dial(&address("/ip4/178.18.253.104/tcp/4100")));
    }

    #[test]
    fn the_peer_allowlist_admits_listed_peers_and_the_relay() {
        let listed: PeerId = OTHER.parse().unwrap();
        let relay: PeerId = RELAY.parse().unwrap();
        let stranger = PeerId::random();
        let open = Gate::from_config(&config(NetworkMode::Public)).unwrap();
        assert!(open.allows_peer(&stranger));
        let gate = Gate::from_config(&NetworkConfig {
            relay_address: Some(format!("/ip4/203.0.113.9/tcp/4100/p2p/{RELAY}")),
            peer_allowlist: Some(vec![OTHER.to_owned()]),
            ..config(NetworkMode::Relayed)
        })
        .unwrap();
        assert!(gate.allows_peer(&listed));
        assert!(gate.allows_peer(&relay));
        assert!(!gate.allows_peer(&stranger));
        let empty = Gate::from_config(&NetworkConfig {
            peer_allowlist: Some(Vec::new()),
            ..config(NetworkMode::Public)
        })
        .unwrap();
        assert!(!empty.allows_peer(&listed));
    }

    #[test]
    fn relay_reservations_follow_allowed_peer_ids() {
        let listed: PeerId = OTHER.parse().unwrap();
        let everyone = Gate::from_config(&NetworkConfig {
            relay_server: Some(Vec::new()),
            ..config(NetworkMode::Public)
        })
        .unwrap();
        assert!(everyone.allows_reservation(&PeerId::random()));
        assert!(!everyone.limits_reservations());
        let only = Gate::from_config(&NetworkConfig {
            relay_server: Some(vec![OTHER.to_owned()]),
            ..config(NetworkMode::Public)
        })
        .unwrap();
        assert!(only.allows_reservation(&listed));
        assert!(!only.allows_reservation(&PeerId::random()));
        assert!(only.limits_reservations());
    }
}
