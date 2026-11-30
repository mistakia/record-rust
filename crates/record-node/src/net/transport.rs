//! The transport each network mode speaks (§5.5.2, §5.6): TCP for `public`
//! and `relayed`, the Tor SOCKS5 dialer for `masked`, beside the circuit
//! relay v2 client in every mode. The gate refuses a dial the mode forbids
//! before any of them opens a socket. Every path, circuits included, then
//! runs the Record pre-shared key, noise and the capped yamux: js-libp2p
//! applies the connection protector to relayed connections too, so the pnet
//! handshake runs again inside every circuit, which rust-libp2p's stock relay
//! client does not do, so the transport is composed by hand.
//!
//! DNS: `public` resolves names locally. `relayed` resolves too, since the
//! gate admits only the named relay's own host and record-node's TCP dialer
//! resolves that name the same way; `/dnsaddr` never passes the gate.
//! `masked` resolves nothing: a hostname goes to Tor unresolved.

use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Result};
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, OrTransport};
use libp2p::core::upgrade::Version;
use libp2p::identity::Keypair;
use libp2p::pnet::{PnetConfig, PreSharedKey};
use libp2p::{dns, noise, relay, tcp, PeerId, Transport};

use crate::config::{parse_host_port, NetworkConfig, NetworkMode};
use crate::net::gate::{Gate, GatedTransport};
use crate::net::tor::{TorTransport, SOCKS_TIMEOUT};

/// The Record swarm key (spec §5.5.1). The first line names the key-file
/// format; the 32 key bytes are the network and change with every major
/// protocol version.
pub const RECORD_SWARM_KEY: &str =
    "/key/swarm/psk/1.0.0/\n/base16/\n759610a71c3687e6644664f722dbc6d83c6c0651266f4b2f4c91beecbfb61a55";

/// The whole dial, socket through muxer, outside masked mode.
const DIAL_TIMEOUT: Duration = Duration::from_secs(30);

pub fn record_swarm_key() -> PreSharedKey {
    PreSharedKey::from_str(RECORD_SWARM_KEY).expect("the compiled swarm key parses")
}

type RawSocket = futures::future::Either<relay::client::Connection, tcp::tokio::TcpStream>;

fn raw_transport(config: &NetworkConfig, relay_transport: relay::client::Transport) -> Result<Boxed<RawSocket>> {
    let tcp_transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    Ok(match config.mode {
        NetworkMode::Masked => {
            let socks_address = config
                .tor_socks_address
                .as_deref()
                .ok_or_else(|| anyhow!("masked mode needs network.tor.socks_address"))?;
            let proxy = parse_host_port(socks_address)
                .ok_or_else(|| anyhow!("network.tor.socks_address must be host:port, not {socks_address}"))?;
            OrTransport::new(relay_transport, TorTransport::new(proxy)).boxed()
        }
        NetworkMode::Public | NetworkMode::Relayed => {
            let resolving = match dns::tokio::Transport::system(tcp_transport) {
                Ok(transport) => transport,
                // No readable resolver configuration: fall back to the defaults.
                Err(_) => dns::tokio::Transport::custom(
                    tcp::tokio::Transport::new(tcp::Config::default().nodelay(true)),
                    dns::ResolverConfig::default(),
                    dns::ResolverOpts::default(),
                ),
            };
            OrTransport::new(relay_transport, resolving).boxed()
        }
    })
}

pub fn build_transport(
    keypair: &Keypair,
    relay_transport: relay::client::Transport,
    config: &NetworkConfig,
    gate: Arc<Gate>,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>> {
    let psk = record_swarm_key();
    let timeout = match config.mode {
        NetworkMode::Masked => SOCKS_TIMEOUT,
        _ => DIAL_TIMEOUT,
    };
    let transport = GatedTransport::new(raw_transport(config, relay_transport)?, gate)
        .and_then(move |socket, _| PnetConfig::new(psk).handshake(socket))
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(keypair)?)
        .multiplex(crate::net::yamux::Config::default())
        .timeout(timeout)
        .map(|(peer_id, muxer), _| (peer_id, StreamMuxerBox::new(muxer)))
        .boxed();
    Ok(transport)
}
