//! The transport record-node speaks: TCP and circuit relay v2, each behind
//! the Record pre-shared key, then noise and yamux. js-libp2p applies the
//! connection protector to relayed connections too, so the pnet handshake
//! runs again inside every circuit; rust-libp2p's stock relay client does
//! not, which is why this transport is composed by hand.

use anyhow::Result;
use libp2p::core::muxing::StreamMuxerBox;
use libp2p::core::transport::{Boxed, OrTransport};
use libp2p::core::upgrade::Version;
use libp2p::identity::Keypair;
use libp2p::pnet::{PnetConfig, PreSharedKey};
use libp2p::{noise, relay, tcp, PeerId, Transport};
use std::str::FromStr;
use std::time::Duration;

/// The Record swarm key (spec §5.5.1). The first line names the key-file
/// format; the 32 key bytes are the network and change with every major
/// protocol version.
pub const RECORD_SWARM_KEY: &str =
    "/key/swarm/psk/1.0.0/\n/base16/\n759610a71c3687e6644664f722dbc6d83c6c0651266f4b2f4c91beecbfb61a55";

pub fn record_swarm_key() -> PreSharedKey {
    PreSharedKey::from_str(RECORD_SWARM_KEY).expect("the compiled swarm key parses")
}

pub fn build_transport(
    keypair: &Keypair,
    relay_transport: relay::client::Transport,
) -> Result<Boxed<(PeerId, StreamMuxerBox)>> {
    let psk = record_swarm_key();
    let tcp_transport = tcp::tokio::Transport::new(tcp::Config::default().nodelay(true));
    let transport = OrTransport::new(relay_transport, tcp_transport)
        .and_then(move |socket, _| PnetConfig::new(psk).handshake(socket))
        .upgrade(Version::V1Lazy)
        .authenticate(noise::Config::new(keypair)?)
        .multiplex(crate::net::yamux::Config::default())
        .timeout(Duration::from_secs(30))
        .map(|(peer_id, muxer), _| (peer_id, StreamMuxerBox::new(muxer)))
        .boxed();
    Ok(transport)
}
