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
use libp2p::{noise, relay, tcp, yamux, PeerId, Transport};
use std::str::FromStr;
use std::time::Duration;

/// The Record swarm key, compiled into record-node (`src/adapter/libp2p/node.ts`).
pub const RECORD_SWARM_KEY: &str =
    "/key/swarm/psk/1.0.0/\n/base16/\ncbad12031badbcad2a3cd5a373633fa725a7874de942d451227a9e909733454a";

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
        .multiplex(yamux_config())
        .timeout(Duration::from_secs(30))
        .map(|(peer_id, muxer), _| (peer_id, StreamMuxerBox::new(muxer)))
        .boxed();
    Ok(transport)
}

/// rust-yamux 0.13 grows a stream's receive window past 1 MiB on a high-RTT
/// link but rejects any frame body over 1 MiB, and js-yamux sends each write
/// as one frame as large as the window allows: a 1 MiB bitswap block then
/// closes the whole connection with `FrameTooLarge`. libp2p-yamux exposes no
/// window cap for 0.13, so this falls back to its fixed 256 KiB window.
fn yamux_config() -> yamux::Config {
    let mut config = yamux::Config::default();
    #[allow(deprecated)]
    config.set_receive_window_size(256 * 1024);
    config
}
