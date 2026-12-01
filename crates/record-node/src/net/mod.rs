//! libp2p networking (§5.5, §5.6): the transport each network mode speaks
//! (TCP or the Tor SOCKS5 dialer, the relay client, the Record pre-shared
//! key, noise and the capped yamux), the connection gate, the composed
//! behaviour with bitswap over the node's block store, one query per CID
//! (`fetches.rs`), and the driver that owns the swarm behind a
//! [`driver::NetworkHandle`], with the mainline rendezvous beside it.

pub mod behaviour;
pub mod blockstore;
pub mod driver;
pub mod fetches;
pub mod gate;
pub mod gossip;
pub mod inbound_first;
pub mod rendezvous;
pub mod tor;
pub mod transport;
pub mod yamux;

pub use driver::{start, ConnectedPeer, GossipEvent, NetworkEvent, NetworkHandle};
