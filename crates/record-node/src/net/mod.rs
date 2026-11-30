//! libp2p networking: the transport profile record-node speaks, gossipsub
//! with js-compatible message ids, and the capped yamux muxer. Nothing
//! drives a swarm yet; the behaviour and driver arrive with the swarm.

pub mod gossip;
pub mod transport;
pub mod yamux;
