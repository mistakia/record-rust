//! The Record node: storage, the chapter 7 HTTP API, ingest, and libp2p
//! networking and replication, built on `record-core`.

#[cfg(feature = "http_api")]
pub mod api;
pub mod cli;
pub mod config;
pub mod index;
#[cfg(feature = "ingest")]
pub mod ingest;
pub mod local_network_advertisement;
pub mod net;
#[cfg(feature = "http_api")]
mod node;
pub mod peer;
pub mod replication;
pub mod resolver;
pub mod store;
