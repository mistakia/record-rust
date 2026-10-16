//! Record protocol encoding: DAG-CBOR models, content IDs, entry signing,
//! access-control chains and library addresses, network messages, and the
//! unixfs-v1-2025 import profile.

pub mod access_control;
pub mod content_id;
pub mod dag_cbor;
pub mod entry;
pub mod envelope;
pub mod message;
pub mod signing;
pub mod unixfs;

pub use ipld_core::cid::Cid;
pub use ipld_core::ipld::Ipld;
