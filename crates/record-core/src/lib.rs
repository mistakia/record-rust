//! Record protocol core (spec v2.3.0): DAG-CBOR models and content IDs,
//! entry signing, records and operations, the access-control chain and
//! library addresses, capabilities, the oplog with merge and current state,
//! identity-library state, network message codecs, fingerprint rules, and
//! the unixfs-v1-2025 import profile. Everything here is runtime-free: a
//! node supplies blocks and bytes, and calls these as library functions.

pub mod access_control;
pub mod bounds;
pub mod capability;
pub mod content_id;
pub mod dag_cbor;
pub mod entry;
pub mod error;
pub mod filter;
pub mod fingerprint;
pub mod identity_library;
pub mod identity_record;
pub mod message;
pub mod operation;
pub mod oplog;
pub mod records;
pub mod signing;
pub mod unixfs;
pub mod value;

pub use ipld_core::cid::Cid;
pub use ipld_core::ipld::Ipld;
