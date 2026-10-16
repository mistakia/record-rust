//! Replication messages gossiped on a library's topic (§5.4.1), as UTF-8 JSON.

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

/// Bound on one gossiped message (§5.4.1).
pub const MAX_MESSAGE_BYTES: usize = 256 * 1024;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ReplicationMessage {
    Heads {
        heads: Vec<String>,
        /// Set on every part of a split heads batch except the last.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        incomplete: Option<bool>,
    },
}

impl ReplicationMessage {
    pub fn heads(mut heads: Vec<String>) -> Self {
        heads.sort();
        Self::Heads {
            heads,
            incomplete: None,
        }
    }

    pub fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_MESSAGE_BYTES {
            bail!(
                "replication message is {} bytes, over the {MAX_MESSAGE_BYTES}-byte bound",
                bytes.len()
            );
        }
        Ok(bytes)
    }

    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_MESSAGE_BYTES {
            bail!("replication message is over the {MAX_MESSAGE_BYTES}-byte bound");
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}
