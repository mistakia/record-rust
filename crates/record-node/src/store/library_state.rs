//! Library state kept outside the blockstore, in `libraries.json`: the heads
//! of every library the node holds, so an open can walk each oplog back out
//! of the blocks; the libraries whose unlink has begun, so one a crash cut
//! short finishes at the next start (§4.6); and each library's node-local
//! replication policy (§4.6.1). The file is record-node's
//! `{heads, unlinking, policies}`, 2-space JSON with a trailing newline,
//! written to `libraries.json.tmp` and renamed, so it is always a complete
//! earlier or later state. Key order is kept as read and new keys append.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Mutex;

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};

use super::fs::{read_optional, AtomicWrite};
use super::{io_at, StoreError, StoreResult};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationMode {
    Full,
    Selective,
    IndexOnly,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct StoredPolicy {
    pub mode: ReplicationMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<serde_json::Map<String, serde_json::Value>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct LibraryState {
    pub heads: IndexMap<String, Vec<String>>,
    pub unlinking: BTreeSet<String>,
    #[serde(default)]
    pub policies: IndexMap<String, StoredPolicy>,
}

pub struct LibraryStateStore {
    path: PathBuf,
    state: Mutex<LibraryState>,
}

impl LibraryStateStore {
    /// Read the file; a missing one is an empty state.
    pub fn open(path: PathBuf) -> StoreResult<Self> {
        let state = match read_optional(&path).map_err(io_at(&path))? {
            None => LibraryState::default(),
            Some(bytes) => serde_json::from_slice(&bytes).map_err(|error| StoreError::Malformed {
                path: path.clone(),
                reason: error.to_string(),
            })?,
        };
        Ok(Self {
            path,
            state: Mutex::new(state),
        })
    }

    pub fn load(&self) -> LibraryState {
        self.state.lock().expect("library state lock").clone()
    }

    pub fn heads(&self, library_address: &str) -> Option<Vec<String>> {
        self.state
            .lock()
            .expect("library state lock")
            .heads
            .get(library_address)
            .cloned()
    }

    /// Record a library's heads, sorted; `None` forgets the library.
    pub fn save_heads(&self, library_address: &str, heads: Option<&[String]>) -> StoreResult<()> {
        self.update(|state| match heads {
            None => {
                state.heads.shift_remove(library_address);
            }
            Some(heads) => {
                let mut heads = heads.to_vec();
                heads.sort();
                state.heads.insert(library_address.to_owned(), heads);
            }
        })
    }

    /// Mark or clear an unlink in progress; on disk before this returns.
    pub fn set_unlinking(&self, library_address: &str, unlinking: bool) -> StoreResult<()> {
        self.update(|state| {
            if unlinking {
                state.unlinking.insert(library_address.to_owned());
            } else {
                state.unlinking.remove(library_address);
            }
        })
    }

    /// Store a policy; `None` forgets it, so the library takes its default.
    pub fn save_policy(&self, library_address: &str, policy: Option<StoredPolicy>) -> StoreResult<()> {
        self.update(|state| match policy {
            None => {
                state.policies.shift_remove(library_address);
            }
            Some(policy) => {
                state.policies.insert(library_address.to_owned(), policy);
            }
        })
    }

    /// Change the state and land it on disk; writes are serialised by the
    /// lock, and a failed write leaves the state in memory unchanged.
    fn update(&self, change: impl FnOnce(&mut LibraryState)) -> StoreResult<()> {
        let mut guard = self.state.lock().expect("library state lock");
        let mut next = guard.clone();
        change(&mut next);
        let mut text = serde_json::to_string_pretty(&next).expect("library state serialises");
        text.push('\n');
        let mut temp = self.path.as_os_str().to_owned();
        temp.push(".tmp");
        AtomicWrite {
            path: &self.path,
            temp: Some(PathBuf::from(temp)),
            mode: None,
            durable: false,
        }
        .write(text.as_bytes())
        .map_err(io_at(&self.path))?;
        *guard = next;
        Ok(())
    }
}
