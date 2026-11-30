//! Bearer tokens against the access-token store (§8.7.3): each request reads
//! the store's active hashes, re-read whenever the file's inode, mtime or
//! size moves, so `token issue` and `token revoke` take effect without a
//! restart. A store the node cannot read answers 503, never 401. A watcher
//! polls the store every second and tells open WebSockets to re-check their
//! tokens when it changed.

use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Mutex;

use sha2::{Digest as _, Sha256};

use super::error::ApiError;
use crate::store::AccessTokenStore;

/// Each active token's id and the SHA-256 of the token.
type ActiveHashes = Vec<(String, [u8; 32])>;

struct Cached {
    key: String,
    hashes: ActiveHashes,
}

pub struct Tokens {
    store: AccessTokenStore,
    cached: Mutex<Option<Cached>>,
}

fn unavailable(path: &std::path::Path, reason: impl std::fmt::Display) -> ApiError {
    eprintln!(
        "record-node: access-token store {} unavailable: {reason}",
        path.display()
    );
    ApiError::new(503, "INTERNAL_ERROR", "the access-token store is unavailable")
}

/// Compare two digests in time independent of where they differ.
fn same_digest(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0u8, |difference, (x, y)| difference | (x ^ y)) == 0
}

impl Tokens {
    pub fn new(path: PathBuf) -> Self {
        Self {
            store: AccessTokenStore::new(path),
            cached: Mutex::new(None),
        }
    }

    /// The active tokens' ids and hashes, and whether they changed since the
    /// last read.
    fn active_hashes(&self) -> Result<(ActiveHashes, bool), ApiError> {
        let path = self.store.path();
        let key = match std::fs::metadata(path) {
            Ok(metadata) => format!(
                "{}:{}:{}",
                metadata.ino(),
                metadata.mtime_nsec() + metadata.mtime() * 1_000_000_000,
                metadata.size()
            ),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => "missing".to_owned(),
            Err(error) => return Err(unavailable(path, error)),
        };
        let mut cached = self.cached.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(current) = cached.as_ref().filter(|current| current.key == key) {
            return Ok((current.hashes.clone(), false));
        }
        let entries = self.store.read().map_err(|error| unavailable(path, error))?;
        let hashes: ActiveHashes = entries
            .into_iter()
            .filter(|entry| entry.revoked_at.is_none())
            .filter_map(|entry| {
                let bytes: [u8; 32] = hex::decode(&entry.token_sha256).ok()?.try_into().ok()?;
                Some((entry.id, bytes))
            })
            .collect();
        let changed = cached.is_some();
        *cached = Some(Cached {
            key,
            hashes: hashes.clone(),
        });
        Ok((hashes, changed))
    }

    /// The id of the active token a bearer token is, if any.
    pub fn identify(&self, token: &str) -> Result<Option<String>, ApiError> {
        let (hashes, _) = self.active_hashes()?;
        if token.is_empty() {
            return Ok(None);
        }
        let presented: [u8; 32] = Sha256::digest(token.as_bytes()).into();
        let mut matched = None;
        for (id, hash) in hashes {
            if same_digest(&hash, &presented) {
                matched = Some(id);
            }
        }
        Ok(matched)
    }

    /// Whether a request presenting `token` may use a listener that
    /// requires one.
    pub fn authenticate(&self, token: Option<&str>) -> Result<bool, ApiError> {
        match token {
            None => {
                self.active_hashes()?;
                Ok(false)
            }
            Some(token) => Ok(self.identify(token)?.is_some()),
        }
    }

    /// Re-read the store; whether it changed since the last read.
    pub fn poll(&self) -> bool {
        self.active_hashes().map(|(_, changed)| changed).unwrap_or(false)
    }
}
