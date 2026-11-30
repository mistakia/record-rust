//! The access-token store (§8.7.3): `access-tokens.json`, a JSON array of
//! each token's SHA-256, never the token. Issue and revoke read, change and
//! rewrite it under `<store>.lock`, created exclusively and taken over when
//! older than 10 s, and land the file through a synced temporary file and a
//! rename, mode 0600, as record-node's `token` subcommands do.

use std::fs::{self, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest as _, Sha256};

use super::fs::{read_optional, AtomicWrite};
use super::{io_at, StoreError, StoreResult};

const LOCK_STALE: Duration = Duration::from_secs(10);
const LOCK_WAIT: Duration = Duration::from_secs(5);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccessToken {
    pub id: String,
    pub label: String,
    pub token_sha256: String,
    pub created_at: String,
    /// `None` while the token is active.
    pub revoked_at: Option<String>,
}

/// A token as listed: everything but its hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct AccessTokenSummary {
    pub id: String,
    pub label: String,
    pub created_at: String,
    pub revoked_at: Option<String>,
}

impl From<&AccessToken> for AccessTokenSummary {
    fn from(token: &AccessToken) -> Self {
        Self {
            id: token.id.clone(),
            label: token.label.clone(),
            created_at: token.created_at.clone(),
            revoked_at: token.revoked_at.clone(),
        }
    }
}

pub fn token_sha256(token: &str) -> String {
    hex::encode(Sha256::digest(token.as_bytes()))
}

pub struct AccessTokenStore {
    path: PathBuf,
}

impl AccessTokenStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Every entry; a missing store is empty, a malformed one an error.
    pub fn read(&self) -> StoreResult<Vec<AccessToken>> {
        let Some(bytes) = read_optional(&self.path).map_err(io_at(&self.path))? else {
            return Ok(Vec::new());
        };
        let malformed = || StoreError::Malformed {
            path: self.path.clone(),
            reason: "must hold an array of access-token entries".to_owned(),
        };
        let entries: Vec<AccessToken> = serde_json::from_slice(&bytes).map_err(|_| malformed())?;
        let valid_hash = |hash: &str| hash.len() == 64 && hash.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !entries.iter().all(|entry| valid_hash(&entry.token_sha256)) {
            return Err(malformed());
        }
        Ok(entries)
    }

    pub fn list(&self) -> StoreResult<Vec<AccessTokenSummary>> {
        Ok(self.read()?.iter().map(AccessTokenSummary::from).collect())
    }

    /// The id of the active token whose hash matches, if any.
    pub fn identify(&self, token: &str) -> StoreResult<Option<String>> {
        let hash = token_sha256(token);
        Ok(self
            .read()?
            .into_iter()
            .find(|entry| entry.revoked_at.is_none() && entry.token_sha256 == hash)
            .map(|entry| entry.id))
    }

    /// Issue a token: 32 random bytes in hex, returned once with its entry.
    pub fn issue(&self, label: &str) -> StoreResult<(String, AccessTokenSummary)> {
        self.with_lock(|| {
            let mut entries = self.read()?;
            let id = loop {
                let id = random_hex(6);
                if !entries.iter().any(|entry| entry.id == id) {
                    break id;
                }
            };
            let token = random_hex(32);
            let entry = AccessToken {
                id,
                label: label.to_owned(),
                token_sha256: token_sha256(&token),
                created_at: iso_timestamp(SystemTime::now()),
                revoked_at: None,
            };
            let summary = AccessTokenSummary::from(&entry);
            entries.push(entry);
            self.write(&entries)?;
            Ok((token, summary))
        })
    }

    /// Revoke a token by id; revoking a revoked token changes nothing.
    pub fn revoke(&self, id: &str) -> StoreResult<AccessTokenSummary> {
        self.with_lock(|| {
            let mut entries = self.read()?;
            let entry = entries
                .iter_mut()
                .find(|entry| entry.id == id)
                .ok_or_else(|| StoreError::Malformed {
                    path: self.path.clone(),
                    reason: format!("no access token {id}"),
                })?;
            if entry.revoked_at.is_none() {
                entry.revoked_at = Some(iso_timestamp(SystemTime::now()));
                let summary = AccessTokenSummary::from(&*entry);
                self.write(&entries)?;
                return Ok(summary);
            }
            Ok(AccessTokenSummary::from(&*entry))
        })
    }

    fn write(&self, entries: &[AccessToken]) -> StoreResult<()> {
        let mut text = serde_json::to_string_pretty(entries).expect("tokens serialise");
        text.push('\n');
        let mut temp = self.path.as_os_str().to_owned();
        temp.push(format!(".{}.tmp", std::process::id()));
        AtomicWrite {
            path: &self.path,
            temp: Some(PathBuf::from(temp)),
            mode: Some(0o600),
            durable: true,
        }
        .write(text.as_bytes())
        .map_err(io_at(&self.path))
    }

    fn with_lock<T>(&self, change: impl FnOnce() -> StoreResult<T>) -> StoreResult<T> {
        let mut lock = self.path.as_os_str().to_owned();
        lock.push(".lock");
        let lock = PathBuf::from(lock);
        if let Some(parent) = lock.parent() {
            fs::create_dir_all(parent).map_err(io_at(parent))?;
        }
        let deadline = Instant::now() + LOCK_WAIT;
        loop {
            match OpenOptions::new().write(true).create_new(true).open(&lock) {
                Ok(_) => break,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let age = fs::metadata(&lock)
                        .and_then(|metadata| metadata.modified())
                        .ok()
                        .and_then(|modified| modified.elapsed().ok());
                    if age.is_some_and(|age| age > LOCK_STALE) {
                        let _ = fs::remove_file(&lock);
                    } else if Instant::now() > deadline {
                        return Err(StoreError::Malformed {
                            path: lock,
                            reason: "held by another token command".to_owned(),
                        });
                    } else {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                }
                Err(error) => return Err(io_at(&lock)(error)),
            }
        }
        let result = change();
        let _ = fs::remove_file(&lock);
        result
    }
}

fn random_hex(bytes: usize) -> String {
    let mut buffer = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buffer);
    hex::encode(buffer)
}

/// `Date.prototype.toISOString`: UTC with milliseconds and `Z`.
pub fn iso_timestamp(time: SystemTime) -> String {
    let since = time.duration_since(UNIX_EPOCH).unwrap_or_default();
    let seconds = since.as_secs();
    let (days, rest) = (seconds / 86_400, seconds % 86_400);
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        rest / 3600,
        rest % 3600 / 60,
        rest % 60,
        since.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamp_matches_javascript() {
        let time = UNIX_EPOCH + Duration::from_millis(1_796_067_541_650);
        assert_eq!(iso_timestamp(time), "2026-11-30T19:39:01.650Z");
        assert_eq!(iso_timestamp(UNIX_EPOCH), "1970-01-01T00:00:00.000Z");
    }
}
