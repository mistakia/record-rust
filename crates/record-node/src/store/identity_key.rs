//! The node identity's secp256k1 private key (§3.3): `identity.key`, the
//! 32 bytes in lowercase hex and a newline, mode 0600, written to
//! `identity.key.tmp` and renamed.

use std::path::{Path, PathBuf};

use k256::SecretKey;
use record_core::signing::RecordIdentity;

use super::fs::{read_optional, AtomicWrite};
use super::{io_at, StoreError, StoreResult};

/// The identity, or `None` when the file does not exist. A file that does
/// not hold a valid key refuses, the §3.4.5 test key included.
pub fn load(path: &Path) -> StoreResult<Option<RecordIdentity>> {
    let Some(bytes) = read_optional(path).map_err(io_at(path))? else {
        return Ok(None);
    };
    let refuse = |reason: String| StoreError::IdentityKey {
        path: path.to_owned(),
        reason,
    };
    let text = String::from_utf8(bytes).map_err(|_| refuse("not text".to_owned()))?;
    let private_key = hex::decode(text.trim()).map_err(|_| refuse("not hex".to_owned()))?;
    RecordIdentity::identity_from_private_key_bytes(&private_key)
        .map(Some)
        .map_err(|error| refuse(error.to_string()))
}

/// Persist a key and return its identity.
pub fn save(path: &Path, private_key: &[u8]) -> StoreResult<RecordIdentity> {
    let identity = RecordIdentity::identity_from_private_key_bytes(private_key)?;
    let mut temp = path.as_os_str().to_owned();
    temp.push(".tmp");
    AtomicWrite {
        path,
        temp: Some(PathBuf::from(temp)),
        mode: Some(0o600),
        durable: true,
    }
    .write(format!("{}\n", hex::encode(private_key)).as_bytes())
    .map_err(io_at(path))?;
    Ok(identity)
}

/// A fresh secret scalar.
pub fn generate() -> Vec<u8> {
    SecretKey::random(&mut rand::thread_rng()).to_bytes().to_vec()
}
