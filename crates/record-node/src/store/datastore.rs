//! A key-value datastore in datastore-fs's layout: key `/a/b` is the file
//! `a/b.data` under the root. The node keeps the libp2p keychain here
//! (`/pkcs8/self`, `/info/self`); libp2p's peer store and Helia's records
//! sit beside it and are left alone.

use std::fs;
use std::path::PathBuf;

use super::fs::{read_optional, AtomicWrite};
use super::{io_at, StoreError, StoreResult};

const EXTENSION: &str = ".data";

pub struct Datastore {
    root: PathBuf,
}

impl Datastore {
    pub fn open(root: PathBuf) -> StoreResult<Self> {
        fs::create_dir_all(&root).map_err(io_at(&root))?;
        Ok(Self { root })
    }

    /// The file behind a key. Keys are `/`-separated names without `.` or
    /// `..` components.
    pub fn path_of(&self, key: &str) -> StoreResult<PathBuf> {
        let parts: Vec<&str> = key.split('/').filter(|part| !part.is_empty()).collect();
        if parts.is_empty() || parts.iter().any(|part| *part == "." || *part == "..") {
            return Err(StoreError::Malformed {
                path: self.root.clone(),
                reason: format!("invalid datastore key {key}"),
            });
        }
        let (last, dirs) = parts.split_last().expect("not empty");
        let mut path = self.root.clone();
        path.extend(dirs);
        Ok(path.join(format!("{last}{EXTENSION}")))
    }

    pub fn get(&self, key: &str) -> StoreResult<Option<Vec<u8>>> {
        let path = self.path_of(key)?;
        read_optional(&path).map_err(io_at(&path))
    }

    pub fn has(&self, key: &str) -> StoreResult<bool> {
        Ok(self.path_of(key)?.is_file())
    }

    pub fn put(&self, key: &str, value: &[u8]) -> StoreResult<()> {
        let path = self.path_of(key)?;
        AtomicWrite {
            path: &path,
            temp: None,
            mode: None,
            durable: true,
        }
        .write(value)
        .map_err(io_at(&path))
    }
}
