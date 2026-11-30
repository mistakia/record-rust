//! Blocks in blockstore-fs's layout: one file per block named by the
//! multihash alone, base32upper with its multibase prefix `B`, plus `.data`,
//! in a directory named by the name's last two characters (NextToLast). A
//! block reached through CIDs of different versions or codecs is one file.

use std::fs;
use std::path::{Path, PathBuf};

use data_encoding::BASE32_NOPAD;
use record_core::Cid;
use sha2::{Digest as _, Sha256};
use sha3::Sha3_512;

use super::fs::{read_optional, AtomicWrite};
use super::{io_at, StoreError, StoreResult};

const EXTENSION: &str = ".data";
const SHARD_LENGTH: usize = 2;
const SHA2_256: u64 = 0x12;
const SHA3_512: u64 = 0x14;

/// Any CID string a record carries: base58btc with `z`, or a CIDv0 (§5.5.1
/// readers accept any valid CID).
pub fn parse_cid(text: &str) -> StoreResult<Cid> {
    Cid::try_from(text).map_err(|error| StoreError::Block {
        cid: text.to_owned(),
        reason: format!("not a CID: {error}"),
    })
}

/// Whether the bytes hash to the multihash, for the two hash functions the
/// protocol uses: sha3-512 for protocol objects (§2.1) and sha2-256 for the
/// unixfs import profile (§5.5.1). Any other function is refused.
pub fn verify_digest(cid: &Cid, bytes: &[u8]) -> StoreResult<()> {
    let hash = cid.hash();
    let reject = |reason: String| StoreError::Block {
        cid: cid.to_string(),
        reason,
    };
    let digest: Vec<u8> = match hash.code() {
        SHA2_256 => Sha256::digest(bytes).to_vec(),
        SHA3_512 => Sha3_512::digest(bytes).to_vec(),
        code => return Err(reject(format!("unsupported multihash 0x{code:x}"))),
    };
    if digest != hash.digest() {
        return Err(reject("bytes do not hash to the CID".to_owned()));
    }
    Ok(())
}

pub struct Blockstore {
    root: PathBuf,
}

impl Blockstore {
    pub fn open(root: PathBuf) -> StoreResult<Self> {
        fs::create_dir_all(&root).map_err(io_at(&root))?;
        Ok(Self { root })
    }

    /// The file a block lives in.
    pub fn path_of(&self, cid: &Cid) -> PathBuf {
        let name = format!("B{}", BASE32_NOPAD.encode(&cid.hash().to_bytes()));
        let shard = &name[name.len() - SHARD_LENGTH..];
        self.root.join(shard).join(format!("{name}{EXTENSION}"))
    }

    pub fn get_cid(&self, cid: &Cid) -> StoreResult<Option<Vec<u8>>> {
        let path = self.path_of(cid);
        read_optional(&path).map_err(io_at(&path))
    }

    pub fn get(&self, cid: &str) -> StoreResult<Option<Vec<u8>>> {
        self.get_cid(&parse_cid(cid)?)
    }

    pub fn has_cid(&self, cid: &Cid) -> bool {
        self.path_of(cid).is_file()
    }

    pub fn has(&self, cid: &str) -> StoreResult<bool> {
        Ok(self.has_cid(&parse_cid(cid)?))
    }

    /// Store a block after checking its bytes hash to the CID. A block
    /// already stored is left as it is.
    pub fn put_cid(&self, cid: &Cid, bytes: &[u8]) -> StoreResult<()> {
        verify_digest(cid, bytes)?;
        let path = self.path_of(cid);
        if path.is_file() {
            return Ok(());
        }
        AtomicWrite {
            path: &path,
            temp: None,
            mode: None,
            durable: false,
        }
        .write(bytes)
        .map_err(io_at(&path))
    }

    pub fn put(&self, cid: &str, bytes: &[u8]) -> StoreResult<()> {
        self.put_cid(&parse_cid(cid)?, bytes)
    }

    /// Delete a block; true when one was stored.
    pub fn delete_cid(&self, cid: &Cid) -> StoreResult<bool> {
        let path = self.path_of(cid);
        match fs::remove_file(&path) {
            Ok(()) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(io_at(&path)(error)),
        }
    }

    /// The raw multihash of every stored block, in no particular order.
    pub fn multihashes(&self) -> StoreResult<Vec<Vec<u8>>> {
        let mut found = Vec::new();
        for shard in read_dir(&self.root)? {
            if !shard.is_dir() {
                continue;
            }
            for file in read_dir(&shard)? {
                if let Some(multihash) = multihash_of_file(&file) {
                    found.push(multihash);
                }
            }
        }
        Ok(found)
    }

    /// Read a block by its raw multihash, as [`Blockstore::multihashes`]
    /// lists it.
    pub fn get_multihash(&self, multihash: &[u8]) -> StoreResult<Option<Vec<u8>>> {
        let name = format!("B{}", BASE32_NOPAD.encode(multihash));
        let path = self
            .root
            .join(&name[name.len() - SHARD_LENGTH..])
            .join(format!("{name}{EXTENSION}"));
        read_optional(&path).map_err(io_at(&path))
    }
}

fn read_dir(path: &Path) -> StoreResult<Vec<PathBuf>> {
    fs::read_dir(path)
        .and_then(|entries| entries.map(|entry| entry.map(|entry| entry.path())).collect())
        .map_err(io_at(path))
}

/// A block file's multihash; temporary files and strangers are skipped.
fn multihash_of_file(path: &Path) -> Option<Vec<u8>> {
    let name = path.file_name()?.to_str()?.strip_suffix(EXTENSION)?;
    BASE32_NOPAD.decode(name.strip_prefix('B')?.as_bytes()).ok()
}
