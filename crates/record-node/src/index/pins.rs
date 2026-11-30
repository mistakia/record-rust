//! Pin accounting (§4.6 item 6) in `pin-index.sqlite`: each block's count
//! of the pins covering it and each pinned root's kind, keyed on the
//! multihash so a block reached through CIDs of different versions or codecs
//! counts once, and each library's pin set (`library_pins`), so an open takes
//! a clean recorded set back and pins only the entries it does not cover.
//! A set is clean only while no change to it is in flight and a full pass has
//! filled it: `begin` marks it dirty before a change, `settle` clean after.
//!
//! The index is derived from the oplogs and blocks, as record-node's
//! `pins.sqlite` is, and never touches that file.

use std::collections::BTreeMap;
use std::path::Path;

use ipld_core::ipld::Ipld;
use record_core::identity_record::{IdentityOperation, IdentityRecord};
use record_core::operation::Operation;
use record_core::oplog::{Oplog, VerifiedEntry};
use record_core::records::{decode_payload, validate_track_content};
use record_core::value::{as_list, as_map, as_str, str_field};
use record_core::Cid;
use rusqlite::{params, Connection, OptionalExtension};

use super::dag::walk_blocks;
use super::sqlite::{self, transaction, Schema};
use crate::store::blockstore::parse_cid;
use crate::store::{Blockstore, StoreError, StoreResult};

pub const PIN_INDEX_FILE: &str = "pin-index.sqlite";

const SCHEMA: Schema = Schema {
    version: "1",
    sql: "
      CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS block_pins (multihash BLOB PRIMARY KEY, refs INTEGER NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS root_pins (multihash BLOB PRIMARY KEY, recursive INTEGER NOT NULL) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS library_pin_sets (id INTEGER PRIMARY KEY, library TEXT NOT NULL UNIQUE, clean INTEGER NOT NULL);
      CREATE TABLE IF NOT EXISTS library_pins (set_id INTEGER NOT NULL, cid TEXT NOT NULL, recursive INTEGER NOT NULL, PRIMARY KEY (set_id, cid)) WITHOUT ROWID;
      CREATE TABLE IF NOT EXISTS fetched_blocks (cid TEXT PRIMARY KEY, size INTEGER NOT NULL, used INTEGER NOT NULL) WITHOUT ROWID;
    ",
    tables: &["meta", "block_pins", "root_pins", "library_pin_sets", "library_pins", "fetched_blocks"],
    cache_kib: 32 * 1024,
};

/// A library's pins: CID to whether the pin is recursive.
pub type PinSet = BTreeMap<String, bool>;

/// What one library's pin pass did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PinPass {
    /// Whether a clean recorded set was taken back.
    pub from_record: bool,
    /// Entries whose pins were made in this pass.
    pub entries_pinned: usize,
    /// Pins added to the set.
    pub pins_added: usize,
}

pub struct PinIndex {
    connection: Connection,
}

fn is_unavailable(error: &StoreError) -> bool {
    matches!(error, StoreError::Block { reason, .. } if reason.starts_with("content_unavailable"))
}

impl PinIndex {
    pub fn open(index_dir: &Path) -> StoreResult<Self> {
        Ok(Self {
            connection: sqlite::open(&index_dir.join(PIN_INDEX_FILE), &SCHEMA)?,
        })
    }

    fn root_kind(&self, cid: &Cid) -> StoreResult<Option<bool>> {
        Ok(self
            .connection
            .query_row(
                "SELECT recursive FROM root_pins WHERE multihash = ?1",
                [cid.hash().to_bytes()],
                |row| row.get::<_, i64>(0),
            )
            .optional()?
            .map(|recursive| recursive == 1))
    }

    /// Idempotent, and a recursive pin supersedes a direct one. A block the
    /// pin covers that is not stored is `content_unavailable`.
    pub fn pin(&self, blocks: &Blockstore, cid: &str, recursive: bool) -> StoreResult<()> {
        let cid = parse_cid(cid)?;
        let kind = self.root_kind(&cid)?;
        if kind == Some(true) || (kind == Some(false) && !recursive) {
            return Ok(());
        }
        let covered = walk_blocks(blocks, &cid, recursive)?;
        // A direct pin already counts the root itself.
        let counted = if kind == Some(false) {
            &covered[1..]
        } else {
            &covered[..]
        };
        transaction(&self.connection, |connection| {
            let mut reference = connection.prepare_cached(
                "INSERT INTO block_pins (multihash, refs) VALUES (?1, 1)
                 ON CONFLICT(multihash) DO UPDATE SET refs = refs + 1",
            )?;
            for block in counted {
                reference.execute([block.hash().to_bytes()])?;
            }
            connection.execute(
                "INSERT OR REPLACE INTO root_pins (multihash, recursive) VALUES (?1, ?2)",
                params![cid.hash().to_bytes(), i64::from(recursive)],
            )?;
            Ok(())
        })?;
        Ok(())
    }

    /// Removes the pin made on this CID, not one on an ancestor.
    pub fn unpin(&self, blocks: &Blockstore, cid: &str) -> StoreResult<()> {
        let cid = parse_cid(cid)?;
        let Some(recursive) = self.root_kind(&cid)? else {
            return Ok(());
        };
        let covered = walk_blocks(blocks, &cid, recursive)?;
        transaction(&self.connection, |connection| {
            connection.execute("DELETE FROM root_pins WHERE multihash = ?1", [cid.hash().to_bytes()])?;
            for block in &covered {
                let key = block.hash().to_bytes();
                connection.execute("UPDATE block_pins SET refs = refs - 1 WHERE multihash = ?1", [&key])?;
                connection.execute("DELETE FROM block_pins WHERE multihash = ?1 AND refs <= 0", [&key])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// True for a pinned CID and for any block under a recursive pin.
    pub fn is_pinned(&self, cid: &str) -> StoreResult<bool> {
        let cid = parse_cid(cid)?;
        Ok(self
            .connection
            .query_row(
                "SELECT 1 FROM block_pins WHERE multihash = ?1",
                [cid.hash().to_bytes()],
                |_| Ok(()),
            )
            .optional()?
            .is_some())
    }

    /// Deletes the block unless a pin covers it; true when it was deleted.
    pub fn evict(&self, blocks: &Blockstore, cid: &str) -> StoreResult<bool> {
        if self.is_pinned(cid)? {
            return Ok(false);
        }
        blocks.delete_cid(&parse_cid(cid)?)
    }

    /// The blocks requests fetched that no pin asked for, as the on-demand
    /// cache last recorded them: CID, size and last use, least recent first.
    pub fn fetched_blocks(&self) -> StoreResult<Vec<(String, u64, i64)>> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT cid, size, used FROM fetched_blocks ORDER BY used")?;
        let rows = statement
            .query_map([], |row| Ok((row.get(0)?, row.get::<_, i64>(1)? as u64, row.get(2)?)))?
            .collect::<rusqlite::Result<_>>()?;
        Ok(rows)
    }

    /// Record fetched blocks' sizes and last uses, and drop those evicted.
    pub fn record_fetched(&self, used: &[(String, u64, i64)], evicted: &[String]) -> StoreResult<()> {
        if used.is_empty() && evicted.is_empty() {
            return Ok(());
        }
        transaction(&self.connection, |connection| {
            let mut upsert = connection.prepare_cached(
                "INSERT INTO fetched_blocks (cid, size, used) VALUES (?1, ?2, ?3)
                 ON CONFLICT(cid) DO UPDATE SET size = excluded.size, used = excluded.used",
            )?;
            for (cid, size, last) in used {
                upsert.execute(params![cid, *size as i64, last])?;
            }
            let mut delete = connection.prepare_cached("DELETE FROM fetched_blocks WHERE cid = ?1")?;
            for cid in evicted {
                delete.execute([cid])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// The number of blocks with at least one pin.
    pub fn pinned_block_count(&self) -> StoreResult<u64> {
        Ok(self
            .connection
            .query_row("SELECT count(*) FROM block_pins", [], |row| row.get(0))?)
    }

    fn set_id(&self, library: &str) -> rusqlite::Result<i64> {
        self.connection.execute(
            "INSERT INTO library_pin_sets (library, clean) VALUES (?1, 0) ON CONFLICT(library) DO NOTHING",
            [library],
        )?;
        self.connection
            .query_row("SELECT id FROM library_pin_sets WHERE library = ?1", [library], |row| {
                row.get(0)
            })
    }

    /// The recorded set, or `None` unless it is clean.
    pub fn load_set(&self, library: &str) -> StoreResult<Option<PinSet>> {
        let row: Option<(i64, i64)> = self
            .connection
            .query_row(
                "SELECT id, clean FROM library_pin_sets WHERE library = ?1",
                [library],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let Some((id, 1)) = row else {
            return Ok(None);
        };
        let mut statement = self
            .connection
            .prepare_cached("SELECT cid, recursive FROM library_pins WHERE set_id = ?1")?;
        let pins = statement
            .query_map([id], |row| Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)? == 1)))?
            .collect::<rusqlite::Result<PinSet>>()?;
        Ok(Some(pins))
    }

    /// Marks the set dirty before a change writes.
    pub fn begin(&self, library: &str) -> StoreResult<()> {
        self.connection
            .execute("UPDATE library_pin_sets SET clean = 0 WHERE library = ?1", [library])?;
        Ok(())
    }

    pub fn record(&self, library: &str, pins: &[(String, bool)]) -> StoreResult<()> {
        if pins.is_empty() {
            return Ok(());
        }
        transaction(&self.connection, |connection| {
            let id = self.set_id(library)?;
            let mut upsert = connection.prepare_cached(
                "INSERT INTO library_pins (set_id, cid, recursive) VALUES (?1, ?2, ?3)
                 ON CONFLICT(set_id, cid) DO UPDATE SET recursive = excluded.recursive",
            )?;
            for (cid, recursive) in pins {
                upsert.execute(params![id, cid, i64::from(*recursive)])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    /// Marks the set clean after a change or a full pass.
    pub fn settle(&self, library: &str) -> StoreResult<()> {
        transaction(&self.connection, |connection| {
            self.set_id(library)?;
            connection.execute("UPDATE library_pin_sets SET clean = 1 WHERE library = ?1", [library])?;
            Ok(())
        })?;
        Ok(())
    }

    /// Drops the set, for a full pass to refill, or for good at unlink.
    pub fn clear(&self, library: &str) -> StoreResult<()> {
        transaction(&self.connection, |connection| {
            connection.execute(
                "DELETE FROM library_pins WHERE set_id = (SELECT id FROM library_pin_sets WHERE library = ?1)",
                [library],
            )?;
            connection.execute("DELETE FROM library_pin_sets WHERE library = ?1", [library])?;
            Ok(())
        })?;
        Ok(())
    }

    /// Pin each CID the store holds into `set`, returning the pins added. A
    /// CID whose blocks are not all local yet is left out, so the set holds
    /// only real pins.
    pub fn pin_into(
        &self,
        blocks: &Blockstore,
        set: &mut PinSet,
        items: impl IntoIterator<Item = (String, bool)>,
    ) -> StoreResult<Vec<(String, bool)>> {
        let mut added = Vec::new();
        for (cid, recursive) in items {
            if set.get(&cid).is_some_and(|held| *held || *held == recursive) {
                continue;
            }
            match self.pin(blocks, &cid, recursive) {
                Ok(()) => {
                    set.insert(cid.clone(), recursive);
                    added.push((cid, recursive));
                }
                Err(error) if is_unavailable(&error) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(added)
    }

    /// A library's pin pass at open: its chain objects, then every entry a
    /// clean recorded set does not cover (an entry whose block, or whose
    /// content payload, it lacks), or every entry when the set is not clean.
    /// `keeps_blobs` decides an entry's item 6 under the library's policy.
    pub fn pin_library(
        &self,
        blocks: &Blockstore,
        oplog: &Oplog,
        keeps_blobs: impl Fn(&VerifiedEntry) -> bool,
    ) -> StoreResult<(PinSet, PinPass)> {
        let library = oplog.chain().address();
        let recorded = self.load_set(library)?;
        let mut pass = PinPass {
            from_record: recorded.is_some(),
            ..PinPass::default()
        };
        if recorded.is_none() {
            self.clear(library)?;
        }
        let mut set = recorded.clone().unwrap_or_default();
        self.begin(library)?;
        let cids = oplog.chain().cids();
        let chain_items = [&cids.manifest, &cids.wrapper, &cids.write_list].map(|cid| (cid.clone(), false));
        let mut added = self.pin_into(blocks, &mut set, chain_items)?;
        for entry in oplog.entries() {
            let covered = recorded.as_ref().is_some_and(|recorded| {
                recorded.contains_key(entry.hash())
                    && put_content(entry).is_none_or(|content| recorded.contains_key(content))
            });
            if covered {
                continue;
            }
            let items = entry_pins(blocks, entry, &keeps_blobs);
            added.extend(self.pin_into(blocks, &mut set, items)?);
            pass.entries_pinned += 1;
        }
        pass.pins_added = added.len();
        self.record(library, &added)?;
        self.settle(library)?;
        Ok((set, pass))
    }
}

fn put_content(entry: &VerifiedEntry) -> Option<&str> {
    match &entry.operation {
        Operation::Track { envelope, .. } => Some(&envelope.content),
        _ => None,
    }
}

/// The blobs a track keeps (§4.6 item 6): its audio and artwork.
pub fn track_blobs(content: &Ipld) -> Vec<String> {
    let Some(map) = as_map(content) else {
        return Vec::new();
    };
    let artwork = map.get("artwork").and_then(as_list).unwrap_or_default();
    str_field(map, "hash")
        .into_iter()
        .chain(artwork.iter().filter_map(as_str))
        .map(str::to_owned)
        .collect()
}

/// An entry's pins: its own block and a PUT's content payload directly, and
/// the item 6 blobs recursively when kept and the payload is stored. A
/// payload not stored yet contributes no blob pins; they follow once it
/// arrives and the entry is pinned again.
pub fn entry_pins(
    blocks: &Blockstore,
    entry: &VerifiedEntry,
    keeps_blobs: impl Fn(&VerifiedEntry) -> bool,
) -> Vec<(String, bool)> {
    let mut pins = vec![(entry.hash().to_owned(), false)];
    let blobs: Vec<String> = match &entry.operation {
        Operation::Track { envelope, .. } => {
            pins.push((envelope.content.clone(), false));
            blocks
                .get(&envelope.content)
                .ok()
                .flatten()
                .and_then(|bytes| decode_payload(&bytes).ok())
                .filter(|content| validate_track_content(content).is_ok())
                .map(|content| track_blobs(&content))
                .unwrap_or_default()
        }
        Operation::Identity(IdentityOperation::Put {
            record: IdentityRecord::Profile(profile),
            ..
        }) => profile.avatar.iter().cloned().collect(),
        _ => Vec::new(),
    };
    if !blobs.is_empty() && keeps_blobs(entry) {
        pins.extend(blobs.into_iter().map(|cid| (cid, true)));
    }
    pins
}
