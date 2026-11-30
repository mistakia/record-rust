//! The query index (§4.7) in `query-index.sqlite`: each library's current
//! state projected into record-node's tables, a per-library projection
//! marker (`library_heads`: the oplog heads the rows cover and the keys
//! whose content payload was missing then), and the verified entry-block
//! cache an open reads a library's oplog from in one scan.
//!
//! The projector never re-sorts entries: it writes whatever the oplog holds
//! as current. Rows and marker commit in one transaction, so a crash leaves
//! the index either current or behind its marker's heads, never claiming
//! heads whose rows are missing. At open, [`QueryIndex::catch_up`] replays
//! only the entries past the marker's heads.
//!
//! The index is derived and never touches record-node's `index.sqlite`.

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use ipld_core::ipld::Ipld;
use record_core::access_control::{LibraryType, ResolvedAcChain};
use record_core::operation::Operation;
use record_core::oplog::{MergeResult, Oplog, VerifiedEntry};
use record_core::records::{decode_payload, is_label_state_key, label_pair_of, validate_track_content};
use record_core::value::{as_list, as_map, as_number, as_str};
use rusqlite::{params, Connection, OptionalExtension};

use super::sqlite::{self, transaction, Schema};
use crate::store::library::walk_entry_blocks;
use crate::store::{Blockstore, StoreResult};

pub const QUERY_INDEX_FILE: &str = "query-index.sqlite";

/// Bump with any change to what `Oplog::verify_entry` accepts, so the next
/// open re-verifies every cached entry instead of restoring it.
pub const VERIFICATION_RULES_VERSION: i64 = 1;

const SCHEMA: Schema = Schema {
    version: "1",
    sql: include_str!("query_schema.sql"),
    // Dependents first. The entry-block cache drops too: it is this
    // implementation's own, so a schema change re-verifies it.
    tables: &[
        "track_search",
        "track_search_keys",
        "entries",
        "tracks",
        "tags",
        "resolvers",
        "about",
        "listens",
        "library_heads",
        "library_totals",
        "entry_blocks",
        "entry_blocks_verified",
        "meta",
    ],
    cache_kib: 128 * 1024,
};

/// The persisted projection marker of one library.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProjectionMarker {
    pub heads: Vec<String>,
    pub pending: Vec<String>,
}

/// How an open brought a library's rows up to its oplog.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CatchUpMode {
    /// The marker named the oplog's heads: only pending keys re-projected.
    Current,
    /// The marker's heads are in the oplog: the entries past them replayed.
    Incremental,
    /// No usable marker, or a change that can move keys no new entry names
    /// (a revocation): the library's rows were rebuilt.
    Full,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CatchUp {
    pub mode: CatchUpMode,
    /// Entries replayed into the rows.
    pub entries_replayed: usize,
}

/// Where an open read a library's oplog from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OplogSource {
    /// The cache, last written at the persisted heads under the current
    /// rules: restored without verifying each entry again.
    TrustedCache,
    /// The cache reproduced the heads and verified in full.
    VerifiedCache,
    /// Walked from the blockstore, verified, and recached.
    Walk,
}

/// A projected track row.
#[derive(Clone, Debug, PartialEq)]
pub struct TrackRow {
    pub library_address: String,
    pub track_id: String,
    pub entry_hash: String,
    pub content_cid: String,
    pub audio_cid: Option<String>,
    pub audio_size_bytes: Option<i64>,
    pub title: Option<String>,
    pub artist: Option<String>,
    pub added_at_ms: i64,
}

/// A library's cached entry blocks in rowid order, and the heads last
/// recorded as verified under the current rules version.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CachedEntryBlocks {
    pub blocks: Vec<Vec<u8>>,
    pub verified_heads: Option<Vec<String>>,
}

/// A library's summary counts, kept by triggers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LibraryTotals {
    pub track_count: i64,
    pub audio_size_bytes: i64,
    pub put_count: i64,
}

pub struct QueryIndex {
    connection: Connection,
}

type Content = Option<Ipld>;

/// A PUT's validated content payload, or `None` when the block is not stored
/// or does not validate.
fn load_content(blocks: &Blockstore, entry: Option<&VerifiedEntry>) -> Content {
    let Some(Operation::Track { envelope, .. }) = entry.map(|entry| &entry.operation) else {
        return None;
    };
    let bytes = blocks.get(&envelope.content).ok().flatten()?;
    let content = decode_payload(&bytes).ok()?;
    validate_track_content(&content).ok()?;
    Some(content)
}

fn field<'a>(value: Option<&'a Ipld>, name: &str) -> Option<&'a Ipld> {
    value.and_then(as_map).and_then(|map| map.get(name))
}

fn text(value: Option<&Ipld>) -> Option<String> {
    value.and_then(as_str).map(str::to_owned)
}

fn number(value: Option<&Ipld>) -> Option<f64> {
    value.and_then(as_number).filter(|number| number.is_finite())
}

fn strings(value: Option<&Ipld>) -> Vec<String> {
    value
        .and_then(as_list)
        .map(|items| items.iter().filter_map(as_str).map(str::to_owned).collect())
        .unwrap_or_default()
}

fn json(items: &[String]) -> String {
    serde_json::to_string(items).expect("strings serialise")
}

/// The canonical marker encoding of heads: sorted, compact JSON.
fn heads_json<'a>(heads: impl IntoIterator<Item = &'a String>) -> String {
    let mut heads: Vec<String> = heads.into_iter().cloned().collect();
    heads.sort();
    json(&heads)
}

/// First sight of a track in this library: the earliest envelope timestamp
/// over every known PUT for the key, so a correction does not move it and a
/// replay reproduces it.
fn added_at(oplog: &Oplog, key: &str) -> i64 {
    oplog
        .entries_for_key(key)
        .filter_map(|entry| match &entry.operation {
            Operation::Track { envelope, .. } => Some(envelope.timestamp as i64),
            _ => None,
        })
        .min()
        .unwrap_or(i64::MAX)
}

/// Every entry reachable from `heads` through next and refs, heads included.
fn covered_by(oplog: &Oplog, heads: &[String]) -> HashSet<String> {
    let mut covered = HashSet::new();
    let mut stack: Vec<String> = heads.to_vec();
    while let Some(hash) = stack.pop() {
        if !covered.insert(hash.clone()) {
            continue;
        }
        if let Some(entry) = oplog.entry(&hash) {
            stack.extend(entry.hashed.entry.next.iter().cloned());
            stack.extend(entry.hashed.entry.refs.iter().cloned());
        }
    }
    covered
}

impl QueryIndex {
    pub fn open(index_dir: &Path) -> StoreResult<Self> {
        Ok(Self {
            connection: sqlite::open(&index_dir.join(QUERY_INDEX_FILE), &SCHEMA)?,
        })
    }

    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub fn marker(&self, library: &str) -> StoreResult<Option<ProjectionMarker>> {
        let row: Option<(String, String)> = self
            .connection
            .query_row(
                "SELECT heads, pending FROM library_heads WHERE library_address = ?1",
                [library],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        Ok(row.map(|(heads, pending)| ProjectionMarker {
            heads: serde_json::from_str(&heads).unwrap_or_default(),
            pending: serde_json::from_str(&pending).unwrap_or_default(),
        }))
    }

    /// Bring a library's rows up to its oplog at open: nothing beyond the
    /// pending keys when the marker names the oplog's heads, the entries past
    /// the marker when its heads are all in the oplog and none of them is an
    /// access record, and a full replay otherwise.
    pub fn catch_up(&self, blocks: &Blockstore, oplog: &Oplog) -> StoreResult<CatchUp> {
        let library = oplog.chain().address();
        let heads: Vec<String> = oplog.heads().iter().cloned().collect();
        let full = |index: &Self| -> StoreResult<CatchUp> {
            index.project_library(blocks, oplog)?;
            Ok(CatchUp {
                mode: CatchUpMode::Full,
                entries_replayed: oplog.len(),
            })
        };
        let Some(marker) = self.marker(library)? else {
            return full(self);
        };
        if marker.heads == heads {
            self.project_keys(blocks, oplog, marker.pending.iter().cloned())?;
            return Ok(CatchUp {
                mode: CatchUpMode::Current,
                entries_replayed: 0,
            });
        }
        if !marker.heads.iter().all(|head| oplog.contains(head)) {
            return full(self);
        }
        let covered = covered_by(oplog, &marker.heads);
        let past: Vec<&VerifiedEntry> = oplog
            .entries()
            .filter(|entry| !covered.contains(entry.hash()))
            .collect();
        if past
            .iter()
            .any(|entry| matches!(entry.operation, Operation::Access { .. }))
        {
            return full(self);
        }
        self.project_entries(blocks, oplog, &past, marker.pending)?;
        Ok(CatchUp {
            mode: CatchUpMode::Incremental,
            entries_replayed: past.len(),
        })
    }

    /// After an append or a merge: the new entries, and any other keys whose
    /// current state moved, such as those an inert entry held.
    pub fn project_entries(
        &self,
        blocks: &Blockstore,
        oplog: &Oplog,
        entries: &[&VerifiedEntry],
        keys: impl IntoIterator<Item = String>,
    ) -> StoreResult<()> {
        match oplog.chain().library_type() {
            LibraryType::Listens => self.write_listens(oplog, entries.iter().copied()),
            LibraryType::Identity => self.write_marker_only(oplog),
            _ => {
                let mut touched: BTreeSet<String> = keys.into_iter().collect();
                for entry in entries {
                    touched.extend(entry.state_keys.iter().cloned());
                }
                self.write_keys(blocks, oplog, touched)
            }
        }
    }

    /// Re-project keys from the oplog's current state, such as once their
    /// content payload reaches the store.
    pub fn project_keys(
        &self,
        blocks: &Blockstore,
        oplog: &Oplog,
        keys: impl IntoIterator<Item = String>,
    ) -> StoreResult<()> {
        match oplog.chain().library_type() {
            LibraryType::Recordstore | LibraryType::Labels => {
                self.write_keys(blocks, oplog, keys.into_iter().collect())
            }
            _ => Ok(()),
        }
    }

    /// Drop a library's rows and project every key and listen again.
    pub fn project_library(&self, blocks: &Blockstore, oplog: &Oplog) -> StoreResult<()> {
        self.remove_library(oplog.chain().address())?;
        match oplog.chain().library_type() {
            LibraryType::Listens => self.write_listens(oplog, oplog.entries()),
            LibraryType::Identity => self.write_marker_only(oplog),
            _ => self.write_keys(blocks, oplog, oplog.state_keys().cloned().collect()),
        }
    }

    /// Drop every row and the marker of a library, for unlink or a rebuild.
    pub fn remove_library(&self, library: &str) -> StoreResult<()> {
        transaction(&self.connection, |connection| {
            for table in [
                "tracks",
                "resolvers",
                "about",
                "tags",
                "entries",
                "listens",
                "library_totals",
                "library_heads",
            ] {
                connection.execute(&format!("DELETE FROM {table} WHERE library_address = ?1"), [library])?;
            }
            Ok(())
        })?;
        Ok(())
    }

    fn write_marker_only(&self, oplog: &Oplog) -> StoreResult<()> {
        transaction(&self.connection, |connection| {
            upsert_marker(connection, oplog, "[]")?;
            Ok(())
        })?;
        Ok(())
    }

    fn write_listens<'a>(
        &self,
        oplog: &Oplog,
        entries: impl IntoIterator<Item = &'a VerifiedEntry>,
    ) -> StoreResult<()> {
        let library = oplog.chain().address();
        transaction(&self.connection, |connection| {
            // A listen already projected is ignored; listens sharing a
            // clientListenId keep the row of the lowest entry multihash (§2.7).
            let mut insert = connection.prepare_cached(
                "INSERT INTO listens (library_address, entry_hash, track_id, address, timestamp, client_listen_id, entry_multihash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT (library_address, entry_hash) DO NOTHING
                 ON CONFLICT (library_address, client_listen_id) WHERE client_listen_id IS NOT NULL DO UPDATE SET
                   entry_hash = excluded.entry_hash, track_id = excluded.track_id, address = excluded.address,
                   timestamp = excluded.timestamp, entry_multihash = excluded.entry_multihash
                   WHERE excluded.entry_multihash < listens.entry_multihash",
            )?;
            for entry in entries {
                if let Operation::Listen(listen) = &entry.operation {
                    insert.execute(params![
                        library,
                        entry.hash(),
                        listen.track_id,
                        listen.address,
                        listen.timestamp as i64,
                        listen.client_listen_id,
                        entry.hashed.multihash,
                    ])?;
                }
            }
            upsert_marker(connection, oplog, "[]")?;
            Ok(())
        })?;
        Ok(())
    }

    /// Replace every row each key projects to with the projection of its
    /// current entry, and rewrite the marker in the same transaction.
    fn write_keys(&self, blocks: &Blockstore, oplog: &Oplog, keys: BTreeSet<String>) -> StoreResult<()> {
        let library = oplog.chain().address();
        let mut pending: BTreeSet<String> = self
            .marker(library)?
            .map(|marker| marker.pending)
            .unwrap_or_default()
            .into_iter()
            .collect();
        let loaded: Vec<(String, Content)> = keys
            .iter()
            .filter(|key| !is_label_state_key(key))
            .map(|key| (key.clone(), load_content(blocks, oplog.current(key))))
            .collect();
        transaction(&self.connection, |connection| {
            for key in keys.iter().filter(|key| is_label_state_key(key)) {
                write_label(connection, oplog, key)?;
            }
            for (key, content) in &loaded {
                let entry = oplog.current(key);
                write_key(connection, oplog, key, entry, content.as_ref())?;
                pending.remove(key);
                if matches!(entry.map(|entry| &entry.operation), Some(Operation::Track { .. })) && content.is_none() {
                    pending.insert(key.clone());
                }
            }
            let pending: Vec<String> = pending.into_iter().collect();
            upsert_marker(connection, oplog, &json(&pending))?;
            Ok(())
        })?;
        Ok(())
    }

    pub fn cached_entry_blocks(&self, library: &str) -> StoreResult<CachedEntryBlocks> {
        let mut statement = self.connection.prepare_cached(
            "SELECT bytes FROM entry_blocks INDEXED BY entry_blocks_by_library WHERE library_address = ?1 ORDER BY rowid",
        )?;
        let blocks = statement
            .query_map([library], |row| row.get::<_, Vec<u8>>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let verified: Option<(String, i64)> = self
            .connection
            .query_row(
                "SELECT heads, rules_version FROM entry_blocks_verified WHERE library_address = ?1",
                [library],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()?;
        let heads = verified
            .filter(|(_, version)| *version == VERIFICATION_RULES_VERSION)
            .and_then(|(heads, _)| serde_json::from_str(&heads).ok());
        Ok(CachedEntryBlocks {
            blocks,
            verified_heads: heads,
        })
    }

    /// Cache blocks of entries already in the oplog, with the oplog's heads
    /// after they joined it. Only verified entries may be cached, or the
    /// record would vouch for entries that never verified.
    pub fn cache_entries<'a>(
        &self,
        library: &str,
        entries: impl IntoIterator<Item = &'a VerifiedEntry>,
        heads: &BTreeSet<String>,
        replace: bool,
    ) -> StoreResult<()> {
        transaction(&self.connection, |connection| {
            if replace {
                connection.execute("DELETE FROM entry_blocks WHERE library_address = ?1", [library])?;
            }
            let mut insert = connection.prepare_cached(
                "INSERT OR IGNORE INTO entry_blocks (library_address, entry_hash, bytes) VALUES (?1, ?2, ?3)",
            )?;
            for entry in entries {
                insert.execute(params![library, entry.hash(), entry.hashed.bytes])?;
            }
            record_verified(connection, library, heads)
        })?;
        Ok(())
    }

    /// A library's oplog at the persisted heads, from the entry-block cache
    /// when it reproduces them: restored without verification when the cache
    /// was last written at those heads under the current rules, verified in
    /// full otherwise. A cache that does not reproduce the heads is replaced
    /// by a walk of the blockstore.
    pub fn load_oplog(
        &self,
        blocks: &Blockstore,
        chain: ResolvedAcChain,
        heads: &[String],
    ) -> StoreResult<(Oplog, MergeResult, OplogSource)> {
        let library = chain.address().to_owned();
        let wanted: BTreeSet<String> = heads.iter().cloned().collect();
        let CachedEntryBlocks {
            blocks: cached,
            verified_heads,
        } = self.cached_entry_blocks(&library)?;
        let trusted = verified_heads.is_some_and(|verified| verified.into_iter().collect::<BTreeSet<_>>() == wanted);
        let mut oplog = Oplog::new(chain.clone());
        let result = if trusted {
            oplog.restore(&cached)
        } else {
            oplog.merge(&cached)
        };
        if result.rejected.is_empty() && *oplog.heads() == wanted {
            if trusted {
                return Ok((oplog, result, OplogSource::TrustedCache));
            }
            transaction(&self.connection, |connection| {
                record_verified(connection, &library, oplog.heads())
            })?;
            return Ok((oplog, result, OplogSource::VerifiedCache));
        }
        let walked = walk_entry_blocks(blocks, heads)?;
        let mut oplog = Oplog::new(chain);
        let result = oplog.merge(&walked);
        let entries: Vec<&VerifiedEntry> = oplog.entries().collect();
        self.cache_entries(&library, entries, oplog.heads(), true)?;
        Ok((oplog, result, OplogSource::Walk))
    }

    /// Track rows, of one library or all, ordered by library then track id.
    pub fn tracks(&self, library: Option<&str>) -> StoreResult<Vec<TrackRow>> {
        let mut statement = self.connection.prepare_cached(
            "SELECT library_address, track_id, entry_hash, content_cid, audio_cid, audio_size_bytes, title, artist, added_at_ms
             FROM tracks WHERE ?1 IS NULL OR library_address = ?1 ORDER BY library_address, track_id",
        )?;
        let rows = statement
            .query_map([library], |row| {
                Ok(TrackRow {
                    library_address: row.get(0)?,
                    track_id: row.get(1)?,
                    entry_hash: row.get(2)?,
                    content_cid: row.get(3)?,
                    audio_cid: row.get(4)?,
                    audio_size_bytes: row.get(5)?,
                    title: row.get(6)?,
                    artist: row.get(7)?,
                    added_at_ms: row.get(8)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The (track id, label) pairs a library applies, ordered.
    pub fn labels(&self, library: &str) -> StoreResult<Vec<(String, String)>> {
        let mut statement = self
            .connection
            .prepare_cached("SELECT track_id, tag FROM tags WHERE library_address = ?1 ORDER BY track_id, tag")?;
        let rows = statement
            .query_map([library], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// The current About name of a library.
    pub fn about_name(&self, library: &str) -> StoreResult<Option<String>> {
        Ok(self
            .connection
            .query_row("SELECT name FROM about WHERE library_address = ?1", [library], |row| {
                row.get(0)
            })
            .optional()?
            .flatten())
    }

    pub fn totals(&self, library: &str) -> StoreResult<LibraryTotals> {
        Ok(self
            .connection
            .query_row(
                "SELECT track_count, audio_size_bytes, put_count FROM library_totals WHERE library_address = ?1",
                [library],
                |row| {
                    Ok(LibraryTotals {
                        track_count: row.get(0)?,
                        audio_size_bytes: row.get(1)?,
                        put_count: row.get(2)?,
                    })
                },
            )
            .optional()?
            .unwrap_or_default())
    }

    /// Track ids whose title, artist, album or remixer contains the query,
    /// through the trigram index (three or more characters).
    pub fn search(&self, query: &str) -> StoreResult<Vec<(String, String)>> {
        let mut statement = self.connection.prepare_cached(
            "SELECT k.library_address, k.track_id FROM track_search s JOIN track_search_keys k ON k.id = s.rowid
             WHERE track_search MATCH ?1 ORDER BY k.library_address, k.track_id",
        )?;
        let phrase = format!("\"{}\"", query.replace('"', "\"\""));
        let rows = statement
            .query_map([phrase], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }
}

fn upsert_marker(connection: &Connection, oplog: &Oplog, pending: &str) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO library_heads (library_address, heads, pending) VALUES (?1, ?2, ?3)
         ON CONFLICT(library_address) DO UPDATE SET heads = excluded.heads, pending = excluded.pending",
        params![oplog.chain().address(), heads_json(oplog.heads()), pending],
    )?;
    Ok(())
}

fn record_verified(connection: &Connection, library: &str, heads: &BTreeSet<String>) -> rusqlite::Result<()> {
    connection.execute(
        "INSERT INTO entry_blocks_verified (library_address, heads, rules_version) VALUES (?1, ?2, ?3)
         ON CONFLICT(library_address) DO UPDATE SET heads = excluded.heads, rules_version = excluded.rules_version",
        params![library, heads_json(heads), VERIFICATION_RULES_VERSION],
    )?;
    Ok(())
}

/// One label pair's row (§2.5): present while the pair's current entry is a
/// label record setting it.
fn write_label(connection: &Connection, oplog: &Oplog, key: &str) -> rusqlite::Result<()> {
    let library = oplog.chain().address();
    let Some(pair) = label_pair_of(key) else {
        return Ok(());
    };
    connection.execute(
        "DELETE FROM tags WHERE library_address = ?1 AND track_id = ?2 AND tag = ?3",
        params![library, pair.0, pair.1],
    )?;
    if let Some(entry) = oplog.current(key) {
        if let Operation::Labels { record, .. } = &entry.operation {
            if record.applies(&pair) {
                connection.execute(
                    "INSERT INTO tags (library_address, track_id, tag, entry_hash) VALUES (?1, ?2, ?3, ?4)",
                    params![library, pair.0, pair.1, entry.hash()],
                )?;
            }
        }
    }
    Ok(())
}

fn write_key(
    connection: &Connection,
    oplog: &Oplog,
    key: &str,
    entry: Option<&VerifiedEntry>,
    content: Option<&Ipld>,
) -> rusqlite::Result<()> {
    let library = oplog.chain().address();
    connection.execute(
        "DELETE FROM tracks WHERE library_address = ?1 AND track_id = ?2",
        [library, key],
    )?;
    connection.execute(
        "DELETE FROM resolvers WHERE library_address = ?1 AND track_id = ?2",
        [library, key],
    )?;
    connection.execute(
        "DELETE FROM about WHERE library_address = ?1 AND about_id = ?2",
        [library, key],
    )?;
    // Deleted, not replaced, so the library_totals triggers see the old row go.
    connection.execute(
        "DELETE FROM entries WHERE library_address = ?1 AND key = ?2",
        [library, key],
    )?;
    let Some(entry) = entry else {
        return Ok(());
    };
    let clock = entry.hashed.entry.clock.time as i64;
    let insert_entry = |op: &str, kind: &str, timestamp: u64| {
        connection.execute(
            "INSERT INTO entries (library_address, key, entry_hash, op, type, clock_time, timestamp) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![library, key, entry.hash(), op, kind, clock, timestamp as i64],
        )
    };
    match &entry.operation {
        Operation::About { record, .. } => {
            insert_entry("PUT", "about", record.timestamp)?;
            connection.execute(
                "INSERT INTO about (library_address, about_id, entry_hash, name) VALUES (?1, ?2, ?3, ?4)",
                params![library, key, entry.hash(), record.name],
            )?;
        }
        Operation::TrackDel { timestamp, .. } => {
            insert_entry("DEL", "track", *timestamp)?;
        }
        Operation::Track { envelope, .. } => {
            insert_entry("PUT", &envelope.envelope_type, envelope.timestamp)?;
            write_track(connection, oplog, entry, &envelope.id, &envelope.content, content)?;
        }
        _ => {}
    }
    Ok(())
}

fn write_track(
    connection: &Connection,
    oplog: &Oplog,
    entry: &VerifiedEntry,
    track_id: &str,
    content_cid: &str,
    content: Option<&Ipld>,
) -> rusqlite::Result<()> {
    let library = oplog.chain().address();
    let tags = field(content, "tags");
    let audio = field(content, "audio");
    let artists = match field(tags, "artists") {
        Some(Ipld::String(artist)) => vec![artist.clone()],
        other => strings(other),
    };
    let lossless = match field(audio, "lossless") {
        Some(Ipld::Bool(lossless)) => Some(i64::from(*lossless)),
        _ => None,
    };
    connection.execute(
        "INSERT INTO tracks (
           library_address, track_id, entry_hash, content_cid, audio_cid, audio_size_bytes, title, artist,
           artists, album, album_artist, remixer, genre, bpm, duration_seconds, bitrate, codec, sample_rate,
           lossless, artwork, added_at_ms, listen_count
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21,
           (SELECT count(*) FROM listens WHERE track_id = ?2))",
        params![
            library,
            track_id,
            entry.hash(),
            content_cid,
            text(field(content, "hash")),
            number(field(content, "size")).map(|size| size as i64),
            text(field(tags, "title")),
            text(field(tags, "artist")),
            json(&artists),
            text(field(tags, "album")),
            text(field(tags, "albumartist")),
            text(field(tags, "remixer")),
            json(&strings(field(tags, "genre"))),
            number(field(tags, "bpm")),
            number(field(audio, "duration")),
            number(field(audio, "bitrate")),
            text(field(audio, "codec")),
            number(field(audio, "sampleRate")),
            lossless,
            json(&strings(field(content, "artwork"))),
            added_at(oplog, track_id),
        ],
    )?;
    let resolvers = field(content, "resolver").and_then(as_list).unwrap_or_default();
    let mut insert = connection.prepare_cached(
        "INSERT OR IGNORE INTO resolvers (
           library_address, track_id, extractor, id, fulltitle, thumbnail, artist, alt_title, upload_date,
           webpage_url, duration_seconds
         ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
    )?;
    for resolver in resolvers {
        let get = |name: &str| text(field(Some(resolver), name));
        insert.execute(params![
            library,
            track_id,
            get("extractor"),
            get("id"),
            get("fulltitle"),
            get("thumbnail"),
            get("artist"),
            get("alt_title"),
            get("upload_date"),
            get("webpage_url"),
            number(field(Some(resolver), "duration")),
        ])?;
    }
    Ok(())
}
