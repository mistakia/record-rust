//! The node's derived indexes, rusqlite with bundled FTS5, in `index_dir`:
//! the pin index (`pin-index.sqlite`) and the query index
//! (`query-index.sqlite`) with each library's heads marker and verified
//! entry-block cache. Both are rebuilt from the oplogs and blocks when
//! missing, of another schema version, or unreadable. They are this
//! implementation's own files: record-node's `index.sqlite` and
//! `pins.sqlite` beside them are never opened, and record-node rebuilds
//! those from `libraries.json` and the blocks when the Rust node wrote last.

mod dag;
pub mod pins;
pub mod query;
pub mod reads;
mod sqlite;

use std::path::Path;

pub use dag::{links_of, walk_blocks};
pub use pins::{entry_pins, PinIndex, PinPass, PinSet, PIN_INDEX_FILE};
pub use query::{
    CachedEntryBlocks, CatchUp, CatchUpMode, LibraryTotals, OplogSource, ProjectionMarker, QueryIndex, TrackRow,
    QUERY_INDEX_FILE,
};

use crate::store::StoreResult;

pub struct Indexes {
    pub pins: PinIndex,
    pub query: QueryIndex,
}

impl Indexes {
    pub fn open(index_dir: &Path) -> StoreResult<Self> {
        std::fs::create_dir_all(index_dir).map_err(crate::store::io_at(index_dir))?;
        Ok(Self {
            pins: PinIndex::open(index_dir)?,
            query: QueryIndex::open(index_dir)?,
        })
    }
}
