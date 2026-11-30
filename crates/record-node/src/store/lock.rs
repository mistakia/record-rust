//! The data-directory lock (§8.4.6): an SQLite exclusive-mode lock on
//! `<data_dir>/lock`, the same lock record-node takes, so a Rust node and a
//! TypeScript node refuse each other's directory. SQLite holds it with fcntl
//! on POSIX and LockFileEx on Windows, so the operating system drops it when
//! the process dies and a held lock always means a live process.

use std::path::Path;

use rusqlite::{Connection, ErrorCode};

use super::{io_at, StoreError, StoreResult};

pub const LOCK_FILE_NAME: &str = "lock";

pub struct DataDirLock {
    _connection: Connection,
}

impl DataDirLock {
    /// Take the lock, creating the directory first. A held lock is
    /// [`StoreError::Locked`].
    pub fn acquire(data_dir: &Path) -> StoreResult<Self> {
        std::fs::create_dir_all(data_dir).map_err(io_at(data_dir))?;
        let connection = Connection::open(data_dir.join(LOCK_FILE_NAME))?;
        let take = || -> rusqlite::Result<()> {
            connection.busy_timeout(std::time::Duration::ZERO)?;
            connection.pragma_update(None, "locking_mode", "EXCLUSIVE")?;
            // In exclusive mode the write lock this takes outlives the COMMIT.
            connection.execute_batch("BEGIN EXCLUSIVE; COMMIT;")
        };
        match take() {
            Ok(()) => Ok(Self {
                _connection: connection,
            }),
            Err(rusqlite::Error::SqliteFailure(error, _))
                if matches!(error.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked) =>
            {
                Err(StoreError::Locked(data_dir.to_owned()))
            }
            Err(error) => Err(error.into()),
        }
    }
}
