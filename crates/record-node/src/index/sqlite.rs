//! Opening a derived SQLite index: WAL with `synchronous = NORMAL`, since a
//! lost last transaction is repaired by the next open's replay; a stored
//! schema version other than the current one drops the tables first; a file
//! that does not open is removed and recreated, unless it is merely locked,
//! which means a live writer and is never destroyed.

use std::path::Path;

use rusqlite::{Connection, ErrorCode, OptionalExtension};

pub(crate) struct Schema<'a> {
    pub version: &'a str,
    pub sql: &'a str,
    /// Dropped, in order, when the stored version differs.
    pub tables: &'a [&'a str],
    pub cache_kib: i64,
}

fn is_busy(error: &rusqlite::Error) -> bool {
    matches!(error, rusqlite::Error::SqliteFailure(failure, _)
        if matches!(failure.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

fn open_once(path: &Path, schema: &Schema) -> rusqlite::Result<Connection> {
    let connection = Connection::open(path)?;
    connection.pragma_update(None, "journal_mode", "WAL")?;
    connection.pragma_update(None, "synchronous", "NORMAL")?;
    connection.pragma_update(None, "cache_size", -schema.cache_kib)?;
    connection.pragma_update(None, "temp_store", "MEMORY")?;
    let stored: Option<String> = connection
        .query_row("SELECT value FROM meta WHERE key = 'schema_version'", [], |row| {
            row.get(0)
        })
        .optional()
        .unwrap_or(None);
    if stored.as_deref() != Some(schema.version) {
        for table in schema.tables {
            connection.execute_batch(&format!("DROP TABLE IF EXISTS {table}"))?;
        }
    }
    connection.execute_batch(schema.sql)?;
    connection.execute(
        "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        [schema.version],
    )?;
    Ok(connection)
}

pub(crate) fn open(path: &Path, schema: &Schema) -> rusqlite::Result<Connection> {
    match open_once(path, schema) {
        Ok(connection) => Ok(connection),
        Err(error) if is_busy(&error) => Err(error),
        Err(_) => {
            for suffix in ["", "-wal", "-shm"] {
                let mut file = path.as_os_str().to_owned();
                file.push(suffix);
                let _ = std::fs::remove_file(file);
            }
            open_once(path, schema)
        }
    }
}

/// Runs `change` in one transaction, rolled back if it fails.
pub(crate) fn transaction<T>(
    connection: &Connection,
    change: impl FnOnce(&Connection) -> rusqlite::Result<T>,
) -> rusqlite::Result<T> {
    connection.execute_batch("BEGIN")?;
    match change(connection) {
        Ok(value) => {
            connection.execute_batch("COMMIT")?;
            Ok(value)
        }
        Err(error) => {
            let _ = connection.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}
