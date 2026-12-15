//! The SQLite index layer: schema, migrations, the connection wrapper, and the
//! write and query paths over the `events_index`, `session_messages`, and
//! `message_fts` tables.

mod migration;
mod migration_0002;
mod migration_0003;
mod migration_0004;
mod migration_0005;
mod migration_0006;
mod migration_0007;
mod migration_0008;
mod migration_0009;
mod migration_0010;
mod migration_0011;
mod migration_0012;
mod migration_0013;
mod migration_0014;
mod migration_0015;
mod migration_0016;
mod query;
mod rebuild;
mod runtime_state;
mod schema;
mod session_rows;
pub(crate) mod text;
mod write;

use std::fmt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use rusqlite::Connection;

use rsia_core::StorageError;
use rsia_protocol::Event;

pub use migration::{MIGRATIONS, Migration, Migration0001, Migrator, SCHEMA_VERSION};
pub use migration_0002::Migration0002;
pub use migration_0003::Migration0003;
pub use migration_0004::Migration0004;
pub use migration_0005::Migration0005;
pub use migration_0006::Migration0006;
pub use migration_0007::Migration0007;
pub use migration_0008::Migration0008;
pub use migration_0009::Migration0009;
pub use migration_0010::Migration0010;
pub use migration_0011::Migration0011;
pub use migration_0012::Migration0012;
pub use migration_0013::Migration0013;
pub use migration_0014::Migration0014;
pub use migration_0015::Migration0015;
pub use migration_0016::Migration0016;
pub use query::{IndexedEvent, IndexedMessage};
pub use runtime_state::{ConfigPublicationRow, PermissionPresetRow};
pub use schema::{V1_INDEXES, V1_TABLES};
pub use session_rows::StoredBinding;

use crate::{EventIndex, JsonlEventStore, LogLocation};

/// Flatten a `rusqlite` error so the failure stays `Clone + PartialEq`.
pub(crate) fn db_error(error: rusqlite::Error) -> StorageError {
    StorageError::Database {
        detail: error.to_string(),
    }
}

/// A handle to the SQLite index database, serialized behind a mutex so callers
/// can share one handle across threads without fighting over a connection.
pub struct SqliteIndex {
    conn: Mutex<Connection>,
    rebuilding: AtomicBool,
}

impl fmt::Debug for SqliteIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SqliteIndex")
    }
}

impl SqliteIndex {
    /// Open (or create) the database at `path`, configure the pragmas, and run
    /// any pending migrations. Parent directories are not created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, StorageError> {
        let conn = Connection::open(path).map_err(db_error)?;
        Self::from_connection(conn)
    }

    /// Open a fresh in-memory database with the same pragmas and migrations.
    pub fn open_in_memory() -> Result<Self, StorageError> {
        let conn = Connection::open_in_memory().map_err(db_error)?;
        Self::from_connection(conn)
    }

    /// The database's current schema version.
    pub fn schema_version(&self) -> Result<u32, StorageError> {
        let conn = self.lock();
        let raw_version = conn
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .map_err(db_error)?;
        u32::try_from(raw_version).map_err(|_| StorageError::Database {
            detail: "negative user_version".into(),
        })
    }

    /// Run `f` against the locked connection. The closure must not re-enter any
    /// `SqliteIndex` method, or it will deadlock on the same mutex.
    pub fn with_connection<T>(&self, f: impl FnOnce(&Connection) -> T) -> T {
        let conn = self.lock();
        f(&conn)
    }

    /// Rebuild `events_index`, `session_messages`, and `message_fts` from the
    /// logs under `store`, atomically, replacing the previous index on success.
    pub fn rebuild_indexes(&self, store: &JsonlEventStore) -> Result<(), StorageError> {
        self.rebuild_locked(store)
    }

    /// Whether a rebuild is in flight.
    pub fn is_rebuilding(&self) -> bool {
        self.rebuilding.load(Ordering::SeqCst)
    }

    /// Rebuild the index on a background thread.
    ///
    /// Returns `true` when this call started the rebuild. A rebuild that is
    /// already running makes the call a no-op returning `false`, and so does a
    /// thread that fails to spawn (the flag is reset so a later call retries).
    /// The rebuild holds the connection lock for its whole run, so writers wait
    /// for it even though it runs off the caller's thread.
    pub fn start_background_rebuild(self: &Arc<Self>, store: Arc<JsonlEventStore>) -> bool {
        if self.rebuilding.swap(true, Ordering::SeqCst) {
            return false;
        }
        let index = Arc::clone(self);
        let spawned = std::thread::Builder::new()
            .name("rsia-index-rebuild".into())
            .spawn(move || {
                if let Err(error) = index.rebuild_locked(&store) {
                    tracing::warn!(%error, "background index rebuild failed");
                }
            });
        match spawned {
            Ok(_thread) => true,
            Err(error) => {
                self.rebuilding.store(false, Ordering::SeqCst);
                tracing::warn!(%error, "index rebuild thread did not start");
                false
            }
        }
    }

    /// Run one rebuild under the connection lock, setting the flag once the
    /// lock is held and clearing it on every path, including a failed rebuild.
    fn rebuild_locked(&self, store: &JsonlEventStore) -> Result<(), StorageError> {
        let conn = self.lock();
        self.rebuilding.store(true, Ordering::SeqCst);
        let _clear = ClearRebuilding(&self.rebuilding);
        Migrator::new(&conn).rebuild_indexes(store)
    }

    /// Lock the underlying connection. Crate-visible for the write and query
    /// paths, which need a `&Connection` or a transaction over it.
    pub(crate) fn lock(&self) -> MutexGuard<'_, Connection> {
        self.conn
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn from_connection(conn: Connection) -> Result<Self, StorageError> {
        // Durability model: WAL plus `synchronous=NORMAL` trades crash durability
        // for throughput. A power loss may lose recent index commits, but that is
        // acceptable because the JSONL log is fsynced per event and remains the
        // authority; the index is a rebuildable projection and feature 25's
        // startup recovery is the repair path.
        conn.execute_batch(
            "PRAGMA journal_mode=WAL; \
             PRAGMA synchronous=NORMAL; \
             PRAGMA foreign_keys=ON; \
             PRAGMA busy_timeout=5000;",
        )
        .map_err(db_error)?;
        Migrator::new(&conn).run()?;
        Ok(Self {
            conn: Mutex::new(conn),
            rebuilding: AtomicBool::new(false),
        })
    }
}

/// Clears the rebuild flag when it drops, so a failed rebuild cannot leave the
/// index permanently marked as rebuilding.
struct ClearRebuilding<'a>(&'a AtomicBool);

impl Drop for ClearRebuilding<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

impl EventIndex for SqliteIndex {
    fn index_event(&self, event: &Event, location: &LogLocation) -> Result<(), StorageError> {
        let conn = self.lock();
        let tx = conn.unchecked_transaction().map_err(db_error)?;
        write::write_event(&tx, event, location)?;
        tx.commit().map_err(db_error)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, atomic::Ordering};

    use super::SqliteIndex;
    use crate::JsonlEventStore;

    #[test]
    fn a_running_rebuild_blocks_a_second_start() {
        let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
        index.rebuilding.store(true, Ordering::SeqCst);
        assert!(
            !index.start_background_rebuild(Arc::new(JsonlEventStore::open(
                "/nonexistent/rsia-search-test"
            )))
        );
    }
}
