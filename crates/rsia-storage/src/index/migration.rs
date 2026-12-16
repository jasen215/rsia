//! The migration runner: apply one schema version at a time, each in its own
//! transaction, and refuse a database written by a newer binary.

use rusqlite::{Connection, Transaction};

use rsia_core::StorageError;

use super::{
    db_error, migration_0002::Migration0002, migration_0003::Migration0003,
    migration_0004::Migration0004, migration_0005::Migration0005, migration_0006::Migration0006,
    migration_0007::Migration0007, migration_0008::Migration0008, migration_0009::Migration0009,
    migration_0010::Migration0010, migration_0011::Migration0011, migration_0012::Migration0012,
    migration_0013::Migration0013, migration_0014::Migration0014, migration_0015::Migration0015,
    migration_0016::Migration0016, rebuild, schema,
};

use crate::JsonlEventStore;

/// The highest schema version this binary knows how to produce.
pub const SCHEMA_VERSION: u32 = 16;

/// A single forward migration. Versions are 1-based and contiguous.
pub trait Migration: Send + Sync {
    /// The version this migration produces.
    fn version(&self) -> u32;

    /// Apply the migration inside `tx`. Returning an error rolls `tx` back.
    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError>;
}

/// The first migration: the complete v1 schema.
pub struct Migration0001;

impl Migration for Migration0001 {
    fn version(&self) -> u32 {
        1
    }

    fn up(&self, tx: &Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch(schema::SCHEMA_V1).map_err(db_error)
    }
}

/// The migrations this binary ships, in version order.
pub const MIGRATIONS: &[&dyn Migration] = &[
    &Migration0001,
    &Migration0002,
    &Migration0003,
    &Migration0004,
    &Migration0005,
    &Migration0006,
    &Migration0007,
    &Migration0008,
    &Migration0009,
    &Migration0010,
    &Migration0011,
    &Migration0012,
    &Migration0013,
    &Migration0014,
    &Migration0015,
    &Migration0016,
];

/// Applies `migrations` to `conn`, tracking progress in `PRAGMA user_version`.
pub struct Migrator<'a> {
    conn: &'a Connection,
    migrations: &'a [&'a dyn Migration],
}

impl<'a> Migrator<'a> {
    /// A migrator over the migrations this binary ships.
    pub fn new(conn: &'a Connection) -> Self {
        Self {
            conn,
            migrations: MIGRATIONS,
        }
    }

    /// A migrator over an explicit slice, for tests and future split builds.
    pub fn with_migrations(conn: &'a Connection, migrations: &'a [&'a dyn Migration]) -> Self {
        Self { conn, migrations }
    }

    /// Rebuild the index tables from the logs under `store`, atomically.
    pub fn rebuild_indexes(&self, store: &JsonlEventStore) -> Result<(), StorageError> {
        rebuild::rebuild(self.conn, store)
    }

    /// Bring the database up to the latest version, returning that version.
    ///
    /// Version lists must be exactly `1..=N`; a gap is refused before any
    /// migration runs. A `user_version` above `N` is `SchemaTooNew` and nothing
    /// is written. Each unapplied migration runs in its own transaction, and
    /// `user_version` is updated inside that same transaction so a failure
    /// rolls the DDL and the version bump back together.
    pub fn run(&self) -> Result<u32, StorageError> {
        debug_assert_eq!(SCHEMA_VERSION as usize, MIGRATIONS.len());

        for (index, migration) in self.migrations.iter().enumerate() {
            let expected = index as u32 + 1;
            if migration.version() != expected {
                return Err(StorageError::MigrationFailed {
                    version: migration.version(),
                    detail: format!("expected version {expected}"),
                });
            }
        }

        let raw_version: i64 = self
            .conn
            .pragma_query_value(None, "user_version", |row| row.get::<_, i64>(0))
            .map_err(db_error)?;
        let current = u32::try_from(raw_version).map_err(|_| StorageError::Database {
            detail: "negative user_version".into(),
        })?;

        let supported = self.migrations.len() as u32;
        if current > supported {
            return Err(StorageError::SchemaTooNew {
                found: current,
                supported,
            });
        }

        for migration in self.migrations {
            if migration.version() > current {
                let tx = self.conn.unchecked_transaction().map_err(db_error)?;
                migration.up(&tx)?;
                tx.pragma_update(None, "user_version", i64::from(migration.version()))
                    .map_err(db_error)?;
                tx.commit().map_err(db_error)?;
            }
        }

        Ok(supported)
    }
}
