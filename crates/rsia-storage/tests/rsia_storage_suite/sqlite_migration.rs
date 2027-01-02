#![allow(dead_code, unused_imports)]
//! The migration engine refuses a non-contiguous version list before running
//! anything, and reports a non-database file as a database error. The
//! acceptance criteria (idempotence, upgrade, version gate, atomic rollback)
//! are covered by `sqlite_acceptance.rs` AC-1, AC-2, AC-4 and AC-5.

use crate::support;

use rsia_core::StorageError;
use rsia_storage::index::{Migration, Migrator, SqliteIndex};
use rusqlite::Connection;
use support::index::db_path;
use support::temp_dir;

fn user_version(conn: &Connection) -> u32 {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .unwrap()
}

fn table_exists(conn: &Connection, name: &str) -> bool {
    conn.query_row(
        "SELECT count(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
        [name],
        |row| row.get::<_, u32>(0),
    )
    .unwrap()
        == 1
}

struct CreateA;
struct CreateC;

impl Migration for CreateA {
    fn version(&self) -> u32 {
        1
    }
    fn up(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch("CREATE TABLE a (x INTEGER);")
            .map_err(|error| StorageError::Database {
                detail: error.to_string(),
            })
    }
}

impl Migration for CreateC {
    fn version(&self) -> u32 {
        3
    }
    fn up(&self, _tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
        Ok(())
    }
}

#[test]
fn a_gap_in_migration_versions_is_refused_before_anything_runs() {
    let conn = Connection::open_in_memory().unwrap();
    let migrations: &[&dyn Migration] = &[&CreateA, &CreateC];
    let error = Migrator::with_migrations(&conn, migrations)
        .run()
        .unwrap_err();
    assert_eq!(
        error,
        StorageError::MigrationFailed {
            version: 3,
            detail: "expected version 2".into()
        }
    );
    assert_eq!(user_version(&conn), 0);
    assert!(!table_exists(&conn, "a"));
}

#[test]
fn a_non_database_file_is_a_database_error() {
    let dir = temp_dir();
    let path = db_path(dir.path());
    std::fs::write(&path, b"not a sqlite database").unwrap();
    let error = SqliteIndex::open(&path).unwrap_err();
    assert!(matches!(error, StorageError::Database { .. }), "{error:?}");
}

#[test]
fn migration_0007_adds_workspace_order() {
    let dir = temp_dir();
    let index = SqliteIndex::open(db_path(dir.path())).expect("open index");
    let columns: Vec<String> = index.with_connection(|conn| {
        let mut stmt = conn
            .prepare("PRAGMA table_info(workspace_order)")
            .expect("table info");
        stmt.query_map([], |row| row.get::<_, String>(1))
            .expect("query")
            .map(Result::unwrap)
            .collect()
    });
    assert_eq!(columns, ["position", "workspace_id"]);
}
