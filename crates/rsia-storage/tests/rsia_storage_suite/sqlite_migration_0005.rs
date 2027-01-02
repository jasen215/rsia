#![allow(dead_code, unused_imports)]
//! Migration 0005: `acquired_at` and one row per workspace (spec 51 §3).
use crate::support;

use rsia_storage::index::{MIGRATIONS, Migrator};
use rusqlite::Connection;

fn version_four(conn: &Connection) {
    Migrator::with_migrations(conn, &MIGRATIONS[..4])
        .run()
        .unwrap();
}

#[test]
fn migration_0005_adds_acquired_at_and_a_unique_workspace_index() {
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..5])
        .run()
        .unwrap();
    let columns: Vec<String> = conn
        .prepare("SELECT name FROM pragma_table_info('workspace_leases')")
        .unwrap()
        .query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert!(columns.iter().any(|name| name == "acquired_at"));
    let unique: i64 = conn
        .query_row(
            "SELECT \"unique\" FROM pragma_index_list('workspace_leases') WHERE name = 'idx_workspace_leases_workspace'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(unique, 1);
}

#[test]
fn migration_0005_keeps_the_latest_expiry_for_a_duplicate_workspace() {
    let conn = Connection::open_in_memory().unwrap();
    version_four(&conn);
    let ws = "01JCE7Y8Z6QK4M2N8V3T5B9X10";
    for (id, expires) in [("old", 100_i64), ("new", 300_i64)] {
        conn.execute(
            "INSERT INTO workspace_leases (id, workspace_id, session_id, mode, expires_at)
             VALUES (?1, ?2, 's', 'write', ?3)",
            rusqlite::params![id, ws, expires],
        )
        .unwrap();
    }
    Migrator::with_migrations(&conn, &MIGRATIONS[..5])
        .run()
        .unwrap();
    let (id, expires): (String, i64) = conn
        .query_row(
            "SELECT id, expires_at FROM workspace_leases WHERE workspace_id = ?1",
            [ws],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .unwrap();
    assert_eq!((id.as_str(), expires), ("new", 300));
    assert!(
        conn.execute(
            "INSERT INTO workspace_leases (id, workspace_id, session_id, mode, expires_at)
             VALUES ('third', ?1, 's', 'write', 400)",
            [ws],
        )
        .is_err(),
        "the unique index refuses a second row for the workspace"
    );
}
