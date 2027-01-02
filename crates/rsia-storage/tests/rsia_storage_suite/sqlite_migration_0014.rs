#![allow(dead_code, unused_imports)]
//! Migration 0014 keys the workspace lease on `(workspace_id, checkout_root)`.

use rsia_storage::SCHEMA_VERSION;
use rsia_storage::index::{MIGRATIONS, Migrator};
use rusqlite::Connection;

fn count(conn: &Connection) -> i64 {
    conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
        row.get(0)
    })
    .unwrap()
}

fn index_exists(conn: &Connection, name: &str) -> bool {
    let count: i64 = conn
        .query_row(
            "SELECT count(*) FROM sqlite_master WHERE type='index' AND name=?1",
            rusqlite::params![name],
            |row| row.get(0),
        )
        .unwrap();
    count == 1
}

#[test]
fn migration_0014_adds_the_scope_key() {
    assert_eq!(SCHEMA_VERSION, 16);
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..13])
        .run()
        .unwrap();
    conn.execute(
        "INSERT INTO workspace_leases (id, workspace_id, session_id, mode, expires_at, acquired_at) \
         VALUES ('old', 'workspace-a', 's', 'write', 1000, 0)",
        [],
    )
    .unwrap();
    Migrator::new(&conn).run().unwrap();

    // Old rows get '' backfilled.
    let checkout: String = conn
        .query_row(
            "SELECT checkout_root FROM workspace_leases WHERE id = 'old'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(checkout, "");

    // Distinct checkout_root values coexist.
    for (id, root) in [("main", "/repos/x"), ("wt", "/repos/x/.worktrees/y")] {
        conn.execute(
            "INSERT INTO workspace_leases (id, workspace_id, checkout_root, session_id, mode, expires_at) \
             VALUES (?1, 'workspace-a', ?2, 's', 'write', 2000)",
            rusqlite::params![id, root],
        )
        .unwrap();
    }
    assert_eq!(count(&conn), 3);

    // A duplicate (workspace_id, checkout_root) is rejected.
    assert!(
        conn.execute(
            "INSERT INTO workspace_leases (id, workspace_id, checkout_root, session_id, mode, expires_at) \
             VALUES ('dup', 'workspace-a', '/repos/x', 's', 'write', 3000)",
            [],
        )
        .is_err()
    );

    // Indexes: the new one is present, the old one is gone.
    assert!(index_exists(&conn, "idx_workspace_leases_scope"));
    assert!(!index_exists(&conn, "idx_workspace_leases_workspace"));
}
