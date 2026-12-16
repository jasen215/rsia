#![allow(dead_code, unused_imports)]
//! Migration 0013 rebuilds `message_fts` with identity columns unindexed and
//! backfills the text of every already-indexed message, exactly once.

use rsia_storage::SCHEMA_VERSION;
use rsia_storage::index::{MIGRATIONS, Migrator};
use rusqlite::Connection;

#[test]
fn migration_0013_backfills_message_fts_and_unindexes_identity_columns() {
    assert_eq!(SCHEMA_VERSION, 16);
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..12])
        .run()
        .unwrap();
    conn.execute(
        "INSERT INTO session_messages \
         (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at) \
         VALUES ('m', 's', 1, 'user', '[{\"type\":\"text\",\"text\":\"needle\"}]', NULL, 0, 0)",
        [],
    )
    .unwrap();
    Migrator::new(&conn).run().unwrap();
    let needle: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'needle'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    let role: i64 = conn
        .query_row(
            "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'user'",
            [],
            |r| r.get(0),
        )
        .unwrap();
    assert_eq!(needle, 1);
    assert_eq!(role, 0);
}

#[test]
fn running_migration_0013_twice_does_not_duplicate_rows() {
    let conn = Connection::open_in_memory().unwrap();
    Migrator::with_migrations(&conn, &MIGRATIONS[..12])
        .run()
        .unwrap();
    conn.execute(
        "INSERT INTO session_messages \
         (message_id, session_id, seq, role, content_json, tool_call_id, is_error, created_at) \
         VALUES ('m', 's', 1, 'user', '[{\"type\":\"text\",\"text\":\"needle\"}]', NULL, 0, 0)",
        [],
    )
    .unwrap();
    Migrator::new(&conn).run().unwrap();
    Migrator::new(&conn).run().unwrap();
    let rows: i64 = conn
        .query_row("SELECT COUNT(*) FROM message_fts", [], |r| r.get(0))
        .unwrap();
    assert_eq!(rows, 1);
}
