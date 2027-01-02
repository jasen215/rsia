#![allow(dead_code, unused_imports)]
//! The v1 schema ships every table and index, and the pragmas are fixed.

use crate::support;

use rusqlite::Connection;
use support::index::{db_path, open_index};

fn names(path: &std::path::Path, kind: &str) -> Vec<String> {
    let conn = Connection::open(path).unwrap();
    let sql = format!(
        "SELECT name FROM sqlite_master WHERE type = '{kind}' AND name NOT LIKE 'message_fts_%' AND name NOT LIKE 'sqlite_%' ORDER BY name"
    );
    let mut stmt = conn.prepare(&sql).unwrap();
    let rows = stmt.query_map([], |row| row.get::<_, String>(0)).unwrap();
    rows.map(Result::unwrap).collect()
}

#[test]
fn schema_has_every_v1_table_and_index() {
    let dir = support::temp_dir();
    let index = open_index(dir.path());
    assert_eq!(
        index.schema_version().unwrap(),
        rsia_storage::SCHEMA_VERSION
    );
    drop(index);

    let path = db_path(dir.path());
    let tables = names(&path, "table");
    let mut expected: Vec<String> = rsia_storage::index::V1_TABLES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    expected.push("workspace_order".to_string());
    expected.push("workspace_trust".to_string());
    for name in [
        "channel_bindings",
        "channel_pairing",
        "channel_conversations",
        "channel_inbound",
        "channel_outbox",
        "channel_state",
        "channel_reactions",
        "channel_members",
        "channel_pending_messages",
        "channel_session_scopes",
        "cron_jobs",
        "cron_runs",
    ] {
        expected.push(name.to_string());
    }
    expected.sort_unstable();
    assert_eq!(tables, expected);
    let indexes: Vec<String> = rsia_storage::index::V1_INDEXES
        .iter()
        .map(|name| (*name).to_string())
        .collect();
    for name in indexes {
        assert!(
            names(&path, "index").contains(&name),
            "missing index {name}"
        );
    }
}

#[test]
fn the_connection_pragmas_match_the_spec() {
    let dir = support::temp_dir();
    let index = open_index(dir.path());
    let journal: String = index.with_connection(|conn| {
        conn.pragma_query_value(None, "journal_mode", |row| row.get(0))
            .unwrap()
    });
    let synchronous: u32 = index.with_connection(|conn| {
        conn.pragma_query_value(None, "synchronous", |row| row.get(0))
            .unwrap()
    });
    let foreign_keys: u32 = index.with_connection(|conn| {
        conn.pragma_query_value(None, "foreign_keys", |row| row.get(0))
            .unwrap()
    });
    let busy_timeout: u32 = index.with_connection(|conn| {
        conn.pragma_query_value(None, "busy_timeout", |row| row.get(0))
            .unwrap()
    });
    assert_eq!(journal, "wal");
    assert_eq!(synchronous, 1);
    assert_eq!(foreign_keys, 1);
    assert_eq!(busy_timeout, 5000);
}
