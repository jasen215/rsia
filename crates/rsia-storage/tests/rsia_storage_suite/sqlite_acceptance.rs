#![allow(dead_code, unused_imports)]
//! The SQLite index acceptance suite: one test per acceptance criterion.
//!
//! These tests read as the spec's acceptance criteria: migrations are
//! idempotent and upgrade old data, a rebuild derives rows from the
//! authoritative log, a newer schema refuses startup, a failed migration rolls
//! back atomically, and a message is returned field-for-field by session id
//! plus sequence.

use crate::support;

use std::sync::Arc;

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{ContentBlock, MessageRole, SessionEvent};
use rsia_storage::index::{Migration, Migrator, SCHEMA_VERSION, SqliteIndex, V1_TABLES};
use rusqlite::Connection;
use support::events::{session, store};
use support::index::{db_path, message_event, open_index};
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

#[test]
fn ac1_migrations_are_idempotent() {
    let dir = temp_dir();
    let first = open_index(dir.path());
    assert_eq!(first.schema_version().unwrap(), SCHEMA_VERSION);
    drop(first);
    let second = open_index(dir.path());
    assert_eq!(second.schema_version().unwrap(), SCHEMA_VERSION);
    drop(second);
    let conn = Connection::open(db_path(dir.path())).unwrap();
    assert_eq!(user_version(&conn), SCHEMA_VERSION);
    for &table in V1_TABLES {
        assert!(table_exists(&conn, table), "{table}");
    }
}

#[test]
fn ac2_an_old_database_upgrades() {
    let dir = temp_dir();
    let path = db_path(dir.path());
    {
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TABLE legacy_marker (value TEXT); \
             INSERT INTO legacy_marker VALUES ('kept'); \
             PRAGMA user_version = 0;",
        )
        .unwrap();
    }
    let index = SqliteIndex::open(&path).unwrap();
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
    drop(index);
    let conn = Connection::open(&path).unwrap();
    assert!(table_exists(&conn, "legacy_marker"));
    let kept: String = conn
        .query_row("SELECT value FROM legacy_marker", [], |row| row.get(0))
        .unwrap();
    assert_eq!(kept, "kept");
    for &table in V1_TABLES {
        assert!(table_exists(&conn, table), "{table}");
    }
}

#[test]
fn ac3_the_index_rebuilds_to_the_same_rows() {
    let dir = temp_dir();
    let index = open_index(dir.path());
    let indexed = store(dir.path()).with_index(Arc::new(index));
    indexed
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text { text: "one".into() }],
        ))
        .unwrap();
    indexed
        .append(message_event(
            2,
            MessageRole::User,
            vec![ContentBlock::Text { text: "two".into() }],
        ))
        .unwrap();

    let index = open_index(dir.path());
    let events_before = index.events(session()).unwrap();
    let messages_before = index.messages(session()).unwrap();
    assert_eq!(events_before.len(), 2);
    assert_eq!(messages_before.len(), 2);

    // One more event lands through an index-less store, so the rebuild must
    // derive it from the log rather than keep it from a live hook.
    let plain = store(dir.path());
    plain
        .append(message_event(
            3,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "three".into(),
            }],
        ))
        .unwrap();

    index.rebuild_indexes(&plain).unwrap();

    let events_after = index.events(session()).unwrap();
    let messages_after = index.messages(session()).unwrap();

    assert_eq!(events_after.len(), events_before.len() + 1);
    assert_eq!(&events_after[..events_before.len()], &events_before[..]);
    assert_eq!(events_after.last().unwrap().seq, 3);

    assert_eq!(messages_after.len(), messages_before.len() + 1);
    assert_eq!(
        &messages_after[..messages_before.len()],
        &messages_before[..]
    );
    assert_eq!(messages_after.last().unwrap().seq, 3);
}

#[test]
fn ac4_a_newer_user_version_refuses_startup() {
    let dir = temp_dir();
    let path = db_path(dir.path());
    {
        let conn = Connection::open(&path).unwrap();
        conn.pragma_update(None, "user_version", 99i64).unwrap();
    }
    let error = SqliteIndex::open(&path).unwrap_err();
    assert_eq!(
        error,
        StorageError::SchemaTooNew {
            found: 99,
            supported: rsia_storage::SCHEMA_VERSION
        }
    );
}

struct Broken;

impl Migration for Broken {
    fn version(&self) -> u32 {
        1
    }
    fn up(&self, tx: &rusqlite::Transaction<'_>) -> Result<(), StorageError> {
        tx.execute_batch("CREATE TABLE half_table (x INTEGER);")
            .unwrap();
        Err(StorageError::MigrationFailed {
            version: 1,
            detail: "boom".into(),
        })
    }
}

#[test]
fn ac5_a_failed_migration_leaves_no_half_table() {
    let conn = Connection::open_in_memory().unwrap();
    let migrations: &[&dyn Migration] = &[&Broken];
    let error = Migrator::with_migrations(&conn, migrations)
        .run()
        .unwrap_err();
    assert_eq!(
        error,
        StorageError::MigrationFailed {
            version: 1,
            detail: "boom".into()
        }
    );
    assert_eq!(user_version(&conn), 0);
    assert!(!table_exists(&conn, "half_table"));
}

#[test]
fn ac6_session_id_plus_seq_returns_the_logged_message() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    store
        .append(message_event(
            1,
            MessageRole::Tool,
            vec![ContentBlock::Text {
                text: "tool result".into(),
            }],
        ))
        .unwrap();

    let log = store.read_from(session(), 1, 1).unwrap();
    assert_eq!(log.len(), 1);
    let SessionEvent::Message(message) = &log[0].event else {
        panic!("expected a message event");
    };

    let row = index
        .message_at(session(), 1)
        .unwrap()
        .expect("indexed message");
    assert_eq!(row.message_id, message.id);
    assert_eq!(row.session_id, session());
    assert_eq!(row.seq, 1);
    assert_eq!(row.role, message.role.as_str());
    assert_eq!(row.content, message.content);
    assert_eq!(
        row.tool_call_id,
        message.tool_call_id.map(|id| id.to_string())
    );
    assert_eq!(row.is_error, message.is_error);
    assert_eq!(row.created_at, message.created_at);
}
