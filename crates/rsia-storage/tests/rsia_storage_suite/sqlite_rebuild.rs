#![allow(dead_code, unused_imports)]
//! End-to-end coverage for rebuilding the SQLite index from the JSONL logs.
//!
//! Rebuild is the recovery path: it reconstructs `events_index` and
//! `session_messages` from the authoritative log, picks up events the append
//! hook missed (or that landed before an index existed), clears stale rows,
//! and refuses a torn tail without destroying the previous index.

use crate::support;

use std::io::Write;
use std::sync::Arc;

use rsia_core::StorageError;
use rsia_protocol::{ContentBlock, MessageRole};
use support::events::{reset, session, store};
use support::index::{message_event, message_event_with_id, open_index};
use support::temp_dir;

#[test]
fn rebuild_recovers_events_the_hook_missed() {
    let dir = temp_dir();
    let index = open_index(dir.path());
    let indexed = store(dir.path()).with_index(Arc::new(index));
    indexed.append(reset(1)).unwrap();
    indexed.append(reset(2)).unwrap();
    let plain = store(dir.path());
    plain.append(reset(3)).unwrap();
    let index = open_index(dir.path());
    assert_eq!(index.events(session()).unwrap().len(), 2);
    index.rebuild_indexes(&plain).unwrap();
    assert_eq!(index.events(session()).unwrap().len(), 3);
}

#[test]
fn rebuild_is_idempotent_and_clears_stale_rows() {
    let dir = temp_dir();
    let index = open_index(dir.path());
    let store = store(dir.path()).with_index(Arc::new(index));
    store
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text { text: "hi".into() }],
        ))
        .unwrap();
    let index = open_index(dir.path());
    // Plant a stale row the rebuild must delete.
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO events_index (event_id, session_id, seq, kind, created_at, \
                 log_path, \"offset\") \
                 VALUES ('stale', 'stale-session', 1, 'message', 0, 'stale.jsonl', 0)",
                [],
            )
        })
        .unwrap();
    index.rebuild_indexes(&store).unwrap();
    let first = index.messages(session()).unwrap();
    index.rebuild_indexes(&store).unwrap();
    assert_eq!(first, index.messages(session()).unwrap());
    assert_eq!(index.events(session()).unwrap().len(), 1);
    // The stale row is gone.
    let stale: i64 = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM events_index WHERE event_id = 'stale'",
                [],
                |row| row.get(0),
            )
        })
        .unwrap();
    assert_eq!(stale, 0);
}

#[test]
fn rebuild_refuses_a_torn_tail_and_succeeds_after_truncation() {
    let dir = temp_dir();
    let store = store(dir.path());
    store.append(reset(1)).unwrap();
    store.append(reset(2)).unwrap();
    let index = open_index(dir.path());
    index.rebuild_indexes(&store).unwrap();
    let segment = dir
        .path()
        .join(session().to_string())
        .join("events-000001.jsonl");
    std::fs::OpenOptions::new()
        .append(true)
        .open(&segment)
        .unwrap()
        .write_all(b"{\"id\":")
        .unwrap();
    let error = index.rebuild_indexes(&store).unwrap_err();
    assert!(matches!(error, StorageError::TornTail { .. }), "{error:?}");
    assert_eq!(index.events(session()).unwrap().len(), 2);
    assert!(store.truncate_torn_tail(session()).unwrap());
    index.rebuild_indexes(&store).unwrap();
    assert_eq!(index.events(session()).unwrap().len(), 2);
}

#[test]
fn rebuild_repopulates_message_fts_after_it_is_cleared() {
    let dir = temp_dir();
    let index = open_index(dir.path());
    let store = store(dir.path()).with_index(Arc::new(index));
    store
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "hello".into(),
            }],
        ))
        .unwrap();
    let index = open_index(dir.path());
    index.with_connection(|conn| conn.execute("DELETE FROM message_fts", []).unwrap());
    index.rebuild_indexes(&store).unwrap();
    let matches: i64 = index.with_connection(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'hello'",
            [],
            |r| r.get(0),
        )
        .unwrap()
    });
    assert_eq!(matches, 1);
}

#[test]
fn rebuild_keeps_one_fts_row_for_a_replaced_message() {
    let dir = temp_dir();
    let index = open_index(dir.path());
    let store = store(dir.path()).with_index(Arc::new(index));
    store
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "needle".into(),
            }],
        ))
        .unwrap();
    let index = open_index(dir.path());
    let message_id = index.message_at(session(), 1).unwrap().unwrap().message_id;
    store
        .append(message_event_with_id(
            2,
            message_id,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "replacement".into(),
            }],
        ))
        .unwrap();
    index.with_connection(|conn| conn.execute("DELETE FROM message_fts", []).unwrap());
    index.rebuild_indexes(&store).unwrap();
    let (needle, replacement, rows): (i64, i64, i64) = index.with_connection(|conn| {
        let needle = conn
            .query_row(
                "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'needle'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let replacement = conn
            .query_row(
                "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'replacement'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        let rows = conn
            .query_row("SELECT COUNT(*) FROM message_fts", [], |r| r.get(0))
            .unwrap();
        (needle, replacement, rows)
    });
    assert_eq!((needle, replacement, rows), (0, 1, 1));
}
