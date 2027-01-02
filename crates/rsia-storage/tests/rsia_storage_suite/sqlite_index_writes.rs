#![allow(dead_code, unused_imports)]
//! End-to-end coverage for the SQLite index write and query paths.
//!
//! Every durable append must land one row in `events_index`, and every message
//! event must also land one row in `session_messages`. Queries reconstruct the
//! indexed projection and must agree, field for field, with the authoritative
//! JSONL log.

use crate::support;

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_protocol::{ContentBlock, MessageRole, SessionEvent, ToolCallId};
use rsia_storage::EventIndex;
use rsia_storage::index::SqliteIndex;
use support::events::{reset, session, store};
use support::index::{
    location, message_event, message_event_with_id, open_index, rich_message_events,
};
use support::temp_dir;

#[test]
fn appending_records_every_event_and_every_message() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    let events = rich_message_events();
    for event in events.clone() {
        store.append(event).unwrap();
    }
    let indexed = index.events(session()).unwrap();
    assert_eq!(indexed.len(), events.len());
    for (row, event) in indexed.iter().zip(&events) {
        assert_eq!(row.event_id, event.id);
        assert_eq!(row.seq, event.seq);
        assert_eq!(row.kind, event.kind().as_str());
        assert_eq!(row.created_at, event.created_at);
        assert!(
            row.log_path
                .ends_with(format!("{}/events-000001.jsonl", session()))
        );
    }
    assert_eq!(indexed[0].offset, 0);
    assert!(
        indexed
            .windows(2)
            .all(|pair| pair[0].offset < pair[1].offset)
    );
    let messages = index.messages(session()).unwrap();
    assert_eq!(messages.len(), events.len());
}

#[test]
fn ac6_indexed_messages_match_the_log() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    for event in rich_message_events() {
        store.append(event).unwrap();
    }
    let log = store.read_from(session(), 1, 100).unwrap();
    for event in log {
        let SessionEvent::Message(message) = &event.event else {
            continue;
        };
        let row = index.message_at(session(), event.seq).unwrap().unwrap();
        assert_eq!(row.message_id, message.id);
        assert_eq!(row.session_id, session());
        assert_eq!(row.seq, event.seq);
        assert_eq!(row.role, message.role.as_str());
        assert_eq!(row.content, message.content);
        assert_eq!(
            row.tool_call_id,
            message.tool_call_id.map(|id| id.to_string())
        );
        assert_eq!(row.is_error, message.is_error);
        assert_eq!(row.created_at, message.created_at);
    }
}

#[test]
fn two_handles_write_and_read_the_same_database() {
    let dir = temp_dir();
    let first = Arc::new(SqliteIndex::open(dir.path().join("rsia.db")).unwrap());
    let second = Arc::new(SqliteIndex::open(dir.path().join("rsia.db")).unwrap());
    let left = Arc::clone(&first);
    let right = Arc::clone(&second);
    let left_thread = std::thread::spawn(move || {
        for n in (1..=99u64).step_by(2) {
            let event = reset(n);
            left.index_event(&event, &location(&event)).unwrap();
        }
    });
    let right_thread = std::thread::spawn(move || {
        for n in (2..=100u64).step_by(2) {
            let event = reset(n);
            right.index_event(&event, &location(&event)).unwrap();
        }
    });
    left_thread.join().unwrap();
    right_thread.join().unwrap();
    assert_eq!(first.events(session()).unwrap().len(), 100);
    assert_eq!(second.events(session()).unwrap().len(), 100);
}

#[test]
fn appending_a_message_populates_message_fts() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    store
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "needle".into(),
            }],
        ))
        .unwrap();
    let (text, matches): (String, i64) = index.with_connection(|conn| {
        let text = conn
            .query_row(
                "SELECT content_text FROM message_fts WHERE rowid = \
                 (SELECT rowid FROM session_messages WHERE session_id = ?1 AND seq = 1)",
                [session().to_string()],
                |row| row.get(0),
            )
            .unwrap();
        let matches = conn
            .query_row(
                "SELECT COUNT(*) FROM message_fts WHERE message_fts MATCH 'needle'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        (text, matches)
    });
    assert_eq!(text, "needle");
    assert_eq!(matches, 1);
}

#[test]
fn replacing_a_message_replaces_its_fts_row() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    store
        .append(message_event(
            1,
            MessageRole::User,
            vec![ContentBlock::Text {
                text: "needle".into(),
            }],
        ))
        .unwrap();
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
    let counts: (i64, i64, i64, i64) = index.with_connection(|conn| {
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
        let messages = conn
            .query_row("SELECT COUNT(*) FROM session_messages", [], |r| r.get(0))
            .unwrap();
        (needle, replacement, rows, messages)
    });
    assert_eq!(counts, (0, 1, 1, 1));
}

#[test]
fn a_message_with_no_text_blocks_gets_an_empty_fts_row() {
    let dir = temp_dir();
    let index = Arc::new(open_index(dir.path()));
    let store = store(dir.path()).with_index(index.clone());
    store
        .append(message_event(
            1,
            MessageRole::Assistant,
            vec![ContentBlock::ToolCall {
                id: ToolCallId::new(),
                name: "fetch".into(),
                args: serde_json::json!({}),
            }],
        ))
        .unwrap();
    let (text, matches): (String, i64) = index.with_connection(|conn| {
        let text = conn
            .query_row("SELECT content_text FROM message_fts", [], |row| row.get(0))
            .unwrap();
        let matches = conn
            .query_row("SELECT COUNT(*) FROM message_fts", [], |row| row.get(0))
            .unwrap();
        (text, matches)
    });
    assert_eq!(text, "");
    assert_eq!(matches, 1);
}
