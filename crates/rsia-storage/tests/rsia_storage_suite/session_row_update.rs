#![allow(dead_code, unused_imports)]
//! p38.0 §3.6: the monotonic, idempotent `sessions` row update written after
//! `turn.end`.

use rsia_protocol::{SessionId, Timestamp};
use rsia_storage::{SqliteIndex, record_turn_end};

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn session_id() -> SessionId {
    SessionId::parse(SESSION).expect("valid session id")
}

fn insert_session(index: &SqliteIndex) {
    index.with_connection(|conn| {
        conn.execute("INSERT INTO sessions (id) VALUES (?1)", [SESSION])
            .expect("insert raw session");
    });
}

/// `(last_seq, last_active_at)` as stored.
fn row(index: &SqliteIndex) -> Option<(Option<i64>, Option<i64>)> {
    index.with_connection(|conn| {
        conn.query_row(
            "SELECT last_seq, last_active_at FROM sessions WHERE id = ?1",
            [SESSION],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .ok()
    })
}

fn at(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

#[test]
fn the_update_writes_seq_and_active_time() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_session(&index);
    assert_eq!(row(&index), Some((None, None)));

    let changed = record_turn_end(&index, session_id(), 4, at(1_000)).expect("update");
    assert!(changed);
    assert_eq!(row(&index), Some((Some(4), Some(1_000))));
}

#[test]
fn a_newer_turn_end_moves_the_row_forward() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_session(&index);
    record_turn_end(&index, session_id(), 4, at(1_000)).expect("update");
    record_turn_end(&index, session_id(), 9, at(2_000)).expect("update");
    assert_eq!(row(&index), Some((Some(9), Some(2_000))));
}

#[test]
fn replaying_the_same_turn_end_is_idempotent() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_session(&index);
    record_turn_end(&index, session_id(), 9, at(2_000)).expect("update");
    record_turn_end(&index, session_id(), 9, at(2_000)).expect("replay");
    assert_eq!(row(&index), Some((Some(9), Some(2_000))));
}

#[test]
fn an_older_turn_end_never_overwrites_a_newer_row() {
    let index = SqliteIndex::open_in_memory().expect("index");
    insert_session(&index);
    record_turn_end(&index, session_id(), 9, at(2_000)).expect("update");
    let changed = record_turn_end(&index, session_id(), 3, at(500)).expect("stale update");
    assert!(!changed);
    assert_eq!(row(&index), Some((Some(9), Some(2_000))));
}

#[test]
fn a_missing_row_is_never_created() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let changed = record_turn_end(&index, session_id(), 1, at(1)).expect("update");
    assert!(!changed);
    assert_eq!(row(&index), None);
}
