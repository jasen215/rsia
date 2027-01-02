#![allow(dead_code, unused_imports)]
//! p59 §3.1: the `turns.usage_json` row, the rebuild fold, and the startup backfill.

use rsia_core::turn::{SessionUsage, TURN_USAGE_SCHEMA_V1, TurnUsageEnvelope};
use rsia_protocol::{
    Budget, Event, EventId, SessionEvent, SessionId, Timestamp, TurnId, TurnUsage,
};
use rsia_storage::{
    JsonlEventStore, SqliteIndex, TurnUsageRecord, backfill_turn_usage, load_session_usage,
    load_turn_usage, next_turn_idx, record_turn_usage,
};

const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";

fn session() -> SessionId {
    SessionId::parse(SESSION).expect("session id")
}

fn usage(tokens_in: u64, tokens_out: u64, memory: u64) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            tokens_out,
            sandbox_memory_bytes: memory,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 0,
        estimated: false,
    }
}

fn record(index: &SqliteIndex, turn: TurnId, idx: u32, usage: &TurnUsage) {
    record_turn_usage(
        index,
        TurnUsageRecord {
            turn_id: turn,
            session_id: session(),
            idx,
            started_at: Timestamp::from_millis(1_000),
            finished_at: Timestamp::from_millis(2_000),
            usage,
        },
    )
    .expect("record");
}

#[test]
fn recording_the_same_turn_twice_keeps_one_row() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let turn = TurnId::new();
    let first = usage(10, 1, 0);
    record(&index, turn, 0, &first);
    record(&index, turn, 0, &first);
    let rows: i64 = index.with_connection(|conn| {
        conn.query_row("SELECT count(*) FROM turns", [], |row| row.get(0))
            .unwrap()
    });
    assert_eq!(rows, 1);
    let loaded = load_session_usage(&index, session()).expect("load");
    assert_eq!(loaded.budget.tokens_in, 10);
    assert_eq!(loaded.completed_turns, 1);
}

#[test]
fn the_store_folds_sandbox_memory_with_max() {
    let index = SqliteIndex::open_in_memory().expect("index");
    record(&index, TurnId::new(), 0, &usage(1, 1, 100));
    record(&index, TurnId::new(), 1, &usage(2, 2, 900));
    let loaded = load_session_usage(&index, session()).expect("load");
    assert_eq!(loaded.budget.tokens_in, 3);
    assert_eq!(loaded.budget.sandbox_memory_bytes, 900);
    assert_eq!(loaded.completed_turns, 2);
}

#[test]
fn a_corrupt_row_is_skipped_and_marks_the_result_degraded() {
    let index = SqliteIndex::open_in_memory().expect("index");
    record(&index, TurnId::new(), 0, &usage(10, 1, 0));
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO turns (id, session_id, idx, state, usage_json) VALUES (?1, ?2, 1, 'finished', ?3)",
            rusqlite::params![
                TurnId::new().to_string(),
                SESSION,
                "{\"schema\":\"future/v9\",\"usage\":{}}"
            ],
        )
        .unwrap()
    });
    let loaded = load_session_usage(&index, session()).expect("load");
    assert_eq!(loaded.budget.tokens_in, 10);
    assert_eq!(loaded.completed_turns, 1);
    assert!(loaded.degraded);
}

#[test]
fn a_null_usage_row_is_a_turn_without_usage_not_degraded() {
    let index = SqliteIndex::open_in_memory().expect("index");
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO turns (id, session_id, idx, state) VALUES (?1, ?2, 0, 'finished')",
            rusqlite::params![TurnId::new().to_string(), SESSION],
        )
        .unwrap()
    });
    let loaded = load_session_usage(&index, session()).expect("load");
    assert_eq!(loaded.completed_turns, 0);
    assert!(!loaded.degraded);
}

#[test]
fn an_unknown_session_is_zero_and_not_degraded() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let loaded = load_session_usage(&index, SessionId::new()).expect("load");
    assert_eq!(loaded, SessionUsage::default());
    assert!(!loaded.degraded);
}

#[test]
fn next_idx_reuses_an_existing_row_and_otherwise_appends() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let first = TurnId::new();
    record(&index, first, 4, &usage(1, 1, 0));
    assert_eq!(next_turn_idx(&index, session(), first).unwrap(), 4);
    assert_eq!(next_turn_idx(&index, session(), TurnId::new()).unwrap(), 5);
}

#[test]
fn the_backfill_writes_missing_rows_from_turn_end() {
    let temp = tempfile::tempdir().expect("temp");
    let store = JsonlEventStore::open(temp.path().join("sessions"));
    let index = SqliteIndex::open_in_memory().expect("index");
    let turn = TurnId::new();
    let context = rsia_protocol::TurnContextId::new();
    let start = Event::new(
        EventId::new(),
        session(),
        1,
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: rsia_protocol::MessageId::new(),
        },
        None,
        None,
        Timestamp::from_millis(1_000),
    )
    .unwrap()
    .with_turn_context(context);
    let end = Event::new(
        EventId::new(),
        session(),
        2,
        SessionEvent::TurnEnd {
            turn_id: turn,
            reason: rsia_protocol::TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage: Some(usage(7, 3, 0)),
            error_code: None,
            abort_cause: None,
        },
        None,
        None,
        Timestamp::from_millis(2_000),
    )
    .unwrap()
    .with_turn_context(context);
    store.append(start).unwrap();
    store.append(end).unwrap();

    assert_eq!(backfill_turn_usage(&store, &index).unwrap().written, 1);
    assert_eq!(
        backfill_turn_usage(&store, &index).unwrap().written,
        0,
        "idempotent"
    );
    let loaded = load_session_usage(&index, session()).expect("load");
    assert_eq!(loaded.budget.tokens_in, 7);
    assert_eq!(loaded.completed_turns, 1);
    let started: i64 = index.with_connection(|conn| {
        conn.query_row("SELECT started_at FROM turns", [], |row| row.get(0))
            .unwrap()
    });
    assert_eq!(started, 1_000);
}

#[test]
fn a_failed_row_write_names_the_session_degraded() {
    let temp = tempfile::tempdir().expect("temp");
    let store = JsonlEventStore::open(temp.path().join("sessions"));
    let index = SqliteIndex::open_in_memory().expect("index");
    let turn = TurnId::new();
    let context = rsia_protocol::TurnContextId::new();
    store
        .append(
            Event::new(
                EventId::new(),
                session(),
                1,
                SessionEvent::TurnStart {
                    turn_id: turn,
                    input_message_id: rsia_protocol::MessageId::new(),
                },
                None,
                None,
                Timestamp::from_millis(1_000),
            )
            .unwrap()
            .with_turn_context(context),
        )
        .unwrap();
    store
        .append(
            Event::new(
                EventId::new(),
                session(),
                2,
                SessionEvent::TurnEnd {
                    turn_id: turn,
                    reason: rsia_protocol::TurnEndReason::Completed,
                    output_message_id: None,
                    finish_reason: None,
                    usage: Some(usage(7, 3, 0)),
                    error_code: None,
                    abort_cause: None,
                },
                None,
                None,
                Timestamp::from_millis(2_000),
            )
            .unwrap()
            .with_turn_context(context),
        )
        .unwrap();
    index.with_connection(|conn| conn.execute_batch("PRAGMA query_only=ON").unwrap());

    let report = backfill_turn_usage(&store, &index).expect("reads still work");
    assert_eq!(report.written, 0);
    assert_eq!(report.degraded, vec![session()]);
}

#[test]
fn load_turn_usage_returns_the_per_turn_values() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let turn = TurnId::new();
    record(&index, turn, 0, &usage(4, 5, 0));
    let loaded = load_turn_usage(&index, session()).expect("load");
    assert_eq!(loaded.turns.get(&turn).unwrap().budget.tokens_out, 5);
}

#[test]
fn a_v1_usage_row_reads_its_cache_fields_as_unknown() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let session = session();
    let mut legacy = usage(10, 2, 0);
    legacy.cache_read_tokens = Some(0);
    legacy.cache_write_tokens = Some(0);
    let mut envelope = TurnUsageEnvelope::new(&legacy);
    envelope.schema = TURN_USAGE_SCHEMA_V1.to_owned();
    let json = serde_json::to_string(&envelope).expect("legacy envelope");
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO turns (id, session_id, idx, state, usage_json) VALUES (?1, ?2, 1, 'finished', ?3)",
                rusqlite::params![TurnId::new().to_string(), session.to_string(), json],
            )
        })
        .unwrap();
    let loaded = load_turn_usage(&index, session).unwrap();
    assert!(
        loaded.turns.values().all(|usage| {
            usage.cache_read_tokens.is_none() && usage.cache_write_tokens.is_none()
        })
    );
    assert!(!loaded.degraded);
}
