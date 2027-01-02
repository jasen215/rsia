#![allow(dead_code, unused_imports)]
//! The SQLite idempotency store persists records per `(agent_id, key)` and
//! purges by expiry (spec 27).

use std::sync::Arc;

use rsia_protocol::{
    AgentId, IdempotencyEntry, IdempotencyKey, IdempotencyRecord, Timestamp, result_hash,
};
use rsia_storage::index::SqliteIndex;
use rsia_storage::{IdempotencyStore, SqliteIdempotencyStore};
use serde_json::{Value, json};

use crate::support;

use support::index::{has_column, table_exists};

fn store() -> SqliteIdempotencyStore {
    let index = SqliteIndex::open_in_memory().expect("index");
    SqliteIdempotencyStore::new(Arc::new(index))
}

fn agent_a() -> AgentId {
    AgentId::parse("agent-a").unwrap()
}

fn agent_b() -> AgentId {
    AgentId::parse("agent-b").unwrap()
}

fn key(text: &str) -> IdempotencyKey {
    IdempotencyKey::parse(text).unwrap()
}

fn entry(key: &str, agent: AgentId, request_hash: &str, result: Value) -> IdempotencyEntry {
    IdempotencyEntry::new(
        IdempotencyRecord {
            key: key.to_string(),
            agent_id: agent,
            method: "session.create".to_string(),
            request_hash: request_hash.to_string(),
            result_hash: result_hash(&result),
            expires_at: Timestamp::from_millis(100),
        },
        result,
    )
    .unwrap()
}

fn entry_at(key: &str, agent: AgentId, expires_at: i64) -> IdempotencyEntry {
    IdempotencyEntry::new(
        IdempotencyRecord {
            key: key.to_string(),
            agent_id: agent,
            method: "session.create".to_string(),
            request_hash: "h".to_string(),
            result_hash: result_hash(&json!(null)),
            expires_at: Timestamp::from_millis(expires_at),
        },
        json!(null),
    )
    .unwrap()
}

#[test]
fn a_put_result_reads_back() {
    let store = store();
    let entry = entry("k", agent_a(), "h", json!({"session_id": "s"}));
    store.put(entry.clone()).expect("put");
    let read = store
        .get(agent_a(), &key("k"))
        .expect("get")
        .expect("entry");
    assert_eq!(read.result(), entry.result());
    assert_eq!(read.record().request_hash, "h");
}

#[test]
fn the_same_key_is_independent_per_agent() {
    let store = store();
    store
        .put(entry("k", agent_a(), "h", json!({"a": 1})))
        .expect("a");
    store
        .put(entry("k", agent_b(), "h", json!({"b": 2})))
        .expect("b");
    assert_eq!(
        store
            .get(agent_a(), &key("k"))
            .expect("a")
            .expect("a")
            .result(),
        &json!({"a": 1})
    );
    assert_eq!(
        store
            .get(agent_b(), &key("k"))
            .expect("b")
            .expect("b")
            .result(),
        &json!({"b": 2})
    );
}

#[test]
fn purge_removes_only_expired_rows() {
    let store = store();
    store.put(entry_at("live", agent_a(), 10)).expect("live");
    store.put(entry_at("dead", agent_a(), 1)).expect("dead");
    assert_eq!(
        store
            .purge_expired(Timestamp::from_millis(5))
            .expect("purge"),
        1
    );
    assert!(store.get(agent_a(), &key("dead")).expect("dead").is_none());
    assert!(store.get(agent_a(), &key("live")).expect("live").is_some());
}

#[test]
fn the_idempotency_table_has_the_store_columns() {
    let index = SqliteIndex::open_in_memory().expect("index");
    assert!(table_exists(&index, "idempotency_keys"));
    for column in [
        "agent_id",
        "key",
        "method",
        "request_hash",
        "result_hash",
        "result_json",
        "expires_at",
    ] {
        assert!(has_column(&index, "idempotency_keys", column), "{column}");
    }
}
