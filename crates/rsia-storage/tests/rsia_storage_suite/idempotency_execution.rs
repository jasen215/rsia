#![allow(dead_code, unused_imports)]
use std::cell::Cell;

use rsia_protocol::{AgentId, ErrorCode, IdempotencyKey, Timestamp};
use rsia_storage::{IdempotencyStore, IdempotentCommand, MemoryIdempotencyStore, execute};
use serde_json::{Value, json};

fn agent() -> AgentId {
    AgentId::parse("agent-a").unwrap()
}

fn command<'a>(key: &'a IdempotencyKey, params: &'a Value) -> IdempotentCommand<'a> {
    IdempotentCommand {
        agent_id: agent(),
        key,
        method: "turn.start",
        params,
    }
}

#[test]
fn retry_returns_the_first_result_and_runs_the_command_once() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    let runs = Cell::new(0);
    let now = Timestamp::from_millis(1_000);
    let run = || {
        runs.set(runs.get() + 1);
        Ok(json!({"turn_id": "t1"}))
    };

    let first = execute(&store, now, &command(&key, &params), run).unwrap();
    let second = execute(
        &store,
        Timestamp::from_millis(1_001),
        &command(&key, &params),
        || panic!("a replay must not run the command"),
    )
    .unwrap();
    assert_eq!(first, json!({"turn_id": "t1"}));
    assert_eq!(second, first);
    assert_eq!(runs.get(), 1);
}

#[test]
fn changed_params_are_rejected_with_the_original_method() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let now = Timestamp::from_millis(1_000);
    execute(&store, now, &command(&key, &json!({"input": "hi"})), || {
        Ok(json!({"turn_id": "t1"}))
    })
    .unwrap();

    let error = execute(
        &store,
        now,
        &command(&key, &json!({"input": "bye"})),
        || panic!("a conflict must not run the command"),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::VersionConflict);
    assert_eq!(error.details.unwrap()["method"], "turn.start");
}

#[test]
fn failed_execution_writes_no_record() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    let now = Timestamp::from_millis(1_000);
    let runs = Cell::new(0);

    let error = execute(&store, now, &command(&key, &params), || {
        runs.set(runs.get() + 1);
        Err(rsia_protocol::DomainError::new(
            ErrorCode::ToolFailed,
            "tool failed",
        ))
    })
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::ToolFailed);
    assert!(store.get(agent(), &key).unwrap().is_none());

    let value = execute(&store, now, &command(&key, &params), || {
        runs.set(runs.get() + 1);
        Ok(json!({"turn_id": "t1"}))
    })
    .unwrap();
    assert_eq!(value, json!({"turn_id": "t1"}));
    assert_eq!(runs.get(), 2);
}

#[test]
fn expired_entry_executes_again_and_is_overwritten() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    let now = Timestamp::from_millis(1_000);
    execute(&store, now, &command(&key, &params), || {
        Ok(json!({"turn_id": "t1"}))
    })
    .unwrap();

    let later = Timestamp::from_millis(1_000 + rsia_protocol::IDEMPOTENCY_WINDOW_MS + 1);
    let value = execute(&store, later, &command(&key, &params), || {
        Ok(json!({"turn_id": "t2"}))
    })
    .unwrap();
    assert_eq!(value, json!({"turn_id": "t2"}));
    assert_eq!(
        store.get(agent(), &key).unwrap().unwrap().result(),
        &json!({"turn_id": "t2"})
    );
}

#[test]
fn same_key_under_another_agent_executes_independently() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    let now = Timestamp::from_millis(1_000);
    execute(&store, now, &command(&key, &params), || {
        Ok(json!({"turn_id": "t1"}))
    })
    .unwrap();

    let other = AgentId::parse("agent-f").unwrap();
    let other_command = IdempotentCommand {
        agent_id: other,
        ..command(&key, &params)
    };
    let value = execute(&store, now, &other_command, || Ok(json!({"turn_id": "t2"}))).unwrap();
    assert_eq!(value, json!({"turn_id": "t2"}));
}

#[test]
fn oversized_result_is_rejected_and_not_stored() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    let big = json!({ "blob": "x".repeat(rsia_protocol::MAX_RESULT_BYTES) });
    let error = execute(
        &store,
        Timestamp::from_millis(1_000),
        &command(&key, &params),
        || Ok(big.clone()),
    )
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation_);
    assert!(store.get(agent(), &key).unwrap().is_none());
}

#[test]
fn purge_expired_removes_only_expired_records() {
    let store = MemoryIdempotencyStore::new();
    let key = IdempotencyKey::parse("retry-1").unwrap();
    let params = json!({"input": "hi"});
    execute(
        &store,
        Timestamp::from_millis(1_000),
        &command(&key, &params),
        || Ok(json!({"turn_id": "t1"})),
    )
    .unwrap();
    assert_eq!(
        store
            .purge_expired(Timestamp::from_millis(1_000 + 599_999))
            .unwrap(),
        0
    );
    assert_eq!(
        store
            .purge_expired(Timestamp::from_millis(1_000 + 600_000))
            .unwrap(),
        1
    );
    assert!(store.get(agent(), &key).unwrap().is_none());
}
