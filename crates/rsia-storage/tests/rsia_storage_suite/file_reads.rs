#![allow(dead_code, unused_imports)]
use std::sync::Arc;

use rsia_core::tools::fs::{ReadCoverage, ReadRecord, ReadRecordStore, ReadStoreError};
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use rsia_storage::{SqliteIndex, SqliteReadRecordStore};

fn record(session: SessionId, hash: &str, ranges: Vec<(u32, u32)>) -> ReadRecord {
    ReadRecord {
        session_id: session,
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        canonical_path: "/ws/a.txt".into(),
        content_hash: hash.into(),
        coverage: ReadCoverage {
            version: 1,
            ranges,
            total_lines: 10,
            file_bytes: 100,
            complete: true,
            redacted: false,
            lossy: false,
        },
        read_at: Timestamp::from_millis(7),
    }
}

#[test]
fn a_record_round_trips_with_the_v1_json_object() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let store = SqliteReadRecordStore::new(index.clone());
    let session = SessionId::new();
    store
        .upsert(&record(session, "a".repeat(64).as_str(), vec![(1, 10)]))
        .unwrap();
    let loaded = store.get(session, "/ws/a.txt").unwrap().unwrap();
    assert_eq!(loaded.coverage.ranges, vec![(1, 10)]);
    assert!(loaded.coverage.complete);
    let json: String = index.with_connection(|conn| {
        conn.query_row("SELECT ranges_json FROM file_reads", [], |row| row.get(0))
            .unwrap()
    });
    assert!(json.starts_with(r#"{"v":1,"ranges":[[1,10]]"#));
}

#[test]
fn an_upsert_replaces_the_hash_and_ranges_for_the_same_session_and_path() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let store = SqliteReadRecordStore::new(index);
    let session = SessionId::new();
    store
        .upsert(&record(session, "a".repeat(64).as_str(), vec![(1, 5)]))
        .unwrap();
    store
        .upsert(&record(session, "b".repeat(64).as_str(), vec![(6, 10)]))
        .unwrap();
    let loaded = store.get(session, "/ws/a.txt").unwrap().unwrap();
    assert_eq!(loaded.content_hash, "b".repeat(64));
    assert_eq!(loaded.coverage.ranges, vec![(6, 10)]);
}

#[test]
fn another_session_has_no_record() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let store = SqliteReadRecordStore::new(index);
    let first = SessionId::new();
    store
        .upsert(&record(first, "a".repeat(64).as_str(), vec![(1, 10)]))
        .unwrap();
    assert!(store.get(SessionId::new(), "/ws/a.txt").unwrap().is_none());
}

#[test]
fn delete_removes_only_the_named_session_and_path() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let store = SqliteReadRecordStore::new(index);
    let session = SessionId::new();
    let other = SessionId::new();
    store
        .upsert(&record(session, "a".repeat(64).as_str(), vec![(1, 10)]))
        .unwrap();
    store
        .upsert(&record(other, "a".repeat(64).as_str(), vec![(1, 10)]))
        .unwrap();

    store.delete(session, "/ws/a.txt").unwrap();
    assert!(store.get(session, "/ws/a.txt").unwrap().is_none());
    assert!(store.get(other, "/ws/a.txt").unwrap().is_some());
    // A second delete is a no-op, not an error.
    store.delete(session, "/ws/a.txt").unwrap();
}

#[test]
fn an_unknown_coverage_version_is_rejected() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let session = SessionId::new();
    let ranges_json = r#"{"v":2,"ranges":[[1,10]],"total_lines":10,"file_bytes":100,
        "complete":true,"redacted":false,"lossy":false}"#;
    index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO file_reads \
                 (session_id, workspace_id, path, content_hash, ranges_json, read_at) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    session.to_string(),
                    WorkspaceId::parse("workspace-a").unwrap().to_string(),
                    "/ws/a.txt",
                    "a".repeat(64),
                    ranges_json,
                    7i64,
                ],
            )
        })
        .unwrap();
    let store = SqliteReadRecordStore::new(index);
    assert!(matches!(
        store.get(session, "/ws/a.txt"),
        Err(ReadStoreError::Backend { .. })
    ));
}

#[test]
fn delete_others_removes_only_other_sessions_in_the_same_workspace() {
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let store = SqliteReadRecordStore::new(index);
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let other_workspace = WorkspaceId::parse("workspace-b").unwrap();
    let keep = SessionId::new();
    let other = SessionId::new();
    let elsewhere = SessionId::new();

    let mut keep_record = record(keep, "a".repeat(64).as_str(), vec![(1, 10)]);
    keep_record.workspace_id = workspace.clone();
    let mut other_record = record(other, "a".repeat(64).as_str(), vec![(1, 10)]);
    other_record.workspace_id = workspace.clone();
    let mut elsewhere_record = record(elsewhere, "a".repeat(64).as_str(), vec![(1, 10)]);
    elsewhere_record.workspace_id = other_workspace;
    for row in [&keep_record, &other_record, &elsewhere_record] {
        store.upsert(row).unwrap();
    }

    let removed = store.delete_others(workspace, "/ws/a.txt", keep).unwrap();

    assert_eq!(removed, vec![other]);
    assert!(store.get(keep, "/ws/a.txt").unwrap().is_some());
    assert!(store.get(other, "/ws/a.txt").unwrap().is_none());
    assert!(store.get(elsewhere, "/ws/a.txt").unwrap().is_some());
}
