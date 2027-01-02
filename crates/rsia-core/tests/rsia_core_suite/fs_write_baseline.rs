#![allow(dead_code, unused_imports)]
//! Read-baseline gate and post-write baseline record for `fs.write` (spec 50 §4).

use crate::support;

use rsia_core::tools::fs::{
    FsError, ReadCoverage, ReadRecord, ReadRecordStore, ReadStoreError, require_write_baseline,
    write_baseline_record,
};
use rsia_protocol::{SessionId, Timestamp, WorkspaceId};
use support::fs::MemoryStore;

const PATH: &str = "/workspace/a.txt";
const HASH_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HASH_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn record(session: SessionId, content_hash: &str, coverage: ReadCoverage) -> ReadRecord {
    ReadRecord {
        session_id: session,
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        canonical_path: PATH.into(),
        content_hash: content_hash.into(),
        coverage,
        read_at: Timestamp::from_millis(42),
    }
}

fn coverage(ranges: Vec<(u32, u32)>, total_lines: u32, complete: bool) -> ReadCoverage {
    ReadCoverage {
        version: 1,
        ranges,
        total_lines,
        file_bytes: 64,
        complete,
        redacted: false,
        lossy: false,
    }
}

fn complete(ranges: Vec<(u32, u32)>, total_lines: u32) -> ReadCoverage {
    coverage(ranges, total_lines, true)
}

/// A store whose lookup always fails, so the gate must fail closed.
struct FailingStore;

impl ReadRecordStore for FailingStore {
    fn get(
        &self,
        _session: SessionId,
        _canonical_path: &str,
    ) -> Result<Option<ReadRecord>, ReadStoreError> {
        Err(ReadStoreError::Backend {
            detail: "index unavailable".into(),
        })
    }

    fn upsert(&self, _record: &ReadRecord) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete(&self, _session: SessionId, _canonical_path: &str) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete_others(
        &self,
        _workspace: WorkspaceId,
        _canonical_path: &str,
        _keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        Ok(Vec::new())
    }
}

#[test]
fn no_record_returns_file_not_read() {
    let store = MemoryStore::default();
    let session = SessionId::new();

    let error = require_write_baseline(&store, session, PATH, HASH_A).unwrap_err();
    let details = error.details();

    match error {
        FsError::FileNotRead { path } => assert_eq!(path, PATH),
        other => panic!("unexpected error: {other:?}"),
    }
    assert!(
        details["hint"]
            .as_str()
            .is_some_and(|hint| !hint.is_empty())
    );
}

#[test]
fn a_matching_complete_unredacted_unlossy_record_authorizes_the_write() {
    let store = MemoryStore::default();
    let session = SessionId::new();
    store
        .upsert(&record(session, HASH_A, complete(vec![(1, 3)], 3)))
        .unwrap();

    assert_eq!(
        require_write_baseline(&store, session, PATH, HASH_A),
        Ok(())
    );
}

#[test]
fn a_changed_hash_returns_stale_read_before_incomplete_is_considered() {
    let store = MemoryStore::default();
    let session = SessionId::new();
    let partial = ReadCoverage {
        ranges: vec![(1, 1)],
        total_lines: 10,
        file_bytes: 64,
        complete: false,
        redacted: true,
        lossy: false,
        version: 1,
    };
    store.upsert(&record(session, HASH_A, partial)).unwrap();

    let error = require_write_baseline(&store, session, PATH, HASH_B).unwrap_err();

    match error {
        FsError::StaleRead { path, current_hash } => {
            assert_eq!(path, PATH);
            assert_eq!(current_hash.as_deref(), Some(HASH_B));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_matching_incomplete_record_returns_read_incomplete() {
    let store = MemoryStore::default();
    let session = SessionId::new();
    store
        .upsert(&record(session, HASH_A, coverage(vec![(1, 2)], 10, false)))
        .unwrap();

    let error = require_write_baseline(&store, session, PATH, HASH_A).unwrap_err();

    match error {
        FsError::ReadIncomplete {
            path,
            ranges,
            total_lines,
            redacted,
            lossy,
        } => {
            assert_eq!(path, PATH);
            assert_eq!(ranges, vec![(1, 2)]);
            assert_eq!(total_lines, 10);
            assert!(!redacted);
            assert!(!lossy);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_matching_redacted_or_lossy_record_returns_read_incomplete() {
    let store = MemoryStore::default();
    let session = SessionId::new();

    let redacted = ReadCoverage {
        redacted: true,
        ..complete(vec![(1, 3)], 3)
    };
    store.upsert(&record(session, HASH_A, redacted)).unwrap();
    match require_write_baseline(&store, session, PATH, HASH_A).unwrap_err() {
        FsError::ReadIncomplete {
            redacted, lossy, ..
        } => {
            assert!(redacted);
            assert!(!lossy);
        }
        other => panic!("unexpected error: {other:?}"),
    }

    let lossy = ReadCoverage {
        lossy: true,
        ..complete(vec![(1, 3)], 3)
    };
    store.upsert(&record(session, HASH_A, lossy)).unwrap();
    match require_write_baseline(&store, session, PATH, HASH_A).unwrap_err() {
        FsError::ReadIncomplete {
            redacted, lossy, ..
        } => {
            assert!(!redacted);
            assert!(lossy);
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn a_store_lookup_failure_fails_closed_as_file_not_read() {
    let error = require_write_baseline(&FailingStore, SessionId::new(), PATH, HASH_A).unwrap_err();

    match error {
        FsError::FileNotRead { path } => assert_eq!(path, PATH),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn the_post_write_record_is_a_complete_clean_baseline() {
    let session = SessionId::new();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let read_at = Timestamp::from_millis(7);

    let written =
        write_baseline_record(session, workspace.clone(), PATH, HASH_A, b"a\nb\n", read_at);
    assert_eq!(written.session_id, session);
    assert_eq!(written.workspace_id, workspace);
    assert_eq!(written.canonical_path, PATH);
    assert_eq!(written.content_hash, HASH_A);
    assert_eq!(written.read_at, read_at);
    assert_eq!(written.coverage.ranges, vec![(1, 2)]);
    assert_eq!(written.coverage.total_lines, 2);
    assert_eq!(written.coverage.file_bytes, 4);
    assert!(written.coverage.complete);
    assert!(!written.coverage.redacted);
    assert!(!written.coverage.lossy);

    let empty = write_baseline_record(session, workspace, PATH, HASH_A, b"", read_at);
    assert!(empty.coverage.ranges.is_empty());
    assert_eq!(empty.coverage.total_lines, 0);
    assert_eq!(empty.coverage.file_bytes, 0);
    assert!(empty.coverage.complete);
}
