#![allow(dead_code, unused_imports)]
//! `fs.edit` execution (spec 50 §3.2, §3.3, §4).
//!
//! The tests drive the executor end to end against a temporary workspace: the
//! argument ceilings, path resolution, the read baseline, the single whole-file
//! read shared by hashing and matching, the lease, the atomic commit, and the
//! post-edit bookkeeping.

use crate::support;

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rsia_core::tools::fs::{
    FsEditArgs, FsToolConfig, LeaseError, MAX_EDIT_FILE_BYTES, MAX_WRITE_BYTES, ReadRecord,
    ReadRecordStore, ReadStoreError, WriteLease, WriteOperation, WriteOutcome, execute_fs_edit,
    execute_fs_read, hash_bytes, write_baseline_record,
};
use rsia_extension::{CancelToken, Limits, ToolResult};
use rsia_protocol::{SessionId, Timestamp, ToolCallId, WorkspaceId};
use serde_json::Value;
use support::fs::{MemoryStore, RecordingLease, RecordingSink, call, canonical};

/// A tool configuration with the recording lease and sink wired in.
fn config_ports(
    root: &Path,
    store: Arc<dyn ReadRecordStore>,
    lease: &Arc<RecordingLease>,
    sink: &Arc<RecordingSink>,
) -> FsToolConfig {
    let mut config = support::fs::config_with(root, store);
    config.lease = lease.clone();
    config.notifier = sink.clone();
    config
}

/// A permissive workspace with observable lease and sink ports.
fn workspace(
    root: &Path,
    store: Arc<MemoryStore>,
) -> (Arc<RecordingLease>, Arc<RecordingSink>, FsToolConfig) {
    let lease = Arc::new(RecordingLease::permissive());
    let sink = Arc::new(RecordingSink::default());
    let config = config_ports(root, store, &lease, &sink);
    (lease, sink, config)
}

fn edit_args(path: &str, old: &str, new: &str, replace_all: bool) -> FsEditArgs {
    FsEditArgs {
        path: path.into(),
        old: old.into(),
        new: new.into(),
        replace_all: Some(replace_all),
        reason: None,
    }
}

fn execute_edit(config: &FsToolConfig, args: &FsEditArgs) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_edit(
        config,
        ToolCallId::new(),
        args,
        &support::fs::ctx(&limits, &cancel),
    )
    .unwrap()
}

fn edit(config: &FsToolConfig, path: &str, old: &str, new: &str) -> ToolResult {
    execute_edit(config, &edit_args(path, old, new, false))
}

fn read_whole(config: &FsToolConfig, path: &str) {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let result = execute_fs_read(
        config,
        ToolCallId::new(),
        &call(path),
        &support::fs::ctx(&limits, &cancel),
    )
    .unwrap();
    assert!(!result.is_error, "read failed: {}", result.output);
}

fn outcome(result: &ToolResult) -> WriteOutcome {
    assert!(!result.is_error, "edit failed: {}", result.output);
    serde_json::from_str(&result.output).unwrap()
}

fn failure(result: &ToolResult) -> Value {
    assert!(
        result.is_error,
        "edit unexpectedly succeeded: {}",
        result.output
    );
    serde_json::from_str(&result.output).unwrap()
}

fn seed_record(
    config: &FsToolConfig,
    store: &MemoryStore,
    session: SessionId,
    path: &str,
    bytes: &[u8],
) -> ReadRecord {
    let record = write_baseline_record(
        session,
        config.workspace_id.clone(),
        path,
        &hash_bytes(bytes),
        bytes,
        Timestamp::from_millis(42),
    );
    store.upsert(&record).unwrap();
    record
}

fn no_temp_files(dir: &Path) -> bool {
    fs::read_dir(dir).unwrap().all(|entry| {
        !entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .contains(".rsia-")
    })
}

#[test]
fn edit_requires_a_prior_complete_read() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old line\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let error = failure(&edit(&config, "a.txt", "old", "new"));

    assert_eq!(error["error"]["code"], "file_not_read");
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old line\n");
}

#[test]
fn a_child_maps_a_missing_baseline_to_stale_read() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old line\n").unwrap();
    let (_lease, _sink, mut config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    config.missing_baseline_is_stale = true;

    let error = failure(&edit(&config, "a.txt", "old", "new"));

    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(
        error["error"]["details"]["path"],
        canonical(tmp.path(), "a.txt")
    );
    assert!(
        error["error"]["details"].get("current_hash").is_none(),
        "the losing child has no current hash to report"
    );
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old line\n");
}

#[test]
fn edit_on_a_missing_file_returns_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let error = failure(&edit(&config, "missing.txt", "old", "new"));

    assert_eq!(error["error"]["code"], "not_found");
    assert_eq!(error["error"]["details"]["path"], "missing.txt");
    assert!(lease.acquired().is_empty());
    assert!(!tmp.path().join("missing.txt").exists());
}

/// A lease that removes the target as soon as it is acquired, reproducing a
/// target that vanishes after resolution and before the whole-file read.
struct DeletingLease {
    target: PathBuf,
}

impl WriteLease for DeletingLease {
    fn acquire(
        &self,
        _workspace: WorkspaceId,
        _checkout_root: Option<&str>,
        _session: SessionId,
    ) -> Result<(), LeaseError> {
        fs::remove_file(&self.target).unwrap();
        Ok(())
    }
}

#[test]
fn edit_whose_target_vanishes_after_resolution_is_stale_not_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let target = tmp.path().join("a.txt");
    fs::write(&target, b"old line\n").unwrap();
    let canonical_path = canonical(tmp.path(), "a.txt");
    let sink = Arc::new(RecordingSink::default());
    let mut config = config_ports(
        tmp.path(),
        Arc::new(MemoryStore::default()),
        &Arc::new(RecordingLease::permissive()),
        &sink,
    );
    config.lease = Arc::new(DeletingLease {
        target: target.clone(),
    });

    let error = failure(&edit(&config, "a.txt", "old", "new"));

    // The target existed at resolution, so the vanished target is the write
    // race `fs.write` reports as `StaleRead`, not a missing argument path.
    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(error["error"]["details"]["current_hash"], Value::Null);
    assert_eq!(error["error"]["details"]["path"], canonical_path);
    assert!(!target.exists());
    assert!(no_temp_files(tmp.path()));
}

#[test]
fn edit_rejects_an_empty_or_unchanged_old() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old line\n").unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let empty = failure(&edit(&config, "a.txt", "", "new"));
    assert_eq!(empty["error"]["code"], "invalid_params");
    assert_eq!(empty["error"]["details"]["field"], "old");

    let unchanged = failure(&edit(&config, "a.txt", "same", "same"));
    assert_eq!(unchanged["error"]["code"], "invalid_params");
    assert_eq!(unchanged["error"]["details"]["field"], "old");

    assert!(lease.acquired().is_empty());
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old line\n");
}

#[test]
fn edit_replaces_a_unique_match_and_rebuilds_the_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"alpha\nbeta\ngamma\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::clone(&store));
    read_whole(&config, "a.txt");

    let result = edit(&config, "a.txt", "beta", "BETA");
    let edited = outcome(&result);

    assert_eq!(edited.operation, WriteOperation::Update);
    assert!(edited.changed);
    assert!(edited.baseline_updated);
    assert_eq!(edited.path, canonical(tmp.path(), "a.txt"));
    assert_eq!(edited.old_hash, Some(hash_bytes(b"alpha\nbeta\ngamma\n")));
    assert_eq!(edited.new_hash, hash_bytes(b"alpha\nBETA\ngamma\n"));
    assert_eq!(edited.bytes_written, b"alpha\nBETA\ngamma\n".len());
    assert_eq!(
        fs::read(tmp.path().join("a.txt")).unwrap(),
        b"alpha\nBETA\ngamma\n"
    );

    let own = store
        .get(config.session_id, &edited.path)
        .unwrap()
        .expect("the editor keeps a baseline");
    assert_eq!(own.content_hash, edited.new_hash);
    assert!(own.coverage.complete);
    assert_eq!(own.coverage.ranges, vec![(1, 3)]);
    assert_eq!(own.coverage.total_lines, 3);
    assert!(no_temp_files(tmp.path()));
}

#[test]
fn edit_with_duplicate_matches_fails_without_replace_all() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"x\nx\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");

    let error = failure(&edit(&config, "a.txt", "x", "y"));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "old");
    assert_eq!(error["error"]["details"]["match_count"], 2);
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"x\nx\n");
}

#[test]
fn replace_all_rewrites_every_match() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"aa aa aa\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");

    let edited = outcome(&execute_edit(
        &config,
        &edit_args("a.txt", "aa", "bb", true),
    ));

    assert_eq!(edited.operation, WriteOperation::Update);
    assert!(edited.changed);
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"bb bb bb\n");
}

#[test]
fn edit_preserves_bom_and_crlf() {
    let tmp = tempfile::tempdir().unwrap();
    let original = b"\xEF\xBB\xBFa\r\nb\r\n";
    let expected = b"\xEF\xBB\xBFa\r\nc\r\nd\r\n";
    fs::write(tmp.path().join("a.txt"), original).unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");

    let edited = outcome(&edit(&config, "a.txt", "b", "c\nd"));

    assert_eq!(edited.new_hash, hash_bytes(expected));
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), expected);
}

/// A [`ReadRecordStore`] that rewrites the target inside `get`.
///
/// The rewrite happens after the executor's one whole-file read and before the
/// match, so a second read for matching would observe the external bytes.
struct RewritingStore {
    rows: MemoryStore,
    target: String,
    external: Vec<u8>,
    rewrote: Mutex<bool>,
}

impl RewritingStore {
    fn new(target: String, external: Vec<u8>) -> Self {
        Self {
            rows: MemoryStore::default(),
            target,
            external,
            rewrote: Mutex::new(false),
        }
    }
}

impl ReadRecordStore for RewritingStore {
    fn get(&self, session: SessionId, path: &str) -> Result<Option<ReadRecord>, ReadStoreError> {
        let mut rewrote = self.rewrote.lock().unwrap();
        if !*rewrote && path == self.target {
            fs::write(&self.target, &self.external).unwrap();
            *rewrote = true;
        }
        drop(rewrote);
        self.rows.get(session, path)
    }

    fn upsert(&self, record: &ReadRecord) -> Result<(), ReadStoreError> {
        self.rows.upsert(record)
    }

    fn delete(&self, session: SessionId, path: &str) -> Result<(), ReadStoreError> {
        self.rows.delete(session, path)
    }

    fn delete_others(
        &self,
        workspace: WorkspaceId,
        path: &str,
        keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        self.rows.delete_others(workspace, path, keep)
    }
}

#[test]
fn edit_uses_one_read_for_hash_and_matching() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    fs::write(&path, b"original line\n").unwrap();
    let canonical_path = canonical(tmp.path(), "a.txt");
    let external = b"rewritten externally\n".to_vec();
    let store = Arc::new(RewritingStore::new(
        canonical_path.clone(),
        external.clone(),
    ));
    let lease = Arc::new(RecordingLease::permissive());
    let sink = Arc::new(RecordingSink::default());
    let config = config_ports(tmp.path(), store, &lease, &sink);
    let seeded = write_baseline_record(
        config.session_id,
        config.workspace_id.clone(),
        &canonical_path,
        &hash_bytes(b"original line\n"),
        b"original line\n",
        Timestamp::from_millis(42),
    );
    config.store.upsert(&seeded).unwrap();

    let error = failure(&edit(&config, "a.txt", "original", "edited"));

    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(fs::read(&path).unwrap(), external);
    assert!(no_temp_files(tmp.path()));
}

#[test]
fn edit_result_over_the_limits_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    // The replacement body ceiling is checked before any path work.
    let oversized_new = "x".repeat(MAX_WRITE_BYTES + 1);
    let error = failure(&edit(&config, "does/not/matter.txt", "old", &oversized_new));
    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "new");
    assert_eq!(error["error"]["details"]["max_bytes"], MAX_WRITE_BYTES);
    assert!(lease.acquired().is_empty());

    // A target over the edit ceiling is rejected by the one whole-file read,
    // after the lease and before matching or the commit.
    let path = tmp.path().join("huge.txt");
    let file = fs::File::create(&path).unwrap();
    file.set_len(MAX_EDIT_FILE_BYTES as u64 + 1).unwrap();
    drop(file);
    let error = failure(&edit(&config, "huge.txt", "old", "new"));
    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "path");
    assert_eq!(error["error"]["details"]["max_bytes"], MAX_EDIT_FILE_BYTES);
    assert_eq!(lease.acquired().len(), 1);
}

#[test]
fn edit_invalidates_other_sessions_and_emits_one_event_each() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"one\ntwo\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let (_lease, sink, config) = workspace(tmp.path(), Arc::clone(&store));
    read_whole(&config, "a.txt");
    let path = canonical(tmp.path(), "a.txt");
    let first = SessionId::new();
    let second = SessionId::new();
    seed_record(&config, &store, first, &path, b"one\ntwo\n");
    seed_record(&config, &store, second, &path, b"one\ntwo\n");

    let edited = outcome(&edit(&config, "a.txt", "two", "TWO"));

    assert!(edited.baseline_updated);
    assert!(store.get(first, &path).unwrap().is_none());
    assert!(store.get(second, &path).unwrap().is_none());
    let own = store
        .get(config.session_id, &path)
        .unwrap()
        .expect("the editor keeps a baseline");
    assert_eq!(own.content_hash, edited.new_hash);
    let mut changes = sink.changes();
    changes.sort_by_key(|(session, _)| *session);
    let mut expected = vec![(first, path.clone()), (second, path)];
    expected.sort_by_key(|(session, _)| *session);
    assert_eq!(changes, expected);
}

#[test]
fn edit_on_a_directory_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("dir")).unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let error = failure(&edit(&config, "dir", "old", "new"));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert!(lease.acquired().is_empty());
    assert!(tmp.path().join("dir").is_dir());
}

#[cfg(unix)]
#[test]
fn edit_writes_through_a_symlink_inside_the_root() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("real.txt"), b"before\n").unwrap();
    symlink(tmp.path().join("real.txt"), tmp.path().join("link.txt")).unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "link.txt");

    let edited = outcome(&edit(&config, "link.txt", "before", "after"));

    assert_eq!(edited.path, canonical(tmp.path(), "real.txt"));
    assert!(
        fs::symlink_metadata(tmp.path().join("link.txt"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(tmp.path().join("real.txt")).unwrap(), b"after\n");
}
