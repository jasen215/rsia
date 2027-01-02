#![allow(dead_code, unused_imports)]
//! `fs.write` execution and post-write bookkeeping (spec 50 §4).
//!
//! The tests drive the executor end to end against a temporary workspace: path
//! resolution, the read baseline, the lease, the per-file lock, the atomic
//! commit, and the follow-up `file_reads` rewrite.

use crate::support;

use std::fs;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Barrier, Mutex};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{
    FsRoots, FsToolConfig, FsWriteArgs, MAX_WRITE_BYTES, ReadRecord, ReadRecordStore,
    ReadStoreError, WriteOperation, WriteOutcome, execute_fs_read, execute_fs_write, hash_bytes,
    write_baseline_record,
};
use rsia_extension::{CancelToken, Limits, ToolResult};
use rsia_protocol::{RootMode, SessionId, Timestamp, ToolCallId, WorkspaceId};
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

fn write_args(path: &str, content: &str) -> FsWriteArgs {
    FsWriteArgs {
        path: path.into(),
        content: content.into(),
        create_only: None,
        force_write: None,
        reason: None,
    }
}

fn write(config: &FsToolConfig, path: &str, content: &str) -> ToolResult {
    execute_write(config, &write_args(path, content))
}

fn execute_write(config: &FsToolConfig, args: &FsWriteArgs) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_write(
        config,
        ToolCallId::new(),
        args,
        &support::fs::ctx(&limits, &cancel),
    )
    .unwrap()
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
    assert!(!result.is_error, "write failed: {}", result.output);
    serde_json::from_str(&result.output).unwrap()
}

fn failure(result: &ToolResult) -> Value {
    assert!(
        result.is_error,
        "write unexpectedly succeeded: {}",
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
fn an_unread_existing_file_returns_file_not_read() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let result = write(&config, "a.txt", "new\n");

    let error = failure(&result);
    assert_eq!(error["error"]["code"], "file_not_read");
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn a_child_maps_a_missing_baseline_to_stale_read() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (_lease, _sink, mut config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    config.missing_baseline_is_stale = true;

    let result = write(&config, "a.txt", "new\n");

    let error = failure(&result);
    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(
        error["error"]["details"]["path"],
        canonical(tmp.path(), "a.txt")
    );
    assert!(
        error["error"]["details"].get("current_hash").is_none(),
        "the losing child has no current hash to report"
    );
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn a_file_changed_after_read_returns_stale_read_with_the_current_hash() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");
    fs::write(tmp.path().join("a.txt"), b"moved on\n").unwrap();

    let result = write(&config, "a.txt", "new\n");

    let error = failure(&result);
    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(
        error["error"]["details"]["current_hash"],
        hash_bytes(b"moved on\n")
    );
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"moved on\n");
}

#[test]
fn a_new_file_is_created_with_parent_directories() {
    let tmp = tempfile::tempdir().unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let result = write(&config, "nested/dir/a.txt", "hello\n");

    let written = outcome(&result);
    assert_eq!(written.operation, WriteOperation::Create);
    assert!(written.changed);
    assert!(written.baseline_updated);
    assert_eq!(written.bytes_written, 6);
    assert_eq!(written.new_hash, hash_bytes(b"hello\n"));
    assert!(tmp.path().join("nested/dir").is_dir());
    assert_eq!(
        fs::read(tmp.path().join("nested/dir/a.txt")).unwrap(),
        b"hello\n"
    );
}

#[test]
fn a_partial_read_does_not_authorize_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"1\n2\n3\n").unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let mut partial = call("a.txt");
    partial.start_line = Some(1);
    partial.end_line = Some(1);
    execute_fs_read(
        &config,
        ToolCallId::new(),
        &partial,
        &support::fs::ctx(&limits, &cancel),
    )
    .unwrap();

    let blocked = failure(&write(&config, "a.txt", "4\n5\n6\n"));
    assert_eq!(blocked["error"]["code"], "tool_failed");
    assert_eq!(blocked["error"]["details"]["reason"], "read_incomplete");
    assert_eq!(
        blocked["error"]["details"]["ranges"],
        serde_json::json!([[1, 1]])
    );
    assert_eq!(blocked["error"]["details"]["total_lines"], 3);

    read_whole(&config, "a.txt");
    let written = outcome(&write(&config, "a.txt", "4\n5\n6\n"));
    assert_eq!(written.operation, WriteOperation::Update);
    assert_eq!(lease.acquired().len(), 2);
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"4\n5\n6\n");
}

#[test]
fn a_redacted_or_lossy_read_does_not_authorize_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("redacted.txt"), b"red\n").unwrap();
    fs::write(tmp.path().join("lossy.txt"), b"lossy\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::clone(&store));

    let mut redacted = seed_record(
        &config,
        &store,
        config.session_id,
        &canonical(tmp.path(), "redacted.txt"),
        b"red\n",
    );
    redacted.coverage.redacted = true;
    store.upsert(&redacted).unwrap();
    let mut lossy = seed_record(
        &config,
        &store,
        config.session_id,
        &canonical(tmp.path(), "lossy.txt"),
        b"lossy\n",
    );
    lossy.coverage.lossy = true;
    store.upsert(&lossy).unwrap();

    let blocked = failure(&write(&config, "redacted.txt", "new\n"));
    assert_eq!(blocked["error"]["details"]["reason"], "read_incomplete");
    assert_eq!(blocked["error"]["details"]["redacted"], true);
    assert_eq!(fs::read(tmp.path().join("redacted.txt")).unwrap(), b"red\n");

    let blocked = failure(&write(&config, "lossy.txt", "new\n"));
    assert_eq!(blocked["error"]["details"]["reason"], "read_incomplete");
    assert_eq!(blocked["error"]["details"]["lossy"], true);
    assert_eq!(fs::read(tmp.path().join("lossy.txt")).unwrap(), b"lossy\n");
}

#[test]
fn a_successful_write_rebuilds_the_baseline_and_invalidates_others() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let (_lease, sink, config) = workspace(tmp.path(), Arc::clone(&store));
    read_whole(&config, "a.txt");
    let path = canonical(tmp.path(), "a.txt");
    let other = SessionId::new();
    seed_record(&config, &store, other, &path, b"old\n");

    let written = outcome(&write(&config, "a.txt", "new\n"));

    assert!(written.baseline_updated);
    let own = store
        .get(config.session_id, &path)
        .unwrap()
        .expect("the writer keeps a baseline");
    assert_eq!(own.content_hash, hash_bytes(b"new\n"));
    assert!(own.coverage.complete);
    assert!(!own.coverage.redacted);
    assert!(!own.coverage.lossy);
    assert_eq!(own.coverage.ranges, vec![(1, 1)]);
    assert_eq!(own.coverage.total_lines, 1);
    assert_eq!(own.workspace_id, config.workspace_id);
    assert!(store.get(other, &path).unwrap().is_none());
    assert_eq!(sink.changes(), vec![(other, path)]);
}

#[test]
fn force_write_skips_the_read_baseline() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let mut args = write_args("a.txt", "new\n");
    args.force_write = Some(true);
    let written = outcome(&execute_write(&config, &args));

    assert_eq!(written.operation, WriteOperation::Update);
    assert_eq!(written.old_hash, Some(hash_bytes(b"old\n")));
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"new\n");
}

#[cfg(unix)]
#[test]
fn force_write_on_an_unreadable_file_still_writes_with_no_old_hash() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("a.txt");
    fs::write(&path, b"old\n").unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o000)).unwrap();
    // Under root, mode bits do not deny access; the premise of this test does
    // not hold, so skip instead of asserting a behavior root cannot exercise.
    if fs::read(&path).is_ok() {
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        eprintln!("skipping: running with permissions that ignore mode 0o000");
        return;
    }

    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let mut args = write_args("a.txt", "new\n");
    args.force_write = Some(true);
    let result = execute_write(&config, &args);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();

    let written = outcome(&result);
    assert_eq!(written.operation, WriteOperation::Update);
    assert_eq!(written.old_hash, None);
    assert_eq!(fs::read(&path).unwrap(), b"new\n");
}

#[test]
fn force_write_on_a_missing_file_is_invalid_params_before_the_lease() {
    let tmp = tempfile::tempdir().unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let mut args = write_args("missing.txt", "new\n");
    args.force_write = Some(true);

    let error = failure(&execute_write(&config, &args));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "force_write");
    assert!(lease.acquired().is_empty());
    assert!(!tmp.path().join("missing.txt").exists());
}

#[test]
fn force_write_with_create_only_is_invalid_params_before_the_lease() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let mut args = write_args("a.txt", "new\n");
    args.force_write = Some(true);
    args.create_only = Some(true);

    let error = failure(&execute_write(&config, &args));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "force_write");
    assert!(lease.acquired().is_empty());
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn create_only_on_an_existing_file_returns_already_exists_without_a_lease() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let mut args = write_args("a.txt", "new\n");
    args.create_only = Some(true);

    let error = failure(&execute_write(&config, &args));

    assert_eq!(error["error"]["code"], "conflict");
    assert_eq!(error["error"]["details"]["reason"], "already_exists");
    assert!(lease.acquired().is_empty());
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn a_read_only_root_is_forbidden_without_a_lease() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let (lease, _sink, mut config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    config.roots = FsRoots::new(vec![WorkspaceRoot {
        path: tmp.path().to_path_buf(),
        mode: RootMode::Ro,
        primary: true,
    }]);

    let error = failure(&write(&config, "a.txt", "new\n"));

    assert_eq!(error["error"]["code"], "forbidden");
    assert!(lease.acquired().is_empty());
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn a_special_target_never_reaches_commit() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir(tmp.path().join("dir")).unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let error = failure(&write(&config, "dir", "new\n"));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert!(lease.acquired().is_empty());
    assert!(tmp.path().join("dir").is_dir());
}

#[cfg(unix)]
#[test]
fn a_symlink_inside_the_root_is_written_through_and_preserved() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("real.txt"), b"old\n").unwrap();
    symlink(tmp.path().join("real.txt"), tmp.path().join("link.txt")).unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "link.txt");

    let written = outcome(&write(&config, "link.txt", "new\n"));

    assert_eq!(written.path, canonical(tmp.path(), "real.txt"));
    assert!(
        fs::symlink_metadata(tmp.path().join("link.txt"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert_eq!(fs::read(tmp.path().join("real.txt")).unwrap(), b"new\n");
}

#[test]
fn writing_one_hard_link_leaves_the_other_on_the_old_inode() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    fs::hard_link(tmp.path().join("a.txt"), tmp.path().join("b.txt")).unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");

    let written = outcome(&write(&config, "a.txt", "new\n"));

    assert_eq!(written.operation, WriteOperation::Update);
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"new\n");
    assert_eq!(fs::read(tmp.path().join("b.txt")).unwrap(), b"old\n");
}

#[test]
fn identical_content_is_unchanged_and_sends_no_event() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"same\n").unwrap();
    let (lease, sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    read_whole(&config, "a.txt");
    let acquisitions_before = lease.acquired().len();

    let written = outcome(&write(&config, "a.txt", "same\n"));

    assert_eq!(written.operation, WriteOperation::Unchanged);
    assert!(!written.changed);
    assert_eq!(written.bytes_written, 0);
    assert!(written.baseline_updated);
    assert_eq!(written.new_hash, hash_bytes(b"same\n"));
    assert_eq!(lease.acquired().len(), acquisitions_before + 1);
    assert!(sink.changes().is_empty());
    assert!(no_temp_files(tmp.path()));
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"same\n");
}

/// A store whose upserts always fail but whose reads succeed.
#[derive(Default)]
struct FailingUpsertStore {
    rows: MemoryStore,
}

impl ReadRecordStore for FailingUpsertStore {
    fn get(&self, session: SessionId, path: &str) -> Result<Option<ReadRecord>, ReadStoreError> {
        self.rows.get(session, path)
    }

    fn upsert(&self, _record: &ReadRecord) -> Result<(), ReadStoreError> {
        Err(ReadStoreError::Backend {
            detail: "upsert unavailable".into(),
        })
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
fn a_failed_baseline_update_still_returns_success_and_the_next_write_fails_closed() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let store: Arc<dyn ReadRecordStore> = Arc::new(FailingUpsertStore::default());
    let lease = Arc::new(RecordingLease::permissive());
    let sink = Arc::new(RecordingSink::default());
    let config = config_ports(tmp.path(), store, &lease, &sink);

    let mut args = write_args("a.txt", "new\n");
    args.force_write = Some(true);
    let written = outcome(&execute_write(&config, &args));
    assert!(!written.baseline_updated);
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"new\n");

    let error = failure(&write(&config, "a.txt", "third\n"));
    assert_eq!(error["error"]["code"], "file_not_read");
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"new\n");
}

#[test]
fn content_over_the_write_ceiling_is_rejected_before_the_path() {
    let tmp = tempfile::tempdir().unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let content = "a".repeat(MAX_WRITE_BYTES + 1);

    let error = failure(&write(&config, "does/not/matter.txt", &content));

    assert_eq!(error["error"]["code"], "invalid_params");
    assert_eq!(error["error"]["details"]["field"], "content");
    assert_eq!(error["error"]["details"]["max_bytes"], MAX_WRITE_BYTES);
    assert!(lease.acquired().is_empty());
}

#[test]
fn lease_conflict_returns_workspace_busy_with_the_holder() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let holder = SessionId::new();
    let expires_at = Timestamp::from_millis(9_000);
    let lease = Arc::new(RecordingLease::denying(Some(holder), Some(expires_at)));
    let sink = Arc::new(RecordingSink::default());
    let config = config_ports(tmp.path(), Arc::new(MemoryStore::default()), &lease, &sink);

    let error = failure(&write(&config, "a.txt", "new\n"));

    assert_eq!(error["error"]["code"], "workspace_busy");
    assert_eq!(
        error["error"]["details"]["holder_session_id"],
        serde_json::to_value(holder).unwrap()
    );
    assert_eq!(
        error["error"]["details"]["expires_at"],
        expires_at.as_millis()
    );
    assert!(
        error["error"]["details"]["expires_at_iso"].is_string(),
        "{error}"
    );
    assert!(error["error"]["details"].get("checkout_root").is_none());
    assert_eq!(
        error["error"]["details"]["hint"],
        "another session holds the workspace write lease; wait for its turn to end or use a separate workspace"
    );
    assert_eq!(fs::read(tmp.path().join("a.txt")).unwrap(), b"old\n");
}

#[test]
fn a_write_inside_a_git_checkout_passes_its_root_to_the_lease() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join(".git")).unwrap();
    fs::write(repo.join(".git").join("HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::create_dir_all(repo.join("src")).unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let result = write(&config, "repo/src/a.txt", "hello\n");
    outcome(&result);

    let checkout = fs::canonicalize(&repo)
        .unwrap()
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        lease.acquired(),
        vec![(
            config.workspace_id.clone(),
            Some(checkout),
            config.session_id
        )]
    );
}

#[test]
fn a_write_outside_every_checkout_passes_no_checkout() {
    let tmp = tempfile::tempdir().unwrap();
    let (lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));

    let result = write(&config, "a.txt", "hello\n");
    outcome(&result);

    assert_eq!(
        lease.acquired(),
        vec![(config.workspace_id.clone(), None, config.session_id)]
    );
}

#[test]
fn a_read_record_with_changed_hash_and_incomplete_flags_returns_stale_read() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::clone(&store));
    let path = canonical(tmp.path(), "a.txt");
    let mut record = seed_record(&config, &store, config.session_id, &path, b"old\n");
    record.coverage.complete = false;
    record.coverage.ranges = vec![(1, 1)];
    record.coverage.redacted = true;
    store.upsert(&record).unwrap();
    fs::write(tmp.path().join("a.txt"), b"moved on\n").unwrap();

    let error = failure(&write(&config, "a.txt", "new\n"));

    assert_eq!(error["error"]["code"], "stale_read");
    assert_eq!(
        error["error"]["details"]["current_hash"],
        hash_bytes(b"moved on\n")
    );
}

/// A store that records the content hash returned by every `get`.
#[derive(Default)]
struct RecordingGetStore {
    rows: MemoryStore,
    gets: Mutex<Vec<Option<String>>>,
}

impl RecordingGetStore {
    /// The hashes seen by every `get`, in call order.
    fn gets(&self) -> Vec<Option<String>> {
        self.gets.lock().unwrap().clone()
    }
}

impl ReadRecordStore for RecordingGetStore {
    fn get(&self, session: SessionId, path: &str) -> Result<Option<ReadRecord>, ReadStoreError> {
        let record = self.rows.get(session, path)?;
        self.gets
            .lock()
            .unwrap()
            .push(record.as_ref().map(|record| record.content_hash.clone()));
        Ok(record)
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
fn two_writes_to_the_same_file_leave_one_complete_content() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"start\n").unwrap();
    let store = Arc::new(RecordingGetStore::default());
    let lease = Arc::new(RecordingLease::permissive());
    let sink = Arc::new(RecordingSink::default());
    let store_dyn: Arc<dyn ReadRecordStore> = store.clone();
    let config = Arc::new(config_ports(tmp.path(), store_dyn, &lease, &sink));
    let path = canonical(tmp.path(), "a.txt");
    // One complete read record for the session, so both writes pass the
    // non-force baseline gate.
    let seeded = write_baseline_record(
        config.session_id,
        config.workspace_id.clone(),
        &path,
        &hash_bytes(b"start\n"),
        b"start\n",
        Timestamp::from_millis(42),
    );
    config.store.upsert(&seeded).unwrap();

    let start = Arc::new(Barrier::new(2));
    let first = "first\n".repeat(8 * 1024);
    let second = "second\n".repeat(8 * 1024);
    let mut threads = Vec::new();
    for content in [first.clone(), second.clone()] {
        let config = Arc::clone(&config);
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            let limits = Limits::new(30_000, 64 * 1024);
            let cancel = CancelToken::new();
            let args = write_args("a.txt", &content);
            start.wait();
            let result = execute_fs_write(
                &config,
                ToolCallId::new(),
                &args,
                &support::fs::ctx(&limits, &cancel),
            )
            .unwrap();
            (result.is_error, result.output)
        }));
    }
    for thread in threads {
        let (is_error, output) = thread.join().unwrap();
        assert!(!is_error, "write failed: {output}");
    }

    let final_bytes = fs::read(tmp.path().join("a.txt")).unwrap();
    assert!(
        final_bytes == first.as_bytes() || final_bytes == second.as_bytes(),
        "final content is not one whole input"
    );
    // Whichever write landed last, the other writer's content was the baseline
    // it saw. Without the per-file lock both `get`s see `start\n` instead.
    let second_writer_baseline = if final_bytes == first.as_bytes() {
        hash_bytes(second.as_bytes())
    } else {
        hash_bytes(first.as_bytes())
    };
    let gets = store.gets();
    assert_eq!(
        gets.len(),
        2,
        "each write consults the baseline once: {gets:?}"
    );
    assert!(
        gets.contains(&Some(hash_bytes(b"start\n"))),
        "the first writer saw the seeded baseline: {gets:?}"
    );
    assert!(
        gets.contains(&Some(second_writer_baseline)),
        "the second writer saw the first writer's rebuilt baseline: {gets:?}"
    );
    assert!(no_temp_files(tmp.path()));
}

#[test]
fn two_force_writes_to_the_same_file_leave_one_complete_content() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"start\n").unwrap();
    let (_lease, _sink, config) = workspace(tmp.path(), Arc::new(MemoryStore::default()));
    let config = Arc::new(config);
    let start = Arc::new(Barrier::new(2));
    let first = "first\n".repeat(8 * 1024);
    let second = "second\n".repeat(8 * 1024);

    let mut threads = Vec::new();
    for content in [first.clone(), second.clone()] {
        let config = Arc::clone(&config);
        let start = Arc::clone(&start);
        threads.push(std::thread::spawn(move || {
            let limits = Limits::new(30_000, 64 * 1024);
            let cancel = CancelToken::new();
            let mut args = write_args("a.txt", &content);
            args.force_write = Some(true);
            start.wait();
            let result = execute_fs_write(
                &config,
                ToolCallId::new(),
                &args,
                &support::fs::ctx(&limits, &cancel),
            )
            .unwrap();
            assert!(!result.is_error, "write failed: {}", result.output);
        }));
    }
    for thread in threads {
        thread.join().unwrap();
    }

    let final_bytes = fs::read(tmp.path().join("a.txt")).unwrap();
    assert!(
        final_bytes == first.as_bytes() || final_bytes == second.as_bytes(),
        "final content is not one whole input"
    );
    assert!(no_temp_files(tmp.path()));
}
