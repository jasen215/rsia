#![allow(dead_code, unused_imports)]
//! Full-disk external reads for `fs.read` and `fs.list` (spec 309 §2.1, §3.2).

use crate::support;

use std::path::Path;
use std::sync::Arc;

use rsia_core::tools::fs::read::{ReadRequest, read_file_beneath, read_file_beneath_nofollow};
use rsia_core::tools::fs::{
    ExternalReadEvent, FsError, FsListArgs, FsReadArgs, FsToolConfig, ReadRecordStore,
    execute_fs_list, execute_fs_read,
};
use rsia_extension::{CancelToken, Limits, ToolResult};
use rsia_protocol::ToolCallId;
use rsia_protocol::security::ReadScope;
use support::fs::{MemoryStore, RecordingExternalReadSink, call, config, config_full_disk, ctx};

fn run_read(cfg: &FsToolConfig, call_id: ToolCallId, args: &FsReadArgs) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    execute_fs_read(cfg, call_id, args, &ctx(&limits, &cancel)).unwrap()
}

fn run_list(cfg: &FsToolConfig, call_id: ToolCallId, path: &str) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let args = FsListArgs {
        path: Some(path.to_owned()),
        depth: None,
        include_hidden: None,
        reason: None,
    };
    execute_fs_list(cfg, call_id, &args, &ctx(&limits, &cancel)).unwrap()
}

#[test]
fn a_scoped_config_still_escapes_an_external_path() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("plain.txt");
    std::fs::write(&file, b"outside\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(ws.path(), store);
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    assert!(out.is_error);
    assert!(out.output.contains("path_escaped"), "{}", out.output);
}

#[test]
fn a_full_disk_read_reads_an_external_file_and_audits_once() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("plain.txt");
    std::fs::write(&file, b"outside\n").unwrap();
    let canonical = std::fs::canonicalize(&file).unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store.clone(), sink.clone());
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    assert!(!out.is_error, "{}", out.output);
    assert!(out.output.contains("outside"), "{}", out.output);
    let row = store
        .get(cfg.session_id, &canonical.to_string_lossy())
        .unwrap()
        .expect("the external read is recorded for the write baseline");
    assert!(row.coverage.complete);
    assert_eq!(
        sink.events(),
        vec![ExternalReadEvent {
            read_scope: ReadScope::FullDisk,
            canonical: canonical.to_string_lossy().into_owned(),
        }]
    );
}

#[test]
fn a_full_disk_read_does_not_audit_an_inside_workspace_read() {
    let ws = tempfile::tempdir().unwrap();
    let file = ws.path().join("inside.txt");
    std::fs::write(&file, b"inside\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store.clone(), sink.clone());
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    assert!(!out.is_error, "{}", out.output);
    assert!(sink.events().is_empty());
}

#[test]
fn a_full_disk_read_uses_the_parent_as_the_capability_root() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("plain.txt");
    let sibling = outside.path().join("sibling.txt");
    std::fs::write(&file, b"outside\n").unwrap();
    std::fs::write(&sibling, b"sibling\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store.clone(), sink.clone());
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    assert!(!out.is_error, "{}", out.output);
    assert_eq!(cfg.roots.as_slice().len(), 1);
    assert_eq!(sink.events().len(), 1);
    let rows = store.rows.lock().unwrap();
    assert_eq!(
        rows.len(),
        1,
        "the parent capability grants no record for siblings"
    );
    assert_eq!(
        rows[0].canonical_path,
        std::fs::canonicalize(&file).unwrap().to_string_lossy()
    );
}

#[test]
fn a_full_disk_read_rejects_a_final_symlink_swapped_after_resolution() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let target = outside.path().join("target.txt");
    let secret = outside.path().join("secret.txt");
    std::fs::write(&target, b"original\n").unwrap();
    std::fs::write(&secret, b"swapped\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let resolved = cfg
        .roots
        .resolve_read(ws.path(), target.to_str().unwrap(), true)
        .unwrap();
    // Simulate the swap between canonicalize and open.
    std::fs::remove_file(&target).unwrap();
    std::os::unix::fs::symlink(&secret, &target).unwrap();
    let request = ReadRequest {
        path: resolved.canonical.clone(),
        start_line: None,
        end_line: None,
        range_requested: false,
        max_capture_bytes: 64 * 1024,
    };
    let name = resolved.canonical.file_name().unwrap();
    let err = read_file_beneath_nofollow(
        resolved.canonical.parent().unwrap(),
        Path::new(name),
        &request,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(
        matches!(err, FsError::PathEscaped { .. }),
        "unexpected {err:?}"
    );
    assert!(sink.events().is_empty());
}

#[test]
fn a_scoped_or_workspace_read_still_follows_a_final_symlink() {
    let ws = tempfile::tempdir().unwrap();
    let real = ws.path().join("real.txt");
    std::fs::write(&real, b"real\n").unwrap();
    let link = ws.path().join("link.txt");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    for full_disk in [false, true] {
        let store = Arc::new(MemoryStore::default());
        let sink = Arc::new(RecordingExternalReadSink::default());
        let cfg = if full_disk {
            config_full_disk(ws.path(), store, sink.clone())
        } else {
            config(ws.path(), store)
        };
        let out = run_read(&cfg, ToolCallId::new(), &call(link.to_str().unwrap()));
        assert!(!out.is_error, "{}", out.output);
        assert!(out.output.contains("real"), "{}", out.output);
        assert!(sink.events().is_empty());
    }
}

#[test]
fn a_missing_or_failed_external_read_returns_the_plain_error_without_an_event() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let missing = outside.path().join("missing.txt");
    let out = run_read(&cfg, ToolCallId::new(), &call(missing.to_str().unwrap()));
    assert!(out.is_error);
    assert!(out.output.contains("not_found"), "{}", out.output);
    let dir = outside.path().join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let out = run_read(&cfg, ToolCallId::new(), &call(dir.to_str().unwrap()));
    assert!(out.is_error);
    assert!(out.output.contains("invalid_params"), "{}", out.output);
    assert!(sink.events().is_empty());
}

#[test]
fn a_full_disk_read_of_a_binary_external_file_returns_the_summary_and_audits_once() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join("blob.png");
    std::fs::write(&file, b"\x89PNG\r\n\x1a\n\x00\x00").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    assert!(!out.is_error, "{}", out.output);
    assert!(out.output.starts_with("Binary file: "), "{}", out.output);
    assert_eq!(sink.events().len(), 1);
}

#[test]
fn the_fs_layer_defers_hard_denies_to_the_gate_and_audits_once() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let file = outside.path().join(".env");
    std::fs::write(&file, b"TOKEN=secret\n").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let out = run_read(&cfg, ToolCallId::new(), &call(file.to_str().unwrap()));
    // The sensitive-name deny stays at the gate (306 step 0); this layer only
    // obeys `full_disk_read` and still reports one event.
    assert!(!out.is_error, "{}", out.output);
    assert_eq!(sink.events().len(), 1);
}

#[test]
fn a_full_disk_list_lists_an_external_directory_and_audits_once() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("entry.txt"), b"x").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store.clone(), sink.clone());
    let out = run_list(&cfg, ToolCallId::new(), outside.path().to_str().unwrap());
    assert!(!out.is_error, "{}", out.output);
    assert!(out.output.contains("entry.txt"), "{}", out.output);
    assert!(
        store.rows.lock().unwrap().is_empty(),
        "listing never writes"
    );
    assert_eq!(
        sink.events(),
        vec![ExternalReadEvent {
            read_scope: ReadScope::FullDisk,
            canonical: std::fs::canonicalize(outside.path())
                .unwrap()
                .to_string_lossy()
                .into_owned(),
        }]
    );
}

#[test]
fn a_scoped_list_still_escapes_an_external_directory() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let cfg = config(ws.path(), store);
    let out = run_list(&cfg, ToolCallId::new(), outside.path().to_str().unwrap());
    assert!(out.is_error);
    assert!(out.output.contains("path_escaped"), "{}", out.output);
}

#[test]
fn a_full_disk_list_inside_the_workspace_does_not_audit() {
    let ws = tempfile::tempdir().unwrap();
    std::fs::write(ws.path().join("inside.txt"), b"x").unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let out = run_list(&cfg, ToolCallId::new(), ws.path().to_str().unwrap());
    assert!(!out.is_error, "{}", out.output);
    assert!(sink.events().is_empty());
}

#[test]
fn a_full_disk_list_uses_no_capability_root() {
    let ws = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("entry.txt"), b"x").unwrap();
    let link = ws.path().join("link-dir");
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();
    let store = Arc::new(MemoryStore::default());
    let sink = Arc::new(RecordingExternalReadSink::default());
    let cfg = config_full_disk(ws.path(), store, sink.clone());
    let out = run_list(&cfg, ToolCallId::new(), link.to_str().unwrap());
    assert!(!out.is_error, "{}", out.output);
    assert!(out.output.contains("entry.txt"), "{}", out.output);
    assert_eq!(sink.events().len(), 1);
}

#[test]
fn a_nofollow_open_rejects_a_final_symlink_with_path_escaped() {
    let dir = tempfile::tempdir().unwrap();
    let target = dir.path().join("target.txt");
    std::fs::write(&target, b"content\n").unwrap();
    let link = dir.path().join("link.txt");
    // A relative target stays inside the capability root, so the following
    // open succeeds while the nofollow open still rejects the link itself.
    std::os::unix::fs::symlink("target.txt", &link).unwrap();
    let request = ReadRequest {
        path: link.clone(),
        start_line: None,
        end_line: None,
        range_requested: false,
        max_capture_bytes: 64 * 1024,
    };
    let err = read_file_beneath_nofollow(
        dir.path(),
        Path::new("link.txt"),
        &request,
        &CancelToken::new(),
    )
    .unwrap_err();
    assert!(
        matches!(err, FsError::PathEscaped { .. }),
        "unexpected {err:?}"
    );
    let ok = read_file_beneath(
        dir.path(),
        Path::new("link.txt"),
        &request,
        &CancelToken::new(),
    )
    .expect("the owned-root path still follows the link");
    assert_eq!(ok.raw, b"content\n");
}
