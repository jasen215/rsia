#![allow(dead_code, unused_imports)]
//! `force_write` approval need and approver summary (spec 50 §4).
//!
//! The hook only declares what the gate must ask; it never touches the
//! target's bytes. The summary comes from a `stat` of the target and the
//! session's read record, so the approver sees what a force write replaces
//! without the content ever leaving the file.

use crate::support;

use std::fs;
use std::sync::Arc;

use rsia_core::tools::fs::{
    FsWriteArgs, ReadRecordStore, hash_bytes, line_count,
    write::{FsWritePolicyHook, force_write_summary},
    write_baseline_record,
};
use rsia_core::tools::policy::{Access, ApprovalNeed, PathCheck, ToolPolicyHook};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{Timestamp, ToolCallId};
use support::fs::{MemoryStore, canonical, config};
use support::policy::turn_context;

fn write_args(path: &str, content: &str, force_write: Option<bool>) -> FsWriteArgs {
    FsWriteArgs {
        path: path.into(),
        content: content.into(),
        create_only: None,
        force_write,
        reason: None,
    }
}

fn tool_call(args: &FsWriteArgs) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs.write").unwrap(),
        serde_json::to_value(args).unwrap(),
    )
}

fn hook(root: &std::path::Path, store: Arc<MemoryStore>) -> FsWritePolicyHook {
    FsWritePolicyHook::from_config(&config(root, store))
}

/// Seeds a read record for `path` whose hash is the hash of `bytes`.
fn seed_record(
    config: &rsia_core::tools::fs::FsToolConfig,
    store: &MemoryStore,
    path: &str,
    bytes: &[u8],
) {
    let record = write_baseline_record(
        config.session_id,
        config.workspace_id.clone(),
        path,
        &hash_bytes(bytes),
        bytes,
        Timestamp::from_millis(42),
    );
    store.upsert(&record).unwrap();
}

#[test]
fn a_normal_write_declares_no_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let hook = hook(tmp.path(), Arc::new(MemoryStore::default()));
    let args = write_args("a.txt", "new\n", None);

    let need = hook.approval_need(&tool_call(&args), &turn_context());

    assert_eq!(need, ApprovalNeed::NotRequired);
}

#[test]
fn force_write_false_declares_no_approval() {
    let tmp = tempfile::tempdir().unwrap();
    let hook = hook(tmp.path(), Arc::new(MemoryStore::default()));
    let args = write_args("a.txt", "new\n", Some(false));

    let need = hook.approval_need(&tool_call(&args), &turn_context());

    assert_eq!(need, ApprovalNeed::NotRequired);
}

#[test]
fn force_write_declares_required_non_rememberable_approval() {
    let tmp = tempfile::tempdir().unwrap();
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let hook = hook(tmp.path(), Arc::new(MemoryStore::default()));
    let args = write_args("a.txt", "new\n", Some(true));

    let need = hook.approval_need(&tool_call(&args), &turn_context());

    match need {
        ApprovalNeed::Required {
            reason,
            rememberable,
        } => {
            assert_eq!(reason.code, "force_write");
            assert!(!rememberable);
            assert!(!reason.summary.is_empty());
            assert!(!reason.summary.contains("new\n"));
        }
        ApprovalNeed::NotRequired => panic!("force_write must require approval"),
    }
}

#[test]
fn the_summary_carries_path_sizes_hashes_and_changed_lines() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let config = config(tmp.path(), Arc::clone(&store));
    fs::write(tmp.path().join("a.txt"), b"old body\n").unwrap();
    let path = canonical(tmp.path(), "a.txt");
    seed_record(&config, &store, &path, b"old body\n");
    let content = "one\ntwo\nthree\n";
    let args = write_args("a.txt", content, Some(true));

    let summary = force_write_summary(&config, &args);

    assert_eq!(
        summary,
        format!(
            "force write {path}: old_size=9 old_hash={} new_size=14 new_hash={} changed_lines={}",
            hash_bytes(b"old body\n"),
            hash_bytes(content.as_bytes()),
            line_count(content.as_bytes()),
        )
    );
}

#[test]
fn the_summary_does_not_contain_the_content() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let config = config(tmp.path(), Arc::clone(&store));
    fs::write(tmp.path().join("a.txt"), b"old\n").unwrap();
    let path = canonical(tmp.path(), "a.txt");
    seed_record(&config, &store, &path, b"old\n");
    let args = write_args("a.txt", "TOP_SECRET_BODY", Some(true));

    let summary = force_write_summary(&config, &args);

    assert!(!summary.contains("TOP_SECRET_BODY"), "{summary}");
}

#[test]
fn the_summary_reads_the_old_hash_from_the_record_not_the_file() {
    let tmp = tempfile::tempdir().unwrap();
    let store = Arc::new(MemoryStore::default());
    let config = config(tmp.path(), Arc::clone(&store));
    // The file on disk hashes to B; the record remembers A, a different read.
    fs::write(tmp.path().join("a.txt"), b"current on disk\n").unwrap();
    let path = canonical(tmp.path(), "a.txt");
    let record_hash = hash_bytes(b"the version the session read\n");
    assert_ne!(record_hash, hash_bytes(b"current on disk\n"));
    seed_record(&config, &store, &path, b"the version the session read\n");
    let args = write_args("a.txt", "new\n", Some(true));

    let summary = force_write_summary(&config, &args);

    assert!(
        summary.contains(&format!("old_hash={record_hash}")),
        "{summary}"
    );
    assert!(
        !summary.contains(&hash_bytes(b"current on disk\n")),
        "{summary}"
    );
}

#[test]
fn path_checks_reports_a_write_access_for_the_argument_path() {
    let tmp = tempfile::tempdir().unwrap();
    let hook = hook(tmp.path(), Arc::new(MemoryStore::default()));
    let args = write_args("nested/a.txt", "new\n", None);

    let checks = hook.path_checks(&tool_call(&args), &turn_context());

    assert_eq!(
        checks,
        vec![PathCheck {
            path: "nested/a.txt".into(),
            access: Access::Write,
            escalated: false,
        }]
    );
}

#[test]
fn an_unparsable_call_declares_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let hook = hook(tmp.path(), Arc::new(MemoryStore::default()));
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs.write").unwrap(),
        serde_json::json!({ "not": "fs write args" }),
    );

    assert_eq!(
        hook.approval_need(&call, &turn_context()),
        ApprovalNeed::NotRequired
    );
    assert!(hook.path_checks(&call, &turn_context()).is_empty());
}

#[test]
fn a_missing_target_omits_the_old_fields() {
    let tmp = tempfile::tempdir().unwrap();
    let config = config(tmp.path(), Arc::new(MemoryStore::default()));
    let content = "fresh\n";
    let args = write_args("missing.txt", content, Some(true));

    let summary = force_write_summary(&config, &args);

    let path = canonical_missing(tmp.path(), "missing.txt");
    assert_eq!(
        summary,
        format!(
            "force write {path}: old_size=- old_hash=- new_size=6 new_hash={} changed_lines=1",
            hash_bytes(content.as_bytes()),
        )
    );
}

/// The canonical absolute path of a target that does not exist yet.
fn canonical_missing(root: &std::path::Path, name: &str) -> String {
    std::fs::canonicalize(root)
        .unwrap()
        .join(name)
        .to_string_lossy()
        .into_owned()
}
