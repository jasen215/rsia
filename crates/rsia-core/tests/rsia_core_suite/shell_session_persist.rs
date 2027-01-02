//! Persist sessions: the durable record, the file channel, and the refusal
//! surface (spec 52.10 §3 rules 1, 2, 6, 7, 9).

#![allow(dead_code, unused_imports)]

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::process::identity::{
    IdentityRegistry, PersistPosture, PersistRecord, ProcessIdentity, process_start_time_supported,
};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::posture::{
    covers, covers_snapshot, refuses, refuses_snapshot, snapshot,
};
use rsia_core::tools::shell::session::{
    SessionError, SessionLimits, SessionRegistry, SessionSpawn, SessionStatus,
    ShellSessionPolicyHook, ShellSessionPreExecution, WaitStop, shell_session_spec,
};
use rsia_core::tools::shell::{
    CommandExecutor, ExecRequest, ExecutionBackend, HostExecutor, Launch,
    MAX_CAPTURE_BYTES_PER_STREAM, NetworkBoundary, Plan, RiskLevel, RiskVerdict, SIGTERM_GRACE_MS,
    SandboxCapabilities, ShellError, ShellRequest, execute_shell, session_window, shell_exec_spec,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
use rsia_protocol::{SessionId, ToolCallId};
use tempfile::TempDir;

use support::session::Call;
use support::shell::{RecordingAudit, command_request, run_shell, shell_config_with};

fn policy() -> rsia_core::tools::shell::CommandPolicy {
    let mut policy =
        rsia_core::tools::shell::CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = SandboxCapabilities::enforced();
    policy
}

fn limits() -> SessionLimits {
    SessionLimits {
        max_active: 8,
        buffer_bytes: 1_048_576,
    }
}

fn redaction() -> rsia_extension::tool::output::RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Mask)
}

fn persist_registry_with(
    temp: &TempDir,
    limits: SessionLimits,
    ttl_ms: u64,
) -> (Arc<SessionRegistry>, Arc<IdentityRegistry>, PathBuf) {
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits, redaction(), Some(identity.clone()))
            .with_persist_dir(dir.clone())
            .with_residency_ttl(ttl_ms),
    );
    (registry, identity, dir)
}

fn persist_registry(temp: &TempDir) -> (Arc<SessionRegistry>, Arc<IdentityRegistry>, PathBuf) {
    persist_registry_with(temp, limits(), 60_000)
}

fn persist_spawn(command: &str) -> SessionSpawn {
    SessionSpawn {
        executor: Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        request: ExecRequest {
            plan: Plan {
                launch: Launch::Shell {
                    shell: PathBuf::from("/bin/sh"),
                    command: command.to_owned(),
                },
                cwd: std::env::temp_dir(),
                env: vec![(
                    "PATH".to_owned(),
                    "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
                )],
                timeout_ms: u64::MAX,
                verdict: RiskVerdict::new(RiskLevel::Safe),
                expanded_argv: None,
                unwrapped: None,
                paths: Vec::new(),
                destructive_targets: Vec::new(),
                policy_writes: Vec::new(),
            },
            capture_max_bytes: MAX_CAPTURE_BYTES_PER_STREAM,
            git_author: None,
            client_env: None,
            grace_ms: SIGTERM_GRACE_MS,
            identity_registry: None,
            call_id: None,
            protected_write: None,
        },
        pty: false,
        persist: true,
        settle_ms: 200,
        policy: Some(policy()),
    }
}

fn sample_record(session_id: &str) -> PersistRecord {
    PersistRecord {
        session_id: session_id.to_owned(),
        owner: "owner".to_owned(),
        pid: 42,
        start_time: "12345".to_owned(),
        command_summary: "echo hi".to_owned(),
        cwd: PathBuf::from("/tmp"),
        started_at_ms: 100,
        expires_at_ms: 200,
        ttl_ms: 60_000,
        persist: true,
        posture: snapshot(&policy()),
        output_path: PathBuf::from("/tmp/out"),
        exit_path: PathBuf::from("/tmp/exit"),
        watermark: 0,
    }
}

// L-01: the second registry array round-trips and leaves the first array alone.
#[test]
fn the_persist_record_round_trips_beside_the_process_array() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("run/host_processes.json");
    let registry = IdentityRegistry::new(path.clone());
    let identity = ProcessIdentity {
        pid: 7,
        start_time: "99".to_owned(),
    };
    registry.record(&identity).expect("records the process");
    let record = sample_record("ps-record");
    registry
        .record_persist(&record)
        .expect("records the persist entry");
    let records = registry.persist_records().expect("reads persist");
    assert_eq!(records, vec![record.clone()]);
    assert_eq!(
        registry.live().expect("reads processes"),
        vec![identity.clone()]
    );
    assert!(
        registry
            .update_persist("ps-record", |entry| entry.watermark = 12)
            .expect("updates")
    );
    assert_eq!(registry.persist_records().expect("reads")[0].watermark, 12);
    registry.record_persist(&record).expect("upserts");
    assert_eq!(registry.persist_records().expect("reads").len(), 1);
    registry.remove_persist("ps-record").expect("removes");
    assert!(registry.persist_records().expect("reads").is_empty());
    assert_eq!(registry.live().expect("reads"), vec![identity]);
}

#[test]
fn an_old_process_only_registry_file_stays_readable_and_ordered() {
    let temp = tempfile::tempdir().expect("temp dir");
    let path = temp.path().join("run/host_processes.json");
    std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
    std::fs::write(
        &path,
        r#"{"processes":[{"pid":1,"start_time":"a"},{"pid":2,"start_time":"b"}]}"#,
    )
    .expect("seed");
    let registry = IdentityRegistry::new(path);
    assert_eq!(registry.persist_records().expect("reads").len(), 0);
    registry
        .record_persist(&sample_record("ps-one"))
        .expect("records");
    assert_eq!(
        registry.live().expect("reads"),
        vec![
            ProcessIdentity {
                pid: 1,
                start_time: "a".to_owned()
            },
            ProcessIdentity {
                pid: 2,
                start_time: "b".to_owned()
            }
        ]
    );
}

#[test]
fn a_persist_write_failure_returns_an_error() {
    let temp = tempfile::tempdir().expect("temp dir");
    let blocker = temp.path().join("blocker");
    std::fs::write(&blocker, b"file").expect("blocker");
    let registry = IdentityRegistry::new(blocker.join("host_processes.json"));
    assert!(registry.record_persist(&sample_record("ps-x")).is_err());
}

// L-02: PersistPosture matches the 52.14 comparison rule.
#[test]
fn the_persist_posture_snapshot_matches_the_policy_comparison() {
    let mut started = policy();
    started.capabilities = SandboxCapabilities {
        files: true,
        network: NetworkBoundary::Allowlisted,
    };
    let snapshot = snapshot(&started);
    let mut tighter = started.clone();
    tighter.sandbox_mode = rsia_protocol::SandboxMode::ReadOnly;
    assert_eq!(
        covers(&started, &tighter),
        covers_snapshot(&snapshot, &tighter)
    );
    assert!(refuses_snapshot(Some(&snapshot), Some(&tighter)));
    let mut wider = started.clone();
    wider.capabilities = SandboxCapabilities {
        files: true,
        network: NetworkBoundary::Open,
    };
    assert!(covers_snapshot(&snapshot, &wider));
    let mut narrower = started.clone();
    narrower.capabilities = SandboxCapabilities {
        files: true,
        network: NetworkBoundary::Isolated,
    };
    assert!(!covers_snapshot(&snapshot, &narrower));
    assert!(refuses_snapshot(None, Some(&wider)));
    assert!(refuses(Some(&started), None));
}

// L-03 / L-05: declaration creates the files, writes the record, and audits.
#[tokio::test]
async fn a_persist_declaration_creates_the_record_files_and_audit() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit = Arc::new(RecordingAudit::default());
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir.clone())
            .with_residency_ttl(60_000)
            .with_audit(audit.clone()),
    );
    let owner = SessionId::new();
    let handle = registry
        .open(
            &owner,
            persist_spawn("printf 'hello\\n'; printf 'err\\n' >&2; exit 7"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let records = identity.persist_records().expect("records");
    assert_eq!(records.len(), 1);
    let record = &records[0];
    assert_eq!(record.session_id, handle.id);
    assert_eq!(record.owner, owner.to_string());
    assert!(!record.start_time.is_empty());
    assert!(record.persist);
    assert_eq!(record.watermark, 0);
    assert_eq!(record.expires_at_ms, record.started_at_ms + 60_000);
    assert_eq!(record.posture, snapshot(&policy()));
    assert_eq!(record.output_path, dir.join(format!("{}.out", handle.id)));
    assert_eq!(record.exit_path, dir.join(format!("{}.exit", handle.id)));
    assert!(record.output_path.exists());
    assert!(
        !record.exit_path.exists(),
        "the exit file is not pre-created"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let dir_mode = std::fs::metadata(&dir)
            .expect("dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700, "the persist directory is private");
        let out_mode = std::fs::metadata(&record.output_path)
            .expect("out metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(out_mode, 0o600, "the output file is private");
    }
    let summary = registry.list(&owner).0.into_iter().next().expect("listed");
    assert!(summary.persist);
    assert!(summary.resident);
    let events = audit.take();
    assert_eq!(events.len(), 1);
    let lifecycle = events[0].session_lifecycle.as_ref().expect("lifecycle");
    assert_eq!(lifecycle.action.as_str(), "persist_declared");
    assert_eq!(lifecycle.ttl_ms, Some(60_000));

    // The wrapper writes both streams merged into the output file.
    let outcome = registry
        .wait(&owner, &handle.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    assert_eq!(outcome.stop, WaitStop::Exited);
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 7 }
    );
    assert!(
        outcome.slice.output.contains("hello"),
        "{:?}",
        outcome.slice
    );
    assert!(outcome.slice.output.contains("err"), "{:?}", outcome.slice);
    let record = &identity.persist_records().expect("records")[0];
    assert!(record.watermark > 0, "the default cursor was written back");
    assert_eq!(record.ttl_ms, 60_000);

    // `reside` refreshes the deadline and writes it back.
    let resided = registry.reside(&owner, &handle.id, Some(120_000)).err();
    // The session has exited, so `reside` refuses, as spec 52.7 requires.
    assert!(matches!(resided, Some(SessionError::InvalidParams { .. })));
}

#[tokio::test]
async fn reside_refreshes_the_persist_deadline_and_the_record() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, identity, dir) = persist_registry(&temp);
    let owner = SessionId::new();
    let handle = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let outcome = registry
        .reside(&owner, &handle.id, Some(120_000))
        .expect("resides");
    assert_eq!(outcome.expires_at_ms, handle.started_at_ms + 120_000);
    let record = &identity.persist_records().expect("records")[0];
    assert_eq!(record.expires_at_ms, handle.started_at_ms + 120_000);
    registry.close(&owner, &handle.id).await.expect("closes");
    assert!(identity.persist_records().expect("records").is_empty());
    let files: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .filter_map(Result::ok)
        .collect();
    assert!(files.is_empty(), "close removes the output and exit files");
}

// L-04: the probe, storage, and record-write failures leave no process or file.
#[tokio::test]
async fn a_failing_platform_probe_refuses_before_spawning() {
    let temp = tempfile::tempdir().expect("temp dir");
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir.clone())
            .with_start_time_probe(Arc::new(|| false)),
    );
    let owner = SessionId::new();
    let error = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect_err("refuses");
    assert!(matches!(
        error,
        SessionError::InvalidParams { ref field, .. } if field == "persist"
    ));
    assert!(identity.persist_records().expect("records").is_empty());
    assert!(registry.list(&owner).0.is_empty());
}

#[tokio::test]
async fn missing_persist_storage_is_refused_without_spawning() {
    let temp = tempfile::tempdir().expect("temp dir");
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let registry = Arc::new(SessionRegistry::new(limits(), redaction(), Some(identity)));
    let owner = SessionId::new();
    let error = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect_err("refuses");
    assert!(matches!(
        error,
        SessionError::Internal { ref detail } if detail == "persist storage is not configured"
    ));
}

#[tokio::test]
async fn the_active_quota_refuses_a_second_persist_session_without_leftovers() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, identity, dir) = persist_registry_with(
        &temp,
        SessionLimits {
            max_active: 1,
            buffer_bytes: 1_048_576,
        },
        60_000,
    );
    let owner = SessionId::new();
    let first = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("first opens");
    let error = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect_err("second is refused");
    assert!(matches!(
        error,
        SessionError::SessionLimit { ref sessions, .. } if sessions == &vec![first.id.clone()]
    ));
    assert_eq!(identity.persist_records().expect("records").len(), 1);
    let files: Vec<_> = std::fs::read_dir(&dir)
        .expect("dir")
        .filter_map(Result::ok)
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        files.len(),
        1,
        "only the first session's output exists: {files:?}"
    );
    assert!(files[0].ends_with(".out"));
    registry.close(&owner, &first.id).await.expect("closes");
}

#[tokio::test]
async fn a_failed_record_write_leaves_no_process_and_no_files() {
    let temp = tempfile::tempdir().expect("temp dir");
    let blocker = temp.path().join("run-blocker");
    std::fs::write(&blocker, b"file").expect("blocker");
    let identity = Arc::new(IdentityRegistry::new(blocker.join("host_processes.json")));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity)).with_persist_dir(dir.clone()),
    );
    let owner = SessionId::new();
    let error = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect_err("refuses");
    assert!(matches!(error, SessionError::Internal { .. }));
    assert!(registry.list(&owner).0.is_empty());
    let leftovers: Vec<_> = std::fs::read_dir(&dir)
        .map(|entries| entries.filter_map(Result::ok).collect())
        .unwrap_or_default();
    assert!(leftovers.is_empty(), "files left behind: {leftovers:?}");
}

// E-01: entry parameters and the persist window.
#[tokio::test]
async fn persist_and_pty_are_mutually_exclusive_and_persist_picks_the_window() {
    assert_eq!(session_window(None, None, Some(true)), Some(10_000));
    assert_eq!(session_window(None, None, Some(false)), None);
    assert_eq!(session_window(Some(0), None, Some(true)), Some(0));
    assert_eq!(session_window(Some(30_001), None, Some(true)), Some(30_000));
    let (config, _temp) = shell_config_with(
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Some(support::shell::session_manager()),
        None,
    );
    let result = run_shell(
        &config,
        ShellRequest {
            pty: Some(true),
            persist: Some(true),
            ..command_request("true")
        },
    )
    .await
    .expect("a refusal is a result");
    assert!(result.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "persist");
    assert_eq!(envelope["error"]["details"]["started"], false);
}

// E-03: an executor without the local host persist path refuses.
#[tokio::test]
async fn a_non_host_executor_refuses_persist() {
    let (config, _temp) = shell_config_with(
        Arc::new(support::shell::FailingExecutor::new(ShellError::Internal {
            detail: "unused".to_owned(),
        })),
        Some(support::shell::session_manager()),
        None,
    );
    let result = run_shell(
        &config,
        ShellRequest {
            persist: Some(true),
            ..command_request("true")
        },
    )
    .await
    .expect("a refusal is a result");
    assert!(result.is_error);
    let envelope: serde_json::Value =
        serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "persist");
}

// E-04: schema and model-visible description.
#[test]
fn the_shell_exec_spec_has_the_persist_boolean_and_sentence() {
    let spec = shell_exec_spec();
    assert_eq!(spec.schema["properties"]["persist"]["type"], "boolean");
    assert!(
        spec.schema["properties"]["persist"]["description"]
            .as_str()
            .is_some_and(|text| text.contains("Keep the session alive across daemon restarts"))
    );
    assert!(spec.description.contains(
        "persist: true enters session mode and keeps the session alive across daemon restarts"
    ));
}

// F-01/F-04: file output is readable before and through wait, and the exit
// code comes from the exit file.
#[tokio::test]
async fn the_file_channel_serves_the_merged_output_and_exit_code() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, identity, _dir) = persist_registry(&temp);
    let owner = SessionId::new();
    let handle = registry
        .open(
            &owner,
            persist_spawn("printf out; printf err >&2; sleep 0.2; exit 4"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let outcome = registry
        .wait(&owner, &handle.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    assert_eq!(outcome.stop, WaitStop::Exited);
    assert_eq!(
        outcome.handle.status,
        SessionStatus::Exited { exit_code: 4 }
    );
    assert!(outcome.slice.output.contains("out"));
    assert!(outcome.slice.output.contains("err"));
    assert_eq!(
        outcome.handle.watermark,
        std::fs::metadata(
            identity.persist_records().expect("records")[0]
                .output_path
                .clone()
        )
        .expect("metadata")
        .len()
    );
}

// F-02/F-03: head-tail window, omitted bytes, and the cursor writeback.
#[tokio::test]
async fn the_file_window_keeps_head_and_tail_and_writes_the_cursor_back() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, identity, _dir) = persist_registry_with(
        &temp,
        SessionLimits {
            max_active: 8,
            buffer_bytes: 8,
        },
        60_000,
    );
    let owner = SessionId::new();
    let handle = registry
        .open(
            &owner,
            persist_spawn("printf 0123456789"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let _ = registry
        .wait(&owner, &handle.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    let record = &identity.persist_records().expect("records")[0];
    let (_, first) = registry
        .read(&owner, &handle.id, Some(0), 512 * 1024)
        .expect("read");
    assert_eq!(first.output, "0123\n... 2 bytes omitted ...\n6789");
    assert_eq!(first.omitted_bytes, 2);
    let watermark_before = identity.persist_records().expect("records")[0].watermark;
    let (_, in_gap) = registry
        .read(&owner, &handle.id, Some(4), 512 * 1024)
        .expect("read");
    assert_eq!(in_gap.output, "... 2 bytes omitted ...\n6789");
    assert_eq!(in_gap.omitted_bytes, 2);
    assert_eq!(
        identity.persist_records().expect("records")[0].watermark,
        watermark_before,
        "an explicit offset never writes the cursor back"
    );
    let (_, default_read) = registry
        .read(&owner, &handle.id, None, 512 * 1024)
        .expect("read");
    assert_eq!(default_read.omitted_bytes, 0);
    assert!(identity.persist_records().expect("records")[0].watermark > 0);
    let _ = record;
}

// F-05: persist sessions carry only the merged stream.
#[tokio::test]
async fn persist_sessions_have_no_dual_stream_view() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, _identity, _dir) = persist_registry(&temp);
    let owner = SessionId::new();
    let handle = registry
        .open(&owner, persist_spawn("printf ok"), &Call::new().ctx())
        .await
        .expect("opens");
    let _ = registry
        .wait(&owner, &handle.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    let error = registry
        .one_shot_view(&owner, &handle.id)
        .await
        .expect_err("no one-shot view");
    assert!(matches!(
        error,
        SessionError::Internal { ref detail }
            if detail.contains("persist session") && detail.contains("merged output stream")
    ));
    let error = match registry.denial_view(&owner, &handle.id).await {
        Err(error) => error,
        Ok(_) => panic!("no denial view"),
    };
    assert!(matches!(
        error,
        SessionError::Internal { ref detail }
            if detail.contains("persist session") && detail.contains("merged output stream")
    ));
}

// X-01/X-02/X-03: writes are refused, unapproved, unfrozen, and shaped.
#[tokio::test]
async fn persist_writes_return_write_unavailable_and_never_audit() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit = Arc::new(RecordingAudit::default());
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity))
            .with_persist_dir(dir)
            .with_audit(audit.clone()),
    );
    let owner = SessionId::new();
    let manager = registry.scope(owner);
    let handle = manager
        .open(persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    for result in [
        manager.write(&handle.id, "x", true).map(|_| ()),
        manager.write_payload(&handle.id, b"x").map(|_| ()),
        manager.write_surface(&handle.id).map(|_| ()),
    ] {
        let error = result.expect_err("write unavailable");
        assert!(matches!(error, SessionError::WriteUnavailable { .. }));
        assert_eq!(error.code(), rsia_protocol::ErrorCode::WriteUnavailable);
        let envelope: serde_json::Value =
            serde_json::from_str(&runner_error(&error)).expect("envelope");
        assert_eq!(envelope["error"]["code"], "write_unavailable");
        assert_eq!(envelope["error"]["details"]["session_id"], handle.id);
        assert!(
            !envelope["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("out")
        );
    }
    assert!(
        audit
            .take()
            .iter()
            .all(|event| event.kind != rsia_core::tools::shell::ShellAuditKind::SessionWrite)
    );

    let write_call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.session").expect("id"),
        serde_json::json!({
            "action": "write",
            "session_id": handle.id,
            "text": "hi",
            "submit": true
        }),
    );
    let hook = ShellSessionPolicyHook::with_sessions(Arc::clone(&manager));
    assert_eq!(
        hook.approval_context_for(&write_call).need,
        rsia_core::tools::policy::ApprovalNeed::NotRequired
    );
    let key_call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("shell.session").expect("id"),
        serde_json::json!({
            "action": "write",
            "session_id": handle.id,
            "keys": ["tab"],
            "submit": true
        }),
    );
    let precondition = ShellSessionPreExecution::with_sessions(Arc::clone(&manager));
    precondition
        .check_call(&key_call)
        .expect("a persist key write is not frozen or refused before approval");
    assert!(
        manager.take_frozen_write(&key_call.id).is_none(),
        "no payload is frozen for a persist write"
    );
    manager.close(&handle.id).await.expect("closes");
    let _ = &manager;
}

fn runner_error(error: &SessionError) -> String {
    let result = error
        .clone()
        .into_result(ToolCallId::new())
        .expect("not cancelled");
    result.output
}

#[test]
fn the_new_session_errors_have_the_frozen_envelopes() {
    let write = SessionError::WriteUnavailable {
        session_id: "ps-1".to_owned(),
    };
    assert_eq!(write.code(), rsia_protocol::ErrorCode::WriteUnavailable);
    assert_eq!(write.details(), serde_json::json!({"session_id": "ps-1"}));
    assert_eq!(
        write.message(),
        "process session ps-1 has no stdin because it was started with persist"
    );
    let stale = SessionError::StaleSession {
        session_id: "ps-1".to_owned(),
    };
    assert_eq!(stale.code(), rsia_protocol::ErrorCode::StaleSession);
    assert_eq!(stale.details(), serde_json::json!({"session_id": "ps-1"}));
    assert_eq!(
        stale.message(),
        "process session ps-1 is from a previous daemon run; it is no longer available"
    );
    let envelope: serde_json::Value =
        serde_json::from_str(&runner_error(&stale)).expect("envelope");
    assert_eq!(envelope["error"]["code"], "stale_session");
}

// ---- Recovery, adoption, and stale ids (spec 52.10 §3 rules 5, 6, 8, 9) ----

fn reopen(
    identity_path: &Path,
    dir: &Path,
    ttl_ms: u64,
    audit: Option<Arc<RecordingAudit>>,
) -> (Arc<SessionRegistry>, Arc<IdentityRegistry>) {
    let identity = Arc::new(IdentityRegistry::new(identity_path.to_path_buf()));
    let mut registry = SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
        .with_persist_dir(dir.to_path_buf())
        .with_residency_ttl(ttl_ms);
    if let Some(audit) = audit {
        registry = registry.with_audit(audit);
    }
    (Arc::new(registry), identity)
}

fn paths(temp: &TempDir) -> (PathBuf, PathBuf) {
    (
        temp.path().join("run/host_processes.json"),
        temp.path().join("run/sessions"),
    )
}

#[tokio::test]
async fn s01_the_epoch_is_hex_and_ids_carry_it() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (registry, _identity, _dir) = persist_registry(&temp);
    let epoch = registry.epoch();
    assert_eq!(epoch.len(), 16);
    assert!(
        epoch
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    );
    let owner = SessionId::new();
    let handle = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    assert!(handle.id.starts_with(&format!("ps-{epoch}-")));
    assert_eq!(
        rsia_core::tools::shell::session::session_id_epoch(&handle.id),
        Some(epoch)
    );
    registry.close(&owner, &handle.id).await.expect("closes");
}

#[tokio::test]
async fn s02_another_epoch_is_stale_while_unknown_ids_stay_not_found() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, None);
    assert_ne!(first.epoch(), second.epoch());
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let old_id = handle.id.clone();
    let stale_checks: Vec<SessionError> = vec![
        second
            .read(&owner, &old_id, None, 1024)
            .expect_err("stale read"),
        second
            .reside(&owner, &old_id, None)
            .expect_err("stale reside"),
        second
            .write(&owner, &old_id, "x", false)
            .expect_err("stale write"),
        match second
            .wait(&owner, &old_id, 10, 0, 1024, CancelToken::new())
            .await
        {
            Err(error) => error,
            Ok(_) => panic!("stale wait must fail"),
        },
        second.kill(&owner, &old_id).await.expect_err("stale kill"),
        second
            .close(&owner, &old_id)
            .await
            .expect_err("stale close"),
    ];
    for error in stale_checks {
        assert!(matches!(error, SessionError::StaleSession { .. }));
        assert_eq!(error.code(), rsia_protocol::ErrorCode::StaleSession);
    }
    let same_epoch_missing = format!("ps-{}-missing", second.epoch());
    assert!(matches!(
        second
            .read(&owner, &same_epoch_missing, None, 1024)
            .expect_err("not found"),
        SessionError::NotFound { .. }
    ));
    assert!(matches!(
        second
            .read(&owner, "ps-missing", None, 1024)
            .expect_err("not found"),
        SessionError::NotFound { .. }
    ));
    assert!(second.list(&owner).0.is_empty());

    // An id from this epoch that was closed is still not_found.
    let local = second
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    second.close(&owner, &local.id).await.expect("closes");
    assert!(matches!(
        second
            .read(&owner, &local.id, None, 1024)
            .expect_err("closed"),
        SessionError::NotFound { .. }
    ));
    first.close(&owner, &old_id).await.expect("closes");
}

#[tokio::test]
async fn s03_a_running_persist_session_recovers_with_its_owner() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(
            &owner,
            persist_spawn("printf ready; sleep 30"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    let record = &first_identity(&identity_path)
        .persist_records()
        .expect("records")[0];
    assert_eq!(record.session_id, id);
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert!(report.error.is_none(), "{report:?}");
    assert_eq!(report.recovered_running, vec![id.clone()]);
    let summaries = second.list(&owner).0;
    let summary = summaries
        .iter()
        .find(|entry| entry.id == id)
        .expect("listed");
    assert_eq!(summary.status, SessionStatus::Running);
    assert!(summary.persist);
    assert!(summary.resident);
    assert_eq!(summary.expires_at_ms, Some(record.expires_at_ms));
    assert!(second.owners_with_pending_notices().is_empty());
    let events = audit.take();
    assert!(events.iter().any(|event| {
        event
            .session_lifecycle
            .as_ref()
            .is_some_and(|lifecycle| lifecycle.action.as_str() == "recovered")
    }));
    let identity = ProcessIdentity {
        pid: record.pid,
        start_time: record.start_time.clone(),
    };
    assert!(identity.matches(), "the recovered process still lives");
    second.close(&owner, &id).await.expect("closes");
}

#[tokio::test]
async fn s08_a_handoff_updates_the_persist_record_owner() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let caller = SessionId::new();
    let parent = SessionId::new();
    let handle = first
        .open(
            &caller,
            persist_spawn("printf ready; sleep 30"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    first
        .handoff(&caller, &parent, &handle.id, "run the dev server")
        .expect("hands off");
    let record = &identity_a.persist_records().expect("records")[0];
    assert_eq!(record.owner, parent.to_string());
    drop(first);

    let (second, _) = reopen(&identity_path, &dir, 60_000, None);
    let report = second.recover_persist(&|owner| *owner == parent);
    assert!(report.error.is_none(), "{report:?}");
    assert_eq!(report.recovered_running, vec![handle.id.clone()]);
    assert!(second.list(&caller).0.is_empty());
    let summaries = second.list(&parent).0;
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].status, SessionStatus::Running);
    second
        .close(&parent, &handle.id)
        .await
        .expect("closes under the parent");
}

fn first_identity(identity_path: &Path) -> Arc<IdentityRegistry> {
    Arc::new(IdentityRegistry::new(identity_path.to_path_buf()))
}

#[tokio::test]
async fn s03_a_session_that_exited_during_restart_recovers_terminal_and_adopts() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(
            &owner,
            persist_spawn("printf done; exit 3"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    let _ = first
        .wait(&owner, &id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert_eq!(report.recovered_terminal, vec![id.clone()], "{report:?}");
    let summary = second
        .list(&owner)
        .0
        .into_iter()
        .find(|entry| entry.id == id)
        .expect("listed");
    assert_eq!(summary.status, SessionStatus::Exited { exit_code: 3 });
    assert!(second.owners_with_pending_notices().is_empty());
    assert!(second.claim_due_notices_for(&owner).is_empty());

    let (_, slice) = second.read(&owner, &id, Some(0), 512 * 1024).expect("read");
    assert!(slice.output.contains("done"), "{slice:?}");
    let (_, second_read) = second.read(&owner, &id, Some(0), 512 * 1024).expect("read");
    assert!(second_read.output.contains("done"));
    let events = audit.take();
    assert_eq!(
        events
            .iter()
            .filter(|event| event
                .session_lifecycle
                .as_ref()
                .is_some_and(|lifecycle| lifecycle.action.as_str() == "adopted"))
            .count(),
        1,
        "adoption is written once"
    );
    assert!(events.iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "recovered" && lifecycle.expires_at_ms.is_some()
        })
    }));
    second.close(&owner, &id).await.expect("closes");
    assert!(second.list(&owner).0.is_empty());
}

#[tokio::test]
async fn s03_an_expired_terminal_record_is_evicted_at_recovery() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(
            &owner,
            persist_spawn("printf done; exit 0"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    let _ = first
        .wait(&owner, &id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    let record = identity_a.persist_records().expect("records")[0].clone();
    let exit_file = std::fs::OpenOptions::new()
        .write(true)
        .open(&record.exit_path)
        .expect("exit file");
    exit_file
        .set_modified(std::time::SystemTime::now() - Duration::from_secs(7200))
        .expect("ages the exit file");
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert_eq!(report.evicted_now, vec![id.clone()], "{report:?}");
    assert!(identity_b.persist_records().expect("records").is_empty());
    assert!(!record.output_path.exists());
    assert!(!record.exit_path.exists());
    assert!(audit.take().iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "evicted"
                && lifecycle.cause == Some(rsia_core::tools::shell::SessionEvictionCause::Expired)
        })
    }));
}

#[tokio::test]
async fn s03_a_gone_pid_is_removed_without_a_signal() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    let record = identity_a.persist_records().expect("records")[0].clone();
    first.kill(&owner, &id).await.expect("kills");
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert_eq!(report.removed, vec![id.clone()], "{report:?}");
    assert!(identity_b.persist_records().expect("records").is_empty());
    assert!(!record.output_path.exists());
    assert!(audit.take().iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "evicted"
                && lifecycle.cause == Some(rsia_core::tools::shell::SessionEvictionCause::PidGone)
        })
    }));
}

#[tokio::test]
async fn s03_an_unconfirmed_identity_keeps_the_record_and_hides_the_session() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let identity = Arc::new(IdentityRegistry::new(identity_path.clone()));
    let mut record = sample_record("ps-0123456789abcdef-unconfirmed");
    record.owner = SessionId::new().to_string();
    record.pid = std::process::id();
    record.start_time = "0".to_owned();
    record.output_path = dir.join(format!("{}.out", record.session_id));
    record.exit_path = dir.join(format!("{}.exe", record.session_id));
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(&record.output_path, b"kept").expect("output");
    identity.record_persist(&record).expect("records");

    let audit = Arc::new(RecordingAudit::default());
    let (second, identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert_eq!(
        report.unconfirmed,
        vec![record.session_id.clone()],
        "{report:?}"
    );
    assert!(identity_b.persist_records().expect("records").len() == 1);
    assert!(record.output_path.exists());
    let owner = SessionId::parse(&record.owner).expect("owner");
    assert!(second.list(&owner).0.is_empty());
    assert!(audit.take().iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "unconfirmed" && lifecycle.owner == record.owner
        })
    }));
}

#[tokio::test]
async fn s03_an_inactive_owner_keeps_the_record_unconfirmed() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    let record = identity_a.persist_records().expect("records")[0].clone();
    drop(first);

    let (second, identity_b) = reopen(&identity_path, &dir, 60_000, None);
    let report = second.recover_persist(&|_| false);
    assert_eq!(report.unconfirmed, vec![id.clone()], "{report:?}");
    assert_eq!(identity_b.persist_records().expect("records").len(), 1);
    assert!(second.list(&owner).0.is_empty());
    let identity = ProcessIdentity {
        pid: record.pid,
        start_time: record.start_time.clone(),
    };
    assert!(
        identity.matches(),
        "an unconfirmed process is never signalled"
    );
    let stopped = second.estop_persist_records(None).await;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].0, id);
    assert_eq!(
        stopped[0].1,
        Some(rsia_core::process::lifecycle::GroupKill::Ok)
    );
    assert!(!identity.matches());
    assert!(identity_b.persist_records().expect("records").is_empty());
}

#[tokio::test]
async fn s03_a_bad_registry_file_reports_an_error_and_keeps_the_file() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    std::fs::create_dir_all(identity_path.parent().expect("parent")).expect("dir");
    std::fs::write(&identity_path, b"{not json").expect("bad file");
    let (registry, _identity) = reopen(&identity_path, &dir, 60_000, None);
    let report = registry.recover_persist(&|_| true);
    assert!(report.error.is_some());
    assert_eq!(
        std::fs::read(&identity_path).expect("still there"),
        b"{not json"
    );
}

#[tokio::test]
async fn s04_adoption_gates_reside_notices_and_writes() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(
            &owner,
            persist_spawn("sleep 1; printf bye"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let report = second.recover_persist(&|_| true);
    assert_eq!(report.recovered_running, vec![id.clone()], "{report:?}");
    assert!(matches!(
        second.reside(&owner, &id, None).expect_err("unadopted"),
        SessionError::StaleSession { .. }
    ));
    assert!(matches!(
        second.write(&owner, &id, "x", false).expect_err("no stdin"),
        SessionError::WriteUnavailable { .. }
    ));
    assert!(second.owners_with_pending_notices().is_empty());
    let (_, first_read) = second
        .read(&owner, &id, None, 512 * 1024)
        .expect("read adopts");
    let _ = first_read;
    let outcome = second
        .wait(&owner, &id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    assert_eq!(outcome.stop, WaitStop::Exited);
    assert!(outcome.slice.output.contains("bye"), "{:?}", outcome.slice);
    assert_eq!(
        second.owners_with_pending_notices(),
        vec![owner],
        "an adopted recovered session notifies on exit"
    );
    let notices = second.claim_due_notices_for(&owner);
    assert_eq!(notices.len(), 1);
    assert_eq!(notices[0].session_id, id);
    assert!(notices[0].tail.contains("bye"), "{:?}", notices[0]);
    assert_eq!(
        audit
            .take()
            .iter()
            .filter(|event| event
                .session_lifecycle
                .as_ref()
                .is_some_and(|lifecycle| lifecycle.action.as_str() == "adopted"))
            .count(),
        1
    );
    second.close(&owner, &id).await.expect("closes");
}

#[tokio::test]
async fn s05_the_recovered_posture_snapshot_judges_narrowing() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    drop(first);
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, None);
    assert_eq!(
        second.recover_persist(&|_| true).recovered_running,
        vec![id.clone()]
    );
    let current = policy();
    assert!(
        !second
            .posture_narrowed(&owner, &id, Some(&current))
            .expect("judges")
    );
    let mut tighter = current;
    tighter.sandbox_mode = rsia_protocol::SandboxMode::ReadOnly;
    assert!(
        second
            .posture_narrowed(&owner, &id, Some(&tighter))
            .expect("judges")
    );
    second.close(&owner, &id).await.expect("closes");
}

#[tokio::test]
async fn s06_the_recorded_watermark_is_the_recovered_default_cursor() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(
            &owner,
            persist_spawn("printf abcdefghij; exit 0"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    let _ = first
        .wait(&owner, &id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    assert_eq!(
        identity_a.persist_records().expect("records")[0].watermark,
        10
    );
    drop(first);
    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, None);
    assert_eq!(
        second.recover_persist(&|_| true).recovered_terminal,
        vec![id.clone()]
    );
    let (_, empty) = second.read(&owner, &id, None, 512 * 1024).expect("read");
    assert!(empty.output.is_empty(), "{empty:?}");
    let (_, full) = second.read(&owner, &id, Some(0), 512 * 1024).expect("read");
    assert_eq!(full.output, "abcdefghij");
    second.close(&owner, &id).await.expect("closes");
}

// ---- Termination, retention, estop, and shutdown (spec 52.10 §3 rules 4, 9) ----

#[tokio::test]
async fn t01_a_terminated_persist_record_evicts_after_its_window() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit = Arc::new(RecordingAudit::default());
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir.clone())
            .with_residency_ttl(60_000)
            .with_audit(audit.clone()),
    );
    let owner = SessionId::new();
    let handle = registry
        .open(
            &owner,
            persist_spawn("printf done; exit 0"),
            &Call::new().ctx(),
        )
        .await
        .expect("opens");
    let id = handle.id.clone();
    let _ = registry
        .wait(&owner, &id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    let record = identity.persist_records().expect("records")[0].clone();
    let ended_line = record.expires_at_ms;
    assert!(
        ended_line > record.started_at_ms,
        "retention window recomputed"
    );
    let files = [record.output_path.clone(), record.exit_path.clone()];
    let _ = registry.sweep(Instant::now()).await;
    assert_eq!(identity.persist_records().expect("records").len(), 1);
    let report = registry
        .sweep(Instant::now() + Duration::from_secs(61))
        .await;
    assert_eq!(report.evicted, vec![id.clone()], "{report:?}");
    assert!(identity.persist_records().expect("records").is_empty());
    for path in files {
        assert!(!path.exists(), "{} remains", path.display());
    }
    assert!(audit.take().iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "evicted"
                && lifecycle.cause == Some(rsia_core::tools::shell::SessionEvictionCause::Expired)
        })
    }));
}

#[tokio::test]
async fn t02_an_expired_running_persist_session_is_terminated_and_written_back() {
    let temp = tempfile::tempdir().expect("temp dir");
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir)
            .with_residency_ttl(60_000),
    );
    let owner = SessionId::new();
    let handle = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    let before = identity.persist_records().expect("records")[0].expires_at_ms;
    let report = registry
        .sweep(Instant::now() + Duration::from_secs(60))
        .await;
    assert_eq!(report.terminated, vec![id.clone()], "{report:?}");
    let status = registry
        .read(&owner, &id, None, 1024)
        .expect("read")
        .0
        .status;
    assert_eq!(
        status,
        SessionStatus::Terminated {
            reason: rsia_core::tools::shell::session::TerminationReason::Timeout
        }
    );
    let record = identity.persist_records().expect("records")[0].clone();
    assert!(
        record.expires_at_ms != before,
        "the deadline was written back"
    );
    registry.close(&owner, &id).await.expect("closes");
}

#[tokio::test]
async fn t03_kill_keeps_the_record_and_close_removes_it_and_the_files() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit = Arc::new(RecordingAudit::default());
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir.clone())
            .with_audit(audit.clone()),
    );
    let owner = SessionId::new();
    let handle = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    let record = identity.persist_records().expect("records")[0].clone();
    let _ = registry.kill(&owner, &id).await.expect("kills");
    assert_eq!(identity.persist_records().expect("records").len(), 1);
    assert!(record.output_path.exists());
    registry.close(&owner, &id).await.expect("closes");
    assert!(identity.persist_records().expect("records").is_empty());
    assert!(!record.output_path.exists());
    assert!(audit.take().iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "evicted"
                && lifecycle.cause == Some(rsia_core::tools::shell::SessionEvictionCause::Closed)
        })
    }));

    // Closing an already exited session removes its record and files.
    let exited = registry
        .open(&owner, persist_spawn("exit 0"), &Call::new().ctx())
        .await
        .expect("opens");
    let _ = registry
        .wait(&owner, &exited.id, 5_000, 0, 512 * 1024, CancelToken::new())
        .await
        .expect("waits");
    registry.close(&owner, &exited.id).await.expect("closes");
    assert!(identity.persist_records().expect("records").is_empty());
}

#[tokio::test]
async fn t04_turn_end_and_drop_keep_a_persist_session_alive() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, _identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    first
        .shutdown_owned(
            &owner,
            rsia_core::tools::shell::session::TerminationReason::Killed,
        )
        .await;
    let summary = first
        .list(&owner)
        .0
        .into_iter()
        .find(|entry| entry.id == id)
        .expect("kept across turn end");
    assert_eq!(summary.status, SessionStatus::Running);
    let record = first_identity(&identity_path)
        .persist_records()
        .expect("records")[0]
        .clone();
    let identity = ProcessIdentity {
        pid: record.pid,
        start_time: record.start_time.clone(),
    };
    drop(first);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        identity.matches(),
        "drop leaves the persist process running"
    );

    let (second, _identity_b) = reopen(&identity_path, &dir, 60_000, None);
    assert_eq!(
        second.recover_persist(&|_| true).recovered_running,
        vec![id.clone()]
    );
    second.close(&owner, &id).await.expect("closes");
}

#[tokio::test]
async fn t05_estop_stops_memory_slots_and_ordered_shutdown_keeps_them() {
    let temp = tempfile::tempdir().expect("temp dir");
    let audit = Arc::new(RecordingAudit::default());
    let identity = Arc::new(IdentityRegistry::new(
        temp.path().join("run/host_processes.json"),
    ));
    let dir = temp.path().join("run/sessions");
    let registry = Arc::new(
        SessionRegistry::new(limits(), redaction(), Some(identity.clone()))
            .with_persist_dir(dir)
            .with_audit(audit.clone()),
    );
    let owner = SessionId::new();
    let kept = registry
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let ordered = registry
        .shutdown_resident(
            rsia_core::tools::shell::session::ResidentShutdown::DaemonExit,
            None,
        )
        .await;
    assert!(ordered.is_empty(), "{ordered:?}");
    assert_eq!(identity.persist_records().expect("records").len(), 1);
    let first_summary = registry
        .list(&owner)
        .0
        .into_iter()
        .find(|entry| entry.id == kept.id)
        .expect("still listed");
    assert_eq!(first_summary.status, SessionStatus::Running);

    let stopped = registry
        .shutdown_resident(
            rsia_core::tools::shell::session::ResidentShutdown::Estop,
            None,
        )
        .await;
    assert_eq!(stopped.len(), 1);
    assert_eq!(stopped[0].0, kept.id);
    assert_eq!(
        stopped[0].1,
        Some(rsia_core::process::lifecycle::GroupKill::Ok)
    );
    assert!(registry.list(&owner).0.is_empty());
    assert!(identity.persist_records().expect("records").is_empty());
    let events = audit.take();
    assert!(events.iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "terminated"
                && lifecycle.source.as_deref() == Some("estop")
        })
    }));
}

#[tokio::test]
async fn t06_estop_scans_records_outside_memory() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let (first, identity_a) = reopen(&identity_path, &dir, 60_000, None);
    let owner = SessionId::new();
    let handle = first
        .open(&owner, persist_spawn("sleep 30"), &Call::new().ctx())
        .await
        .expect("opens");
    let id = handle.id.clone();
    let record = identity_a.persist_records().expect("records")[0].clone();
    drop(first);

    let audit = Arc::new(RecordingAudit::default());
    let (second, identity_b) = reopen(&identity_path, &dir, 60_000, Some(audit.clone()));
    let stopped = second.estop_persist_records(None).await;
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert_eq!(stopped[0].0, id);
    assert_eq!(
        stopped[0].1,
        Some(rsia_core::process::lifecycle::GroupKill::Ok)
    );
    assert!(identity_b.persist_records().expect("records").is_empty());
    assert!(!record.output_path.exists());
    let diag = ProcessIdentity {
        pid: record.pid,
        start_time: record.start_time.clone(),
    };
    assert!(!diag.matches());
    let events = audit.take();
    assert!(events.iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "terminated"
                && lifecycle.source.as_deref() == Some("estop")
        })
    }));
    assert!(events.iter().any(|event| {
        event.session_lifecycle.as_ref().is_some_and(|lifecycle| {
            lifecycle.action.as_str() == "evicted"
                && lifecycle.cause == Some(rsia_core::tools::shell::SessionEvictionCause::Closed)
        })
    }));
}

#[tokio::test]
async fn t06_a_gone_pid_record_is_removed_with_pid_gone_and_owners_filter() {
    let temp = tempfile::tempdir().expect("temp dir");
    let (identity_path, dir) = paths(&temp);
    let identity = Arc::new(IdentityRegistry::new(identity_path.clone()));
    let owner = SessionId::new();
    let other = SessionId::new();
    let mut gone = sample_record("ps-0123456789abcdef-gone");
    gone.owner = owner.to_string();
    gone.pid = 4_000_000;
    gone.start_time = "1".to_owned();
    gone.output_path = dir.join("gone.out");
    gone.exit_path = dir.join("gone.exit");
    let mut skipped = gone.clone();
    skipped.session_id = "ps-0123456789abcdef-skip".to_owned();
    skipped.owner = other.to_string();
    skipped.output_path = dir.join("skip.out");
    skipped.exit_path = dir.join("skip.exit");
    std::fs::create_dir_all(&dir).expect("dir");
    std::fs::write(&gone.output_path, b"gone").expect("out");
    std::fs::write(&skipped.output_path, b"skip").expect("out");
    identity.record_persist(&gone).expect("records");
    identity.record_persist(&skipped).expect("records");

    let (registry, _identity_b) = reopen(&identity_path, &dir, 60_000, None);
    let owners: std::collections::HashSet<_> = std::iter::once(owner).collect();
    let stopped = registry.estop_persist_records(Some(&owners)).await;
    assert_eq!(stopped.len(), 1, "{stopped:?}");
    assert_eq!(stopped[0].0, gone.session_id);
    assert_eq!(stopped[0].1, None);
    let records = identity.persist_records().expect("records");
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].session_id, skipped.session_id);
    assert!(!gone.output_path.exists());
    assert!(skipped.output_path.exists());
}
