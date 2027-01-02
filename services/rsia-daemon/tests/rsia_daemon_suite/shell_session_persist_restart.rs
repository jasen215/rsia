#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Persist sessions through the daemon turn tooling: declaration, the file
//! channel, and the audit surface (spec 52.10 §3 rules 1, 2, 6, 7).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rsia_core::process::identity::{IdentityRegistry, ProcessIdentity};
use rsia_core::tools::shell::session::{
    ResidentShutdown, SessionError, SessionLimits, SessionRegistry, SessionSpawn, SessionStatus,
};
use rsia_core::tools::shell::{
    ExecRequest, HostExecutor, Launch, MAX_CAPTURE_BYTES_PER_STREAM, Plan, RiskLevel, RiskVerdict,
    SIGTERM_GRACE_MS, SandboxCapabilities, ShellError,
};
use rsia_core::turn::AbortCell;
use rsia_daemon::log::DaemonLog;
use rsia_daemon::turn::{DaemonSessionLifecycleAudit, DaemonShellSessions};
use rsia_extension::{CallCtx, CancelToken, Limits};
use rsia_protocol::SessionId;
use serde_json::{Value, json};
use support::session_harness::{Harness, audit_lines, call_tool, host_deployment, running_id};

#[tokio::test]
async fn a_declared_persist_session_runs_through_shell_session_and_audits() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": "printf one; sleep 1; printf two; exit 5",
            "persist": true,
            "yield_ms": 0
        }),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    assert!(id.starts_with("ps-"), "{id}");

    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(listed.output.contains(&id), "{}", listed.output);
    assert!(
        listed.output.contains("Sessions: 1/8 active"),
        "{}",
        listed.output
    );

    let write = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "write", "session_id": id, "text": "x", "submit": true}),
    )
    .await;
    assert!(write.is_error, "{}", write.output);
    let envelope: Value = serde_json::from_str(&write.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "write_unavailable");
    assert_eq!(envelope["error"]["details"]["session_id"], id);

    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(waited.output.contains("two"), "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );
    assert!(waited.output.contains("Exit code: 5"), "{}", waited.output);

    let lines = audit_lines(&harness);
    assert!(
        lines.iter().any(|line| {
            line.contains("lifecycle_action=persist_declared")
                && line.contains(&format!("lifecycle_session={id}"))
        }),
        "{lines:#?}"
    );
    assert!(
        lines.iter().all(|line| !line.contains("kind=SessionWrite")),
        "a persist write never records a SessionWrite audit: {lines:#?}"
    );
}

#[tokio::test]
async fn persist_and_pty_are_refused_together_through_the_tool() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "true", "persist": true, "pty": true}),
    )
    .await;
    assert!(result.is_error, "{}", result.output);
    let envelope: Value = serde_json::from_str(&result.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "invalid_params");
    assert_eq!(envelope["error"]["details"]["field"], "persist");
    let _ = AbortCell::new();
}

fn generation(
    identity_path: &Path,
    persist_dir: &Path,
    log: &Arc<DaemonLog>,
) -> Arc<SessionRegistry> {
    Arc::new(
        SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            rsia_daemon::turn::session_redaction_policy(),
            Some(Arc::new(IdentityRegistry::new(identity_path.to_path_buf()))),
        )
        .with_residency_ttl(60_000)
        .with_persist_dir(persist_dir.to_path_buf())
        .with_audit(Arc::new(DaemonSessionLifecycleAudit::new(Arc::clone(log)))),
    )
}

fn persist_spawn(command: &str, persist: bool) -> SessionSpawn {
    let mut policy =
        rsia_core::tools::shell::CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = SandboxCapabilities::enforced();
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
        persist,
        settle_ms: 200,
        policy: Some(policy),
    }
}

fn log_text(log: &DaemonLog) -> String {
    log.flush();
    std::fs::read_to_string(log.path()).expect("the daemon log reads")
}

#[tokio::test]
async fn d06_a_persist_session_survives_a_daemon_generation_and_is_adopted() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_root = temp.path().join("data");
    let identity_path = data_root.join("run/host_processes.json");
    let persist_dir = data_root.join("run/sessions");
    let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("log opens"));
    let owner = SessionId::new();
    let limits = Limits::new(120_000, 512 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);

    let first = generation(&identity_path, &persist_dir, &log);
    let persist_handle = first
        .open(&owner, persist_spawn("printf gen1; sleep 30", true), &ctx)
        .await
        .expect("persist opens");
    let id = persist_handle.id.clone();
    let old_regular = first
        .open(&owner, persist_spawn("sleep 30", false), &ctx)
        .await
        .expect("regular opens");
    let old_regular_id = old_regular.id.clone();

    let first_sessions = Arc::new(DaemonShellSessions::from_registry(Arc::clone(&first), None));
    first_sessions
        .shutdown_resident(ResidentShutdown::DaemonExit, None, &log)
        .await;
    drop(first_sessions);
    drop(first);
    let identity = ProcessIdentity {
        pid: IdentityRegistry::new(identity_path.clone())
            .persist_records()
            .expect("records")[0]
            .pid,
        start_time: IdentityRegistry::new(identity_path.clone())
            .persist_records()
            .expect("records")[0]
            .start_time
            .clone(),
    };
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(
        identity.matches(),
        "an ordered daemon exit keeps the process"
    );

    let second = generation(&identity_path, &persist_dir, &log);
    let report = second.recover_persist(&|_| true);
    assert_eq!(report.recovered_running, vec![id.clone()], "{report:?}");
    let sessions = Arc::new(DaemonShellSessions::from_registry(
        Arc::clone(&second),
        None,
    ));
    let scope = sessions.scope(owner);
    let (listed, _, _) = scope.list();
    assert!(listed.iter().any(|summary| summary.id == id), "{listed:?}");

    let stale = scope.read(&old_regular_id, None, 1024).expect_err("stale");
    assert!(matches!(stale, SessionError::StaleSession { .. }));
    assert_eq!(stale.code(), rsia_protocol::ErrorCode::StaleSession);
    let write = scope.write(&id, "x", true).expect_err("no stdin");
    assert!(matches!(write, SessionError::WriteUnavailable { .. }));

    let (_, slice) = scope.read(&id, Some(0), 1024).expect("read adopts");
    assert!(slice.output.contains("gen1"), "{slice:?}");
    sessions
        .shutdown_resident(ResidentShutdown::DaemonExit, None, &log)
        .await;
    assert!(identity.matches(), "an ordered shutdown still keeps it");
    assert_eq!(
        IdentityRegistry::new(identity_path.clone())
            .persist_records()
            .expect("records")
            .len(),
        1
    );
    sessions
        .shutdown_resident(ResidentShutdown::Estop, None, &log)
        .await;
    assert!(scope.list().0.is_empty());
    assert!(
        IdentityRegistry::new(identity_path)
            .persist_records()
            .expect("records")
            .is_empty()
    );
    let text = log_text(&log);
    assert!(
        text.contains("lifecycle_action=recovered") && text.contains("lifecycle_action=adopted"),
        "{text}"
    );
    assert!(
        text.contains(&format!("shell.session.estop session={id} group_kill=ok")),
        "{text}"
    );
}

#[tokio::test]
async fn d07_estop_scans_persist_records_outside_memory_and_logs_it() {
    let temp = tempfile::tempdir().expect("temp dir");
    let data_root = temp.path().join("data");
    let identity_path = data_root.join("run/host_processes.json");
    let persist_dir = data_root.join("run/sessions");
    let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("log opens"));
    let owner = SessionId::new();
    let limits = Limits::new(120_000, 512 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let first = generation(&identity_path, &persist_dir, &log);
    let handle = first
        .open(&owner, persist_spawn("sleep 30", true), &ctx)
        .await
        .expect("persist opens");
    let id = handle.id.clone();
    let record = IdentityRegistry::new(identity_path.clone())
        .persist_records()
        .expect("records")[0]
        .clone();
    drop(first);

    let second = generation(&identity_path, &persist_dir, &log);
    let sessions = Arc::new(DaemonShellSessions::from_registry(second, None));
    sessions.estop_records(None, &log).await;
    assert!(
        IdentityRegistry::new(identity_path.clone())
            .persist_records()
            .expect("records")
            .is_empty()
    );
    assert!(!record.output_path.exists());
    let identity = ProcessIdentity {
        pid: record.pid,
        start_time: record.start_time.clone(),
    };
    assert!(!identity.matches());
    let text = log_text(&log);
    assert!(
        text.contains(&format!(
            "shell.session.estop_persist session={id} group_kill=ok"
        )),
        "{text}"
    );
}
