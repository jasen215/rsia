#![allow(dead_code, unused_imports)]
//! Executor tests: capture, environment, timeout, and process groups (spec 52
//! §4.5-4.6).

use crate::support;

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::tools::shell::{
    CommandExecutor, ExecRequest, Launch, Plan, RiskLevel, RiskVerdict, ShellError,
    ShellToolConfig, TokioExecutor, UnavailableRebinder, execute_shell, read_bounded,
};
use rsia_extension::{CallCtx, CancelToken, GitAuthor, Limits};
use rsia_protocol::ToolCallId;
use tokio::io::AsyncReadExt;

use support::block_on_poll_once;
use support::shell::{
    RecordingAudit, RecordingExecutor, fixture, redaction, request as shell_request,
};

fn argv_plan(argv: &[&str], cwd: &Path, timeout_ms: u64) -> Plan {
    Plan {
        launch: Launch::Argv(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        cwd: cwd.to_path_buf(),
        env: Vec::new(),
        timeout_ms,
        verdict: RiskVerdict::new(RiskLevel::Safe),
        expanded_argv: None,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    }
}

fn request(plan: Plan, capture_max_bytes: usize) -> ExecRequest {
    ExecRequest {
        plan,
        capture_max_bytes,
        git_author: None,
        client_env: None,
        grace_ms: 2_000,
        identity_registry: None,
        call_id: None,
        protected_write: None,
    }
}

#[tokio::test]
async fn captures_stdout_stderr_and_the_exit_code() {
    let temp = tempfile::tempdir().unwrap();
    let plan = argv_plan(
        &["sh", "-c", "printf out; printf err >&2; exit 3"],
        temp.path(),
        30_000,
    );
    let capture = TokioExecutor::new()
        .execute(request(plan, 256 * 1024), CancelToken::new())
        .await
        .unwrap();
    assert_eq!(capture.status, 3);
    assert_eq!(capture.stdout.tail, b"out");
    assert_eq!(capture.stderr.tail, b"err");
    assert!(!capture.timed_out);
    assert!(capture.duration_ms < 5_000);
}

#[tokio::test]
async fn the_environment_contains_only_the_plan_environment() {
    let temp = tempfile::tempdir().unwrap();
    let mut plan = argv_plan(&["sh", "-c", "printf %s \"$HOME\""], temp.path(), 30_000);
    plan.env = vec![("PATH".into(), "/bin:/usr/bin".into())];
    let capture = TokioExecutor::new()
        .execute(request(plan, 1024), CancelToken::new())
        .await
        .unwrap();
    assert_eq!(capture.stdout.tail, b"");
}

#[tokio::test]
async fn the_danger_full_access_shell_injects_the_agent_identity() {
    let temp = tempfile::tempdir().unwrap();
    let plan = argv_plan(
        &[
            "sh",
            "-c",
            "printf '%s|%s|%s|%s' \"$GIT_AUTHOR_NAME\" \"$GIT_AUTHOR_EMAIL\" \"$GIT_COMMITTER_NAME\" \"$GIT_COMMITTER_EMAIL\"",
        ],
        temp.path(),
        30_000,
    );
    let capture = TokioExecutor::new()
        .execute(
            ExecRequest {
                plan,
                capture_max_bytes: 4096,
                git_author: Some(GitAuthor {
                    name: "Scout".to_owned(),
                    email: "scout@rsia.invalid".to_owned(),
                }),
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: None,
                protected_write: None,
            },
            CancelToken::new(),
        )
        .await
        .unwrap();
    assert_eq!(capture.status, 0);
    assert_eq!(
        capture.stdout.tail,
        b"Scout|scout@rsia.invalid|Scout|scout@rsia.invalid"
    );
}

#[tokio::test]
async fn a_timeout_terminates_the_whole_process_group() {
    let temp = tempfile::tempdir().unwrap();
    let marker = temp.path().join("child.pid");
    let script = format!("sleep 30 & echo $! > {}; wait", marker.display());
    let plan = argv_plan(&["sh", "-c", &script], temp.path(), 500);
    let started = std::time::Instant::now();
    let capture = TokioExecutor::new()
        .execute(request(plan, 1024), CancelToken::new())
        .await
        .unwrap();
    assert!(capture.timed_out);
    assert_eq!(capture.status, 124);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
    let pid = std::fs::read_to_string(&marker).unwrap().trim().to_string();
    let pid = pid.parse().unwrap();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    while process_exists(pid) && std::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(!process_exists(pid), "child survived the timeout");
}

#[tokio::test]
async fn a_cancel_terminates_the_command() {
    let temp = tempfile::tempdir().unwrap();
    let cancel = CancelToken::new();
    let plan = argv_plan(&["sleep", "30"], temp.path(), 30_000);
    let executor = TokioExecutor::new();
    let call = executor.execute(request(plan, 1024), cancel.clone());
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        cancel.cancel();
    });
    assert!(matches!(call.await, Err(ShellError::Cancelled)));
}

#[tokio::test]
async fn read_bounded_materializes_at_most_the_cap() {
    let mut source = tokio::io::repeat(b'x').take(1024 * 1024);
    let capture = read_bounded(&mut source, 4096).await.unwrap();
    assert_eq!(capture.tail.len(), 4096);
    assert_eq!(capture.total, 1024 * 1024);
    assert!(capture.truncated);
}

#[tokio::test]
async fn a_missing_program_is_a_spawn_failure() {
    let temp = tempfile::tempdir().unwrap();
    let plan = argv_plan(&["definitely-not-a-real-program-xyz"], temp.path(), 30_000);
    assert!(matches!(
        TokioExecutor::new()
            .execute(request(plan, 1024), CancelToken::new())
            .await,
        Err(ShellError::Spawn { .. })
    ));
}

#[tokio::test]
async fn large_parallel_streams_do_not_deadlock_and_are_capped() {
    let temp = tempfile::tempdir().unwrap();
    let script = "dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\\0' a; \
                  dd if=/dev/zero bs=1024 count=512 2>/dev/null | tr '\\0' b >&2";
    let plan = argv_plan(&["sh", "-c", script], temp.path(), 30_000);
    let capture = TokioExecutor::new()
        .execute(request(plan, 4096), CancelToken::new())
        .await
        .unwrap();
    assert_eq!(capture.stdout.tail.len(), 4096);
    assert_eq!(capture.stderr.tail.len(), 4096);
    assert!(capture.stdout.truncated);
    assert!(capture.stderr.truncated);
    assert_eq!(capture.stdout.tail, vec![b'a'; 4096]);
    assert_eq!(capture.stderr.tail, vec![b'b'; 4096]);
}

#[tokio::test]
async fn argv_metacharacters_are_literal_in_real_execution() {
    let temp = tempfile::tempdir().unwrap();
    let plan = argv_plan(&["printf", "%s", "a;b|&>"], temp.path(), 30_000);
    let capture = TokioExecutor::new()
        .execute(request(plan, 1024), CancelToken::new())
        .await
        .unwrap();
    assert_eq!(capture.stdout.tail, b"a;b|&>");
    assert_eq!(capture.status, 0);
}

#[tokio::test]
async fn a_timeout_preserves_the_partial_output() {
    let temp = tempfile::tempdir().unwrap();
    let plan = argv_plan(&["sh", "-c", "printf partial; sleep 30"], temp.path(), 400);
    let capture = TokioExecutor::new()
        .execute(request(plan, 1024), CancelToken::new())
        .await
        .unwrap();
    assert!(capture.timed_out);
    assert_eq!(capture.stdout.tail, b"partial");
}

fn process_exists(pid: u32) -> bool {
    #[cfg(unix)]
    {
        rustix::process::test_kill_process(
            rustix::process::Pid::from_raw(pid as i32).expect("nonzero pid"),
        )
        .is_ok()
    }
    #[cfg(not(unix))]
    {
        let _ = pid;
        false
    }
}

#[test]
fn the_session_client_env_reaches_the_executor() {
    let fixture = fixture();
    let executor = Arc::new(RecordingExecutor::new(b"ok", b""));
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy: fixture.policy,
        cwd: fixture.rw,
        executor: Arc::clone(&executor) as Arc<dyn CommandExecutor>,
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: Some(rsia_extension::ClientEnv {
            path: Some("/client/bin:/usr/bin".into()),
            ssh_auth_sock: Some("/var/run/agent.sock".into()),
        }),
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    block_on_poll_once(execute_shell(
        &config,
        ToolCallId::new(),
        shell_request(&["true"]),
        &ctx,
    ))
    .expect("the shell call runs");
    assert_eq!(
        executor.calls.lock().unwrap()[0].client_env,
        config.client_env
    );
}

#[allow(dead_code)]
fn _root_path(path: &Path) -> PathBuf {
    path.to_path_buf()
}
