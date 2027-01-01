#![allow(dead_code, unused_imports)]
//! Spec 147 execution kernel: a user shell command shares the `shell.exec`
//! path but produces an outcome, not a tool result.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::shell::{
    BINARY_OUTPUT_PLACEHOLDER, CommandCapture, CommandExecutor, CommandPolicy, ExecRequest,
    ExecutionBackend, MAX_CAPTURE_BYTES_PER_STREAM, NoopAudit, SHELL_MAX_OUTPUT_BYTES,
    SandboxCapabilities, ShellError, ShellToolConfig, StreamCapture, TokioExecutor,
    UnavailableRebinder, UserShellOutcome, default_env_passthrough, execute_user_shell,
};

use rsia_core::tools::output::default_policy;
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CancelToken, ClientEnv, GitAuthor, SeamFuture};
use rsia_protocol::{RootMode, SandboxMode};
use tempfile::TempDir;

fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Sentinel)
}

fn config(root: &TempDir, executor: Arc<dyn CommandExecutor>) -> ShellToolConfig {
    let path = root.path().to_path_buf();
    let roots = vec![WorkspaceRoot {
        path: path.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let mut policy = CommandPolicy::new(vec![path.clone()], vec![path.clone()], Vec::new());
    policy.capabilities = SandboxCapabilities::enforced();
    ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: path,
        executor,
        audit: Arc::new(NoopAudit),
        redaction: redaction(),
        roots,
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::Agent,
        remember_git_session: true,
        execution: rsia_core::tools::shell::ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    }
}

struct Fake {
    status: i32,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    denied: bool,
    error: Option<ShellError>,
    calls: Arc<AtomicUsize>,
    seen_env: Arc<Mutex<Vec<(String, String)>>>,
    seen_git_author: Arc<Mutex<Option<GitAuthor>>>,
    seen_client_env: Arc<Mutex<Option<ClientEnv>>>,
}

impl Fake {
    fn new(stdout: &str) -> Self {
        Self {
            status: 0,
            stdout: stdout.as_bytes().to_vec(),
            stderr: Vec::new(),
            timed_out: false,
            denied: false,
            error: None,
            calls: Arc::new(AtomicUsize::new(0)),
            seen_env: Arc::new(Mutex::new(Vec::new())),
            seen_git_author: Arc::new(Mutex::new(None)),
            seen_client_env: Arc::new(Mutex::new(None)),
        }
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl CommandExecutor for Fake {
    fn execute(
        &self,
        request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        *self.seen_env.lock().expect("the env lock is not poisoned") = request.plan.env.clone();
        *self
            .seen_git_author
            .lock()
            .expect("the identity lock is not poisoned") = request.git_author.clone();
        *self
            .seen_client_env
            .lock()
            .expect("the client environment lock is not poisoned") = request.client_env.clone();
        let result = match &self.error {
            Some(error) => Err(error.clone()),
            None => Ok(CommandCapture {
                status: self.status,
                timed_out: self.timed_out,
                duration_ms: 1,
                stdout: StreamCapture::from_bytes(
                    self.stdout.clone(),
                    MAX_CAPTURE_BYTES_PER_STREAM,
                ),
                stderr: StreamCapture::from_bytes(
                    self.stderr.clone(),
                    MAX_CAPTURE_BYTES_PER_STREAM,
                ),
                denied: self.denied,
                denial_reason: None,
                denied_hosts: Vec::new(),
                backend: ExecutionBackend::Process,
                started: true,
                group_kill: GroupKill::Ok,
            }),
        };
        Box::pin(async move { result })
    }

    fn spawn_session(
        &self,
        _request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn rsia_extension::SandboxProcess>, ShellError>> {
        Box::pin(async {
            Err(ShellError::Internal {
                detail: "test executor cannot spawn sessions".to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn a_confirm_command_runs_without_an_approval_prompt() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("removed"));
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "rm -rf build",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(outcome.output_tail, "removed");
    assert_eq!(fake.calls(), 1);
}

#[tokio::test]
async fn a_hardline_command_returns_command_blocked() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("should not run"));
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "sudo ls",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.error, Some("command_blocked"));
    assert!(outcome.denial.is_some());
    assert_eq!(outcome.exit_code, None);
    assert_eq!(fake.calls(), 0);
}

#[tokio::test]
async fn the_outcome_carries_exit_duration_cwd_and_output() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("a\nb\n"));
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "printf 'a\\nb\\n'",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(outcome.output_tail, "a\nb");
    assert!(!outcome.output_tail.contains("=== stdout ==="));
    assert!(!outcome.output_tail.contains("=== stderr ==="));
    assert_eq!(outcome.cwd, root.path().display().to_string());
    assert_eq!(outcome.sandbox, SandboxMode::WorkspaceWrite);
}

#[tokio::test]
async fn a_nonzero_exit_keeps_the_output() {
    let root = TempDir::new().expect("a temp dir");
    let mut fake = Fake::new("partial");
    fake.status = 7;
    fake.stderr = b"boom".to_vec();
    let fake = Arc::new(fake);
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "sh -c 'exit 7'",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(7));
    assert_eq!(outcome.error, None);
    assert!(outcome.output_tail.contains("partial"));
    assert!(outcome.output_tail.contains("boom"));
}

#[tokio::test]
async fn a_timeout_is_reported_as_timeout() {
    let root = TempDir::new().expect("a temp dir");
    let mut fake = Fake::new("");
    fake.status = 124;
    fake.timed_out = true;
    let fake = Arc::new(fake);
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "sleep 999",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.error, Some("timeout"));
    assert_eq!(outcome.exit_code, Some(124));
}

#[tokio::test]
async fn a_cancel_is_reported_as_cancelled() {
    let root = TempDir::new().expect("a temp dir");
    let cancel = CancelToken::new();
    let trigger = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(100)).await;
        trigger.cancel();
    });
    let outcome = execute_user_shell(
        &config(&root, Arc::new(TokioExecutor::new())),
        SandboxMode::WorkspaceWrite,
        "sleep 30",
        cancel,
    )
    .await;
    assert!(outcome.cancelled);
    assert_eq!(outcome.error, None);
    assert_eq!(outcome.exit_code, None);
    assert!(outcome.duration_ms < 5_000);
}

#[tokio::test]
async fn an_output_above_the_cap_is_truncated() {
    let root = TempDir::new().expect("a temp dir");
    let mut fake = Fake::new("");
    fake.stdout = vec![b'a'; 300 * 1024];
    let fake = Arc::new(fake);
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "cat huge.log",
        CancelToken::new(),
    )
    .await;
    assert!(outcome.truncated);
    assert!(outcome.output_tail.len() <= SHELL_MAX_OUTPUT_BYTES + 256);
}

#[tokio::test]
async fn a_nul_byte_becomes_the_binary_placeholder() {
    let root = TempDir::new().expect("a temp dir");
    let mut fake = Fake::new("");
    fake.stdout = b"abc\0def".to_vec();
    let fake = Arc::new(fake);
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "cat binary",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.output_tail, BINARY_OUTPUT_PLACEHOLDER);
}

#[tokio::test]
async fn the_environment_is_whitelisted() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("ok"));
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::WorkspaceWrite,
        "env",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.error, None);
    let passthrough = default_env_passthrough();
    let env = fake.seen_env.lock().expect("the env lock is not poisoned");
    for (key, _) in env.iter() {
        assert!(passthrough.contains(key), "{key} is not in the whitelist");
        assert!(!key.starts_with("RSIA_"), "{key} is an internal variable");
    }
}

#[tokio::test]
async fn the_sandbox_field_is_the_mode() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("ok"));
    let outcome = execute_user_shell(
        &config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>),
        SandboxMode::DangerFullAccess,
        "printf ok",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.sandbox, SandboxMode::DangerFullAccess);
    assert_eq!(outcome.exit_code, Some(0));
}

#[tokio::test]
async fn the_human_shell_ignores_the_agent_identity() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new(""));
    let mut config = config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>);
    config.git_author = Some(GitAuthor {
        name: "Scout".to_owned(),
        email: "scout@rsia.invalid".to_owned(),
    });
    let outcome = execute_user_shell(
        &config,
        SandboxMode::WorkspaceWrite,
        "echo hi",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(
        fake.seen_git_author
            .lock()
            .expect("the identity lock is not poisoned")
            .clone(),
        None
    );
}

#[tokio::test]
async fn the_session_client_env_reaches_the_user_shell_executor() {
    let root = TempDir::new().expect("a temp dir");
    let fake = Arc::new(Fake::new("ok"));
    let mut config = config(&root, Arc::clone(&fake) as Arc<dyn CommandExecutor>);
    config.client_env = Some(ClientEnv {
        path: Some("/client/bin:/usr/bin".into()),
        ssh_auth_sock: Some("/var/run/agent.sock".into()),
    });
    let outcome = execute_user_shell(
        &config,
        SandboxMode::WorkspaceWrite,
        "echo hi",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(0));
    assert_eq!(
        *fake
            .seen_client_env
            .lock()
            .expect("the client environment lock is not poisoned"),
        config.client_env
    );
}

#[test]
fn failed_builds_a_minimal_outcome() {
    let outcome = UserShellOutcome::failed(
        SandboxMode::WorkspaceWrite,
        "/ws",
        ExecutionBackend::Host,
        "sandbox_unavailable",
    );
    assert_eq!(outcome.exit_code, None);
    assert_eq!(outcome.duration_ms, 0);
    assert!(outcome.output_tail.is_empty());
    assert!(!outcome.truncated);
    assert!(!outcome.cancelled);
    assert_eq!(outcome.denial, None);
    assert_eq!(outcome.error, Some("sandbox_unavailable"));
    assert_eq!(outcome.sandbox, SandboxMode::WorkspaceWrite);
    assert_eq!(outcome.cwd, "/ws");
}

/// An audit sink that keeps every event for inspection.
#[derive(Default)]
struct RecordingAudit {
    events: Mutex<Vec<rsia_core::tools::shell::ShellAuditEvent>>,
}

impl rsia_core::tools::shell::ShellAuditSink for RecordingAudit {
    fn record(&self, event: rsia_core::tools::shell::ShellAuditEvent) {
        self.events.lock().expect("audit lock").push(event);
    }
}

#[tokio::test]
async fn a_user_shell_policy_write_is_audited_but_not_blocked() {
    use rsia_core::tools::shell::{
        ExecutionBackend, HostExecutor, PolicyPathSet, SIGTERM_GRACE_MS, ShellOrigin,
    };
    let temp = tempfile::tempdir().expect("temp");
    let data = temp.path().join("data");
    std::fs::create_dir_all(&data).expect("data root");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let root = temp.path().to_path_buf();
    let mut policy = CommandPolicy::new(vec![root.clone()], vec![root.clone()], Vec::new());
    policy.capabilities = SandboxCapabilities::host();
    policy.policy_paths = PolicyPathSet::from_environment(&data, &home);
    policy.execution = ExecutionBackend::Host;
    policy.origin = ShellOrigin::UserShell;
    let audit = Arc::new(RecordingAudit::default());
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: root,
        executor: Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        audit: Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>,
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::UserShell,
        remember_git_session: true,
        execution: ExecutionBackend::Host,
        policy_integrity: None,
        spill_dir: None,
    };
    let outcome = execute_user_shell(
        &config,
        SandboxMode::WorkspaceWrite,
        "touch data/config.toml",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
    assert!(outcome.denial.is_none());
    let events = audit.events.lock().expect("audit lock").clone();
    let executed = events
        .iter()
        .find(|event| event.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("the run is audited");
    assert_eq!(executed.policy_writes.len(), 1, "{executed:?}");
    assert_eq!(executed.backend, ExecutionBackend::Host);
}

#[tokio::test]
async fn a_user_shell_audit_never_carries_the_posture_fields() {
    use rsia_core::tools::shell::ApprovalDisclosure;

    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path().to_path_buf();
    let mut policy = CommandPolicy::new(vec![root.clone()], vec![root.clone()], Vec::new());
    policy.capabilities = SandboxCapabilities::host();
    policy.execution = ExecutionBackend::Host;
    policy.origin = rsia_core::tools::shell::ShellOrigin::UserShell;
    let audit = Arc::new(RecordingAudit::default());
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: root,
        executor: Arc::new(Fake::new("ok")),
        audit: Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>,
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: rsia_core::tools::shell::ShellOrigin::UserShell,
        remember_git_session: true,
        execution: ExecutionBackend::Host,
        policy_integrity: None,
        spill_dir: None,
    };
    let outcome = execute_user_shell(
        &config,
        SandboxMode::WorkspaceWrite,
        "echo hi",
        CancelToken::new(),
    )
    .await;
    assert_eq!(outcome.exit_code, Some(0), "{outcome:?}");
    let events = audit.events.lock().expect("audit lock").clone();
    let executed = events
        .iter()
        .find(|event| event.kind == rsia_core::tools::shell::ShellAuditKind::Executed)
        .expect("user shell run is audited");
    assert_eq!(executed.isolation, "none");
    assert_eq!(executed.authorization, None);
    assert_eq!(executed.roots_fingerprint, None);
    assert_eq!(executed.generation, None);
    assert_eq!(executed.approval, ApprovalDisclosure::NotRequired);
    let serialized = serde_json::to_value(executed).expect("serialize audit event");
    let object = serialized
        .as_object()
        .expect("audit event is a JSON object");
    assert!(!object.contains_key("authorization"), "{serialized}");
    assert!(!object.contains_key("roots_fingerprint"), "{serialized}");
    assert!(!object.contains_key("generation"), "{serialized}");
}
