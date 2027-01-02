//! Builders shared by the `shell.exec` tests (spec 52).

#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use rsia_core::process::lifecycle::GroupKill;
use rsia_core::tools::shell::session::{SessionLimits, SessionManager};
use rsia_core::tools::shell::{
    CapturedStream, CommandCapture, CommandExecutor, CommandPolicy, DenialReason, ExecRequest,
    ExecutionBackend, Plan, RiskVerdict, SandboxCapabilities, ShellAuditEvent, ShellAuditSink,
    ShellError, ShellOrigin, ShellRequest, ShellToolConfig, StreamCapture, UnavailableRebinder,
    evaluate, execute_shell,
};

use rsia_core::tools::output::default_policy;
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolError, ToolResult};
use rsia_protocol::ToolCallId;
use tempfile::TempDir;

/// A minimal `shell.exec` request carrying only the argv under test.
#[must_use]
pub fn request(argv: &[&str]) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

/// A minimal `command` request carrying only the command line under test.
#[must_use]
pub fn command_request(command: &str) -> ShellRequest {
    ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: None,
        command: Some(command.to_owned()),
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    }
}

/// A pure-rule policy whose roots do not exist; classification needs no
/// filesystem and elevation starts disabled.
#[must_use]
pub fn classify_policy() -> CommandPolicy {
    let mut policy = CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = SandboxCapabilities::files_only_allow();
    policy
}

/// A temporary workspace with one `Rw` root and one `Ro` root.
pub struct Fixture {
    /// Keeps the roots alive for the test.
    pub temp: TempDir,
    /// The read-write root.
    pub rw: PathBuf,
    /// The read-only root.
    pub ro: PathBuf,
    /// A policy matching both roots.
    pub policy: CommandPolicy,
}

/// Creates the standard two-root fixture.
#[must_use]
pub fn fixture() -> Fixture {
    let temp = tempfile::tempdir().expect("temp workspace");
    let rw = temp.path().join("rw");
    let ro = temp.path().join("ro");
    std::fs::create_dir_all(&rw).expect("create rw root");
    std::fs::create_dir_all(&ro).expect("create ro root");
    let mut policy = CommandPolicy::new(
        vec![rw.clone(), ro.clone()],
        vec![rw.clone()],
        vec![ro.clone()],
    );
    policy.capabilities = SandboxCapabilities::files_only_allow();
    Fixture {
        temp,
        rw,
        ro,
        policy,
    }
}

/// A policy rooted at `rw` only.
#[must_use]
pub fn policy_at(rw: &Path) -> CommandPolicy {
    let mut policy = CommandPolicy::new(vec![rw.to_path_buf()], vec![rw.to_path_buf()], Vec::new());
    policy.capabilities = SandboxCapabilities::files_only_allow();
    policy
}

/// The standard fixture with host capabilities, for tests that grade the
/// classifier's levels rather than the sandbox promise.
#[must_use]
pub fn host_fixture() -> (Fixture, CommandPolicy) {
    let fixture = fixture();
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::host();
    (fixture, policy)
}

/// Evaluates one `command` line against `policy`, rooted at `cwd`.
///
/// # Errors
///
/// Returns the evaluator's error unchanged; a `Deny` verdict arrives as
/// [`ShellError::Blocked`].
pub fn plan_for(line: &str, policy: &CommandPolicy, cwd: &Path) -> Result<Plan, ShellError> {
    evaluate(&command_request(line), policy, cwd, None)
}

/// The verdict of one `command` line, including a `Blocked` denial.
#[must_use]
pub fn verdict_for(line: &str, policy: &CommandPolicy, cwd: &Path) -> RiskVerdict {
    match plan_for(line, policy, cwd) {
        Ok(plan) => plan.verdict,
        Err(ShellError::Blocked { verdict }) => verdict,
        Err(other) => panic!("unexpected {other:?} for {line}"),
    }
}

/// A `$(...)` nest `depth` levels deep around `ls`.
#[must_use]
pub fn nested_substitution(depth: usize) -> String {
    let mut line = "ls".to_owned();
    for _ in 0..depth {
        line = format!("echo \"$({line})\"");
    }
    line
}

/// The rule ids of a verdict, in the verdict's order.
#[must_use]
pub fn rule_ids(verdict: &RiskVerdict) -> Vec<String> {
    verdict.rule_ids()
}

include!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/rsia_core_suite/support/recording_shell.rs"
));

/// An executor that always fails with one error.
pub struct FailingExecutor {
    /// Every request, in call order.
    pub calls: Mutex<Vec<ExecRequest>>,
    /// The failure to return.
    pub error: ShellError,
}

impl FailingExecutor {
    /// A failing executor with the given error.
    #[must_use]
    pub fn new(error: ShellError) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            error,
        }
    }

    /// The number of calls observed.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.lock().unwrap().len()
    }
}

impl CommandExecutor for FailingExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        self.calls.lock().unwrap().push(request);
        let error = self.error.clone();
        Box::pin(async move { Err(error) })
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

/// An audit sink that records every event.
#[derive(Default)]
pub struct RecordingAudit {
    /// Events, in record order.
    pub events: Mutex<Vec<ShellAuditEvent>>,
}

impl RecordingAudit {
    /// The recorded events.
    #[must_use]
    pub fn take(&self) -> Vec<ShellAuditEvent> {
        self.events.lock().unwrap().clone()
    }
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        self.events.lock().unwrap().push(event);
    }
}

/// The redaction policy used by the tool tests.
#[must_use]
pub fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::Terminal, RedactionMode::Mask)
}

/// A session manager with the given limits.
#[must_use]
pub fn session_manager_with(limits: SessionLimits) -> Arc<SessionManager> {
    Arc::new(SessionManager::new(limits, redaction(), None))
}

/// A session manager with the default test limits.
#[must_use]
pub fn session_manager() -> Arc<SessionManager> {
    session_manager_with(SessionLimits {
        max_active: 8,
        buffer_bytes: 1_048_576,
    })
}

/// A `shell.exec` configuration over `executor`, `sessions`, and the
/// operator's foreground budget, with the standard two-root workspace.
#[must_use]
pub fn shell_config_with(
    executor: Arc<dyn CommandExecutor>,
    sessions: Option<Arc<SessionManager>>,
    foreground_budget_ms: Option<u64>,
) -> (ShellToolConfig, TempDir) {
    let fixture = fixture();
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        policy: fixture.policy.clone(),
        cwd: fixture.rw.clone(),
        executor,
        audit: Arc::new(RecordingAudit::default()),
        redaction: redaction(),
        roots: Vec::new(),
        rebind: Arc::new(UnavailableRebinder),
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
        sessions,
        foreground_budget_ms,
    };
    (config, fixture.temp)
}

/// Runs one `shell.exec` request through `config`.
///
/// # Errors
///
/// Returns the tool error the call raises.
pub async fn run_shell(
    config: &ShellToolConfig,
    request: ShellRequest,
) -> Result<ToolResult, ToolError> {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    execute_shell(config, ToolCallId::new(), request, &ctx).await
}
