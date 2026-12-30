//! Builders shared by the `shell.session` test suites (spec 52.1, spec 52.5).

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_core::tools::output::default_policy;
use rsia_core::tools::shell::session::{
    SessionLimits, SessionManager, SessionRegistry, SessionSpawn, SessionStatus,
    ShellSessionProvider,
};
use rsia_core::tools::shell::{
    CommandPolicy, ExecRequest, HostExecutor, Launch, MAX_CAPTURE_BYTES_PER_STREAM, Plan,
    RiskLevel, RiskVerdict, SIGTERM_GRACE_MS, SandboxCapabilities, SessionLifecycleAction,
    SessionLifecycleAudit, ShellAuditEvent, ShellAuditKind, ShellAuditSink,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolError, ToolId};
use rsia_protocol::ToolCallId;

/// A session manager with the default test limits (8 active, 1 MiB buffer).
pub fn manager() -> Arc<SessionManager> {
    Arc::new(SessionManager::new(
        SessionLimits {
            max_active: 8,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

/// The command policy the `shell.session` suites start and judge with.
pub fn policy() -> CommandPolicy {
    let mut policy = CommandPolicy::new(Vec::new(), Vec::new(), Vec::new());
    policy.capabilities = SandboxCapabilities::enforced();
    policy
}

/// A host-backend spawn of `/bin/sh -c command`, behind a pty when `pty`.
pub fn spawn(command: &str, pty: bool) -> SessionSpawn {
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
        pty,
        persist: false,
        settle_ms: 200,
        policy: Some(policy()),
    }
}

/// The limits and cancel token one `shell.session` call borrows.
pub struct Call {
    limits: Limits,
    cancel: CancelToken,
}

impl Call {
    /// Default limits for one test call.
    pub fn new() -> Self {
        Self {
            limits: Limits::new(120_000, 512 * 1024),
            cancel: CancelToken::new(),
        }
    }

    /// The borrowed call context.
    pub fn ctx(&self) -> CallCtx<'_> {
        CallCtx::new(None, None, &self.limits, &self.cancel)
    }
}

impl Default for Call {
    fn default() -> Self {
        Self::new()
    }
}

/// A `shell.session` call with `args`.
pub fn write_call(id: ToolCallId, args: serde_json::Value) -> ToolCall {
    ToolCall::new(id, ToolId::new("shell.session").expect("valid id"), args)
}

/// The `od -An -tx1` byte dump of `output`, with non-hex words ignored.
pub fn hex_bytes(output: &str) -> Vec<u8> {
    output
        .split_whitespace()
        .filter(|token| token.len() <= 2 && token.chars().all(|c| c.is_ascii_hexdigit()))
        .filter_map(|token| u8::from_str_radix(token, 16).ok())
        .collect()
}

/// Polls `read` until the session output contains `needle`.
pub async fn read_until(manager: &SessionManager, id: &str, needle: &str) -> String {
    let mut seen = String::new();
    for _ in 0..150 {
        let (_, slice) = manager.read(id, None, 512 * 1024).expect("read");
        seen.push_str(&slice.output);
        if seen.contains(needle) {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("output never contained {needle:?}; saw {seen:?}");
}

/// A registry with the default test limits (8 active, 1 MiB buffer).
pub fn registry() -> Arc<SessionRegistry> {
    registry_with_max_active(8)
}

/// A registry with its own active limit (8 unless a test narrows it).
pub fn registry_with_max_active(max_active: usize) -> Arc<SessionRegistry> {
    Arc::new(SessionRegistry::new(
        SessionLimits {
            max_active,
            buffer_bytes: 1_048_576,
        },
        default_policy(SourceKind::Terminal, RedactionMode::Mask),
        None,
    ))
}

/// Opens `/bin/sh -c command` under `scope` and returns the session id.
pub async fn open_sleeping(scope: &Arc<SessionManager>, command: &str) -> String {
    let call = Call::new();
    scope
        .open(spawn(command, false), &call.ctx())
        .await
        .expect("opens")
        .id
}

/// A shell command that blocks on one stdin line before running `script`.
///
/// Tests that must act on a still-running session before its command exits use
/// this instead of a sleep, so a loaded machine cannot race the exit.
pub fn gated(script: &str) -> String {
    format!("read _; {script}")
}

/// Releases a session opened with [`gated`], letting its script run.
pub fn release(scope: &Arc<SessionManager>, id: &str) {
    scope.write(id, "go", true).expect("releases the gate");
}

/// Polls `read` until the session status is no longer `Running`.
pub async fn wait_until_terminal(scope: &Arc<SessionManager>, id: &str) -> SessionStatus {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (handle, _) = scope.read(id, None, 65_536).expect("read");
        if !matches!(handle.status, SessionStatus::Running) {
            return handle.status;
        }
        assert!(std::time::Instant::now() < deadline, "session never ended");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The `shell.session` tool id.
pub fn spec_id() -> ToolId {
    ToolId::new("shell.session").expect("the tool id is valid")
}

/// Runs one `shell.session` call through `provider` with fresh default limits.
pub async fn call_session(
    provider: &ShellSessionProvider,
    args: serde_json::Value,
) -> Result<rsia_extension::ToolResult, ToolError> {
    let holder = Call::new();
    provider
        .run(
            ToolCall::new(ToolCallId::new(), spec_id(), args),
            &holder.ctx(),
        )
        .await
}

/// A sink that keeps every lifecycle audit event for assertions.
#[derive(Default)]
pub struct RecordingAudit {
    events: std::sync::Mutex<Vec<ShellAuditEvent>>,
}

impl ShellAuditSink for RecordingAudit {
    fn record(&self, event: ShellAuditEvent) {
        if event.kind == ShellAuditKind::SessionLifecycle {
            self.events.lock().expect("audit lock").push(event);
        }
    }
}

impl RecordingAudit {
    /// Every lifecycle event recorded so far.
    pub fn lifecycle(&self) -> Vec<SessionLifecycleAudit> {
        self.events
            .lock()
            .expect("audit lock")
            .iter()
            .filter_map(|event| event.session_lifecycle.clone())
            .collect()
    }

    /// Only the handoff events recorded so far.
    pub fn handoffs(&self) -> Vec<SessionLifecycleAudit> {
        self.lifecycle()
            .into_iter()
            .filter(|event| event.action == SessionLifecycleAction::HandedOff)
            .collect()
    }
}

/// A registry with the default test limits and `audit` as its lifecycle sink.
pub fn registry_with_audit(audit: &Arc<RecordingAudit>) -> Arc<SessionRegistry> {
    Arc::new(
        SessionRegistry::new(
            SessionLimits {
                max_active: 8,
                buffer_bytes: 1_048_576,
            },
            default_policy(SourceKind::Terminal, RedactionMode::Mask),
            None,
        )
        .with_audit(Arc::clone(audit) as Arc<dyn ShellAuditSink>),
    )
}
