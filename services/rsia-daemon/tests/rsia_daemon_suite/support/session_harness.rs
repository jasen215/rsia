//! A turn-tooling harness shared by the `shell.session` daemon suites
//! (spec 52.1 §3 rules 4, 6 to 9, 13, 14; spec 52.5 §4).
//!
//! The harness drives the real [`build_turn_tooling`] over the host backend,
//! so the gate, the approval broker, the policy hook, the precondition, the
//! dispatch, and the turn's session manager are the production ones.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use super::turn_fixture::{TurnFixture, default_input, empty_deployment};
use rsia_core::config::{DeploymentConfig, load_deployment};
use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::process::identity::IdentityRegistry;
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::TASK_COMPLETE_ID;
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, Responder, RouteError,
    ToolGateOutcome, ToolInvocation,
};
use rsia_core::tools::shell::TerminationReason;
use rsia_core::tools::shell::session::{DEFAULT_SESSION_TTL_MS, SessionLimits, SessionRegistry};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{
    DaemonSessionNotices, DaemonShellSessions, ToolingDeps, TurnTooling, build_turn_tooling,
};
use rsia_daemon::turn_context::TurnGate;
use rsia_daemon::{
    DaemonLog, McpHost, MemoryStore, PermissionService, TodoWriteStore, WorkspaceLeases,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{Capability, ToolCall, ToolId, ToolSpec};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalDecision, ApprovalPolicy, ApprovalRequestedPayload,
    ContentBlock, PromptRole, RootMode, SessionEvent, SessionId, SessionMessage, Timestamp,
    ToolCallId,
};
use rustix::process::Pid;
use serde_json::{Value, json};

/// Approves every tool approval request, the way an operator watching the
/// host-backend prompts would.
///
/// The broker is filled in after the hub is built; `send_requested` runs while
/// the broker awaits the answer, so the response goes through a task.
pub struct ApprovingSender {
    pub broker: Arc<std::sync::OnceLock<Arc<rsia_core::tools::policy::ApprovalBroker>>>,
    pub session_id: rsia_protocol::SessionId,
    pub agent_id: rsia_protocol::AgentId,
    /// Every approval card the sender saw, in order.
    pub seen: Arc<Mutex<Vec<SeenRequest>>>,
    /// Whether the sender answers "remember", which fills the approval cache.
    pub remember: bool,
}

/// One approval card the approving sender saw.
#[derive(Debug, Clone)]
pub struct SeenRequest {
    /// The card summary text.
    pub summary: String,
    /// The wire tool id the card names.
    pub tool_id: Option<String>,
    /// Whether the card offers to remember a rule.
    pub can_remember: Option<bool>,
}

impl ApprovalSender for ApprovingSender {
    fn send_requested(
        &self,
        notice: ApprovalNotice,
        _route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        if let Ok(mut seen) = self.seen.lock() {
            seen.push(SeenRequest {
                summary: payload.summary.clone(),
                tool_id: payload.tool_id.clone(),
                can_remember: payload.can_remember,
            });
        }
        let _ = notice;
        if let Some(broker) = self.broker.get() {
            let broker = Arc::clone(broker);
            let responder = Responder {
                session_id: self.session_id,
                agent_id: self.agent_id.clone(),
            };
            let approval_id = payload.approval_id;
            let remember = self.remember;
            tokio::spawn(async move {
                let _ = broker.respond(responder, approval_id, ApprovalDecision::Allow, remember);
            });
        }
        Ok(())
    }

    fn send_decided(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalDecidedPayload,
    ) {
    }
}

pub fn parent_builtin_specs() -> Vec<ToolSpec> {
    parent_builtin_specs_with(Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS), false)
}

/// The parent builtin table whose `shell.exec` description matches
/// `foreground_budget_ms` (spec 52.4 §2.1 item 5) and the sticky switch
/// (spec 52.6 §3 rule 11).
pub fn parent_builtin_specs_with(foreground_budget_ms: Option<u64>, sticky: bool) -> Vec<ToolSpec> {
    let mut tools =
        rsia_core::tools::builtin_tool_specs_with_default_handoff(foreground_budget_ms, sticky);
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    tools.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    tools.sort_by(|left, right| left.id.cmp(&right.id));
    tools
}

/// Loads a deployment from a temporary `config.toml`.
pub fn deployment_from(text: &str) -> DeploymentConfig {
    let dir = tempfile::tempdir().expect("temp config root");
    std::fs::write(dir.path().join("config.toml"), text).expect("config.toml");
    load_deployment(dir.path()).expect("the deployment loads")
}

pub struct Harness {
    pub fixture: TurnFixture,
    pub generation: ResolvedWorkspace,
    pub binding: SessionBinding,
    pub sandbox: Arc<SandboxService>,
    pub sandbox_proxy: Arc<rsia_daemon::sandbox_proxy::SandboxProxyRegistry>,
    pub approvals: Arc<ApprovalHub>,
    pub todo: Arc<TodoWriteStore>,
    pub leases: Arc<WorkspaceLeases>,
    pub write_locks: Arc<WriteLocks>,
    pub capabilities: Vec<Capability>,
    pub memory: Arc<MemoryStore>,
    pub mcp: Arc<McpHost>,
    pub deployment: DeploymentConfig,
    pub excluded_tool_ids: Vec<ToolId>,
    /// Keeps the turn's working directory alive for the harness's lifetime.
    pub _workspace: tempfile::TempDir,
    /// Every approval card the harness's sender saw, in order.
    pub seen_requests: Arc<Mutex<Vec<SeenRequest>>>,
    /// The daemon-held process session registry shared by every turn this
    /// harness builds (spec 52.7 §3 rule 10).
    pub shell_sessions: Arc<DaemonShellSessions>,
    /// The turn gate the notice path shares with a turn (spec 52.7 §3 rule 6).
    pub gate: Arc<TurnGate>,
}

impl Harness {
    /// The turn's working directory inside the kept temp root.
    pub fn workspace(&self) -> PathBuf {
        self._workspace.path().join("workspace")
    }

    pub fn new(deployment: DeploymentConfig) -> Self {
        Self::with_approver(deployment, false)
    }

    /// The same harness, with an approver that answers "remember" so an
    /// identical call hits the approval cache.
    pub fn new_remembering(deployment: DeploymentConfig) -> Self {
        Self::with_approver(deployment, true)
    }

    fn with_approver(deployment: DeploymentConfig, remember: bool) -> Self {
        Self::with_options_and_approver(
            deployment,
            parent_builtin_specs(),
            true,
            Vec::new(),
            remember,
        )
    }

    /// Builds a harness with the given frozen tools, turn source, and excluded
    /// tool ids (spec 52.4 §3 rule 7).
    pub fn with_options(
        deployment: DeploymentConfig,
        tools: Vec<ToolSpec>,
        local_operator: bool,
        excluded_tool_ids: Vec<ToolId>,
    ) -> Self {
        Self::with_options_and_approver(deployment, tools, local_operator, excluded_tool_ids, false)
    }

    fn with_options_and_approver(
        deployment: DeploymentConfig,
        tools: Vec<ToolSpec>,
        local_operator: bool,
        excluded_tool_ids: Vec<ToolId>,
        remember: bool,
    ) -> Self {
        let workspace_temp = tempfile::tempdir().expect("temp workspace");
        let workspace = workspace_temp.path().join("workspace");
        std::fs::create_dir_all(&workspace).expect("the workspace root is creatable");
        let mut input = default_input();
        input.tools = tools;
        input.local_operator = local_operator;
        input.approval_policy = ApprovalPolicy::Never;
        input.prompt_role = PromptRole::Parent;
        input.cwd = workspace.to_string_lossy().into_owned();
        let session_id = input.session_id;
        let agent_id = input.session.agent_id.clone();
        let fixture = TurnFixture::new_with_input(input, vec![], "");
        let context = &fixture.build.context;

        let generation = ResolvedWorkspace {
            workspace_id: context.workspace_id(),
            generation: context.workspace_generation(),
            roots: vec![WorkspaceRoot {
                path: workspace,
                mode: RootMode::Rw,
                primary: true,
            }],
        };
        let binding = SessionBinding {
            agent_id: context.agent_id(),
            workspace_id: context.workspace_id(),
            workspace_generation: context.workspace_generation(),
            preset_id: context.preset_id(),
            preset_generation: context.preset_generation(),
            preset_prompt_hash: context.preset_prompt_hash().clone(),
            security_profile: None,
        };
        let data = fixture.temp.root().join("sandbox");
        let sandbox = Arc::new(SandboxService::for_test(
            SandboxConfig::default(),
            SandboxPaths {
                data_root: data.clone(),
                socket: data.join("run/rsia.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
        ));
        let seen_requests = Arc::new(Mutex::new(Vec::new()));
        let broker = Arc::new(std::sync::OnceLock::new());
        let router = Arc::new(ApprovalRouter::new());
        router.register_approver(session_id, 1);
        let approvals = Arc::new(ApprovalHub::new(
            router,
            Arc::new(ApprovingSender {
                broker: Arc::clone(&broker),
                session_id,
                agent_id,
                seen: Arc::clone(&seen_requests),
                remember,
            }),
        ));
        let _ = broker.set(Arc::clone(approvals.broker()));
        let todo = Arc::new(TodoWriteStore::new(
            Arc::clone(&fixture.store),
            Arc::clone(&fixture.writer),
        ));
        let leases = Arc::new(WorkspaceLeases::new(
            Arc::clone(&fixture.index),
            Arc::clone(&fixture.clock),
        ));
        let memory = Arc::new(MemoryStore::new(fixture.temp.root().join("workspaces")));
        let log = Arc::new(
            DaemonLog::open(&fixture.temp.root().join("logs")).expect("the daemon log opens"),
        );
        let gate = Arc::new(TurnGate::new());
        let shell_registry = Arc::new(
            SessionRegistry::new(
                deployment.shell_config(),
                rsia_daemon::turn::session_redaction_policy(),
                Some(Arc::new(IdentityRegistry::for_data_root(
                    fixture.temp.root(),
                ))),
            )
            .with_residency_ttl(deployment.session_ttl_ms())
            .with_persist_dir(fixture.temp.root().join("run").join("sessions"))
            .with_audit(Arc::new(
                rsia_daemon::turn::DaemonSessionLifecycleAudit::new(Arc::clone(&log)),
            )),
        );
        let shell_notices = Arc::new(DaemonSessionNotices::new(
            Arc::clone(&shell_registry),
            Arc::clone(&fixture.writer),
            Arc::clone(&fixture.ids) as Arc<dyn rsia_core::turn::IdSource>,
            Arc::clone(&fixture.clock),
            Arc::clone(&gate),
            Arc::clone(&log),
        ));
        let mcp = McpHost::inactive(Arc::clone(&log));
        let registry_permissions = Arc::new(PermissionService::for_test(
            fixture.temp.root().join("permissions"),
            fixture.temp.root().join("workspaces"),
        ));
        Self {
            fixture,
            generation,
            binding,
            sandbox,
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
                registry_permissions,
            )),
            approvals,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            capabilities: vec![
                Capability::FsRead,
                Capability::FsWrite,
                Capability::CodeExecute,
                Capability::MemoryWrite,
            ],
            memory,
            mcp,
            deployment,
            excluded_tool_ids,
            _workspace: workspace_temp,
            seen_requests: Arc::clone(&seen_requests),
            shell_sessions: Arc::new(DaemonShellSessions::from_registry(
                shell_registry,
                Some(shell_notices),
            )),
            gate,
        }
    }

    pub async fn build(&self) -> TurnTooling {
        let fixture = &self.fixture;
        let meter: Arc<dyn Meter> = fixture.meter.clone();
        let goal_store = Arc::new(rsia_daemon::GoalStore::new(
            Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&fixture.writer),
            Arc::clone(&fixture.clock),
            None,
        ));
        let permissions_root = fixture.temp.root().join("permissions");
        std::fs::create_dir_all(&permissions_root).expect("the permission data root");
        // A real data root carries its deployment document; the policy store
        // integrity check fails closed without it (spec 315.4 §3.1).
        std::fs::write(permissions_root.join("config.toml"), "schema = 1\n").expect("config.toml");
        let permissions = Arc::new(PermissionService::for_test(
            permissions_root,
            fixture.temp.root().join("workspaces"),
        ));
        build_turn_tooling(
            &fixture.build,
            &self.binding,
            &self.generation,
            ToolingDeps {
                index: &fixture.index,
                writer: &fixture.writer,
                todo_store: &self.todo,
                goal_store: &goal_store,
                goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
                sandbox: &self.sandbox,
                sandbox_proxy: &self.sandbox_proxy,
                deployment: &self.deployment,
                leases: &self.leases,
                lease_holder: fixture.build.context.session_id(),
                approval_root: fixture.build.context.session_id(),
                host_processes: None,
                shell_sessions: &self.shell_sessions,
                approval_anchor: None,
                parent_tool_policy_hash: fixture.build.context.tool_policy_hash().clone(),
                write_locks: &self.write_locks,
                allowed_tool_ids: None,
                approvals: &self.approvals,
                meter,
                clock: Arc::clone(&fixture.clock),
                log: &fixture.log,
                capabilities: &self.capabilities,
                task: None,
                mcp: &self.mcp,
                cron: None,
                mcp_specs: &[],
                add_dirs: &[],
                permissions: &permissions,
                memory: &self.memory,
                approval_denied: None,
                approval_timeout_ms: 60_000,
                group_scope: None,
                group_audit: None,
                approval_key: None,
                client_env: None,
                cron_origin: false,
                excluded_tool_ids: &self.excluded_tool_ids,
                excluded_tool_prefixes: &[],
            },
        )
        .await
        .expect("tooling builds")
    }
}

pub fn invocation<'a>(
    tooling: &'a TurnTooling,
    ctx: &'a rsia_core::context::turn_context::TurnContext,
    name: &str,
    args: Value,
) -> ToolInvocation<'a> {
    let id = tooling.resolve(name).expect("the test tool is visible");
    let call = ToolCall::new(ToolCallId::new(), id.clone(), args);
    tooling.validate(&call).expect("the test args are valid");
    ToolInvocation {
        call,
        spec: tooling.spec_for(&id),
        policy: &tooling.policy,
        turn_limits: tooling.turn_limits(),
        request_limits: None,
        ctx,
        notice: ApprovalNotice {
            session_id: ctx.session_id(),
            seq: 1,
            created_at: Timestamp::from_millis(0),
        },
    }
}

pub fn executed(outcome: ToolGateOutcome) -> rsia_extension::ToolResult {
    match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    }
}

pub fn failed(outcome: ToolGateOutcome) -> rsia_core::tools::policy::ToolFailure {
    match outcome {
        ToolGateOutcome::Failed(failure) => failure,
        other => panic!("expected Failed, got {other:?}"),
    }
}

pub async fn call_tool(
    tooling: &TurnTooling,
    ctx: &rsia_core::context::turn_context::TurnContext,
    name: &str,
    args: Value,
) -> rsia_extension::ToolResult {
    let abort = AbortCell::new();
    let call = invocation(tooling, ctx, name, args);
    executed(tooling.invoke(&call, &abort).await)
}

/// The process session id on the fixed running status line.
pub fn running_id(text: &str) -> String {
    const SUFFIX: &str =
        " is running. Do not poll it, and do not start another command for the same result.";
    text.lines()
        .find_map(|line| {
            line.strip_suffix(SUFFIX)
                .and_then(|head| head.strip_prefix("Session "))
                .map(str::to_owned)
        })
        .expect("a running status line")
}

/// Builds a command that records the session process id in `<name>.pid` under
/// the harness workspace and replaces the shell with `sleep <secs>`, so the
/// recorded id stays the session's own process.
pub fn sleeper(name: &str, secs: u32) -> String {
    format!("echo $$ > {name}.pid; exec sleep {secs}")
}

/// Builds a command that waits for `<name>.gate` in the harness workspace
/// before running `script`, so a test can act on the still-running session.
pub fn gated_command(name: &str, script: &str) -> String {
    format!("while [ ! -e {name}.gate ]; do sleep 0.01; done; {script}")
}

/// Creates the gate file that releases a [`gated_command`].
pub fn open_gate(workspace: &Path, name: &str) {
    std::fs::write(workspace.join(format!("{name}.gate")), b"go").expect("the gate file writes");
}

/// Whether the process recorded for `name` in the harness workspace is alive.
///
/// `kill(pid, 0)` checks existence without signalling. `ps` is not usable
/// here: the macOS network-denial wrapper refuses to execute `/bin/ps`.
pub fn process_alive(workspace: &Path, name: &str) -> bool {
    let text = std::fs::read_to_string(workspace.join(format!("{name}.pid"))).unwrap_or_default();
    let Some(pid) = text.trim().parse::<i32>().ok().and_then(Pid::from_raw) else {
        return false;
    };
    match rustix::process::test_kill_process(pid) {
        Ok(()) => true,
        Err(error) => error == rustix::io::Errno::PERM,
    }
}

/// Waits until the process recorded for `name` is gone, up to `timeout`.
pub async fn wait_until_gone(workspace: &Path, name: &str, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while process_alive(workspace, name) {
        assert!(
            std::time::Instant::now() < deadline,
            "{name} is still alive"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Waits until the process recorded for `name` is running, up to `timeout`.
///
/// A `yield_ms: 0` handoff returns before the shell has written its pid file.
pub async fn wait_until_alive(workspace: &Path, name: &str, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while !process_alive(workspace, name) {
        assert!(std::time::Instant::now() < deadline, "{name} never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

pub fn host_deployment() -> DeploymentConfig {
    empty_deployment()
}

pub fn hex_bytes(output: &str) -> Vec<u8> {
    output
        .split_whitespace()
        .filter(|token| token.len() <= 2 && token.chars().all(|c| c.is_ascii_hexdigit()))
        .filter_map(|token| u8::from_str_radix(token, 16).ok())
        .collect()
}

/// Reads a session until its output contains `needle`, then returns the whole
/// output seen.
pub async fn read_until(
    tooling: &TurnTooling,
    ctx: &rsia_core::context::turn_context::TurnContext,
    id: &str,
    needle: &str,
) -> String {
    let mut seen = String::new();
    for _ in 0..150 {
        let slice = call_tool(
            tooling,
            ctx,
            "shell_session",
            json!({"action": "read", "session_id": id}),
        )
        .await;
        assert!(!slice.is_error, "{}", slice.output);
        seen.push_str(&slice.output);
        if seen.contains(needle) {
            return seen;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("output never contained {needle:?}; saw {seen:?}");
}

/// Opens a PTY process session and returns its id and handoff text.
pub async fn open_pty(
    tooling: &TurnTooling,
    ctx: &rsia_core::context::turn_context::TurnContext,
    command: &str,
) -> (String, String) {
    let handoff = call_tool(
        tooling,
        ctx,
        "shell_exec",
        json!({"command": command, "pty": true, "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    (running_id(&handoff.output), handoff.output)
}

/// Reads session output until the `od` hex dump has `count` bytes or the
/// attempt budget runs out.
pub async fn read_hex_until(
    tooling: &TurnTooling,
    ctx: &rsia_core::context::turn_context::TurnContext,
    id: &str,
    count: usize,
) -> Vec<u8> {
    let mut seen = String::new();
    for _ in 0..150 {
        let slice = call_tool(
            tooling,
            ctx,
            "shell_session",
            json!({"action": "read", "session_id": id}),
        )
        .await;
        assert!(!slice.is_error, "{}", slice.output);
        seen.push_str(&slice.output);
        let bytes = hex_bytes(&seen);
        if bytes.len() >= count {
            return bytes;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("never saw {count} dumped bytes; saw {seen:?}");
}

/// Waits until `needle` appeared in the handoff text or the later session
/// output, and returns everything seen.
pub async fn wait_for_output(
    tooling: &TurnTooling,
    ctx: &rsia_core::context::turn_context::TurnContext,
    id: &str,
    handoff: &str,
    needle: &str,
) -> String {
    if handoff.contains(needle) {
        return handoff.to_owned();
    }
    let later = read_until(tooling, ctx, id, needle).await;
    format!("{handoff}{later}")
}

/// The `shell.session` write approval cards the harness saw, in order.
pub fn write_requests(harness: &Harness) -> Vec<SeenRequest> {
    harness
        .seen_requests
        .lock()
        .expect("the seen list locks")
        .iter()
        .filter(|request| request.summary.starts_with("shell session write "))
        .cloned()
        .collect()
}

/// The `shell.audit` lines of the daemon log.
pub fn audit_lines(harness: &Harness) -> Vec<String> {
    let log = std::fs::read_to_string(harness.fixture.log.path()).expect("the log reads");
    log.lines()
        .filter(|line| line.contains("shell.audit "))
        .map(str::to_owned)
        .collect()
}

/// Polls `read` on `scope` until the session status is no longer `Running`
/// (spec 52.9 e2e).
pub async fn wait_until_terminal(
    scope: &Arc<rsia_core::tools::shell::session::SessionManager>,
    id: &str,
) {
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let (handle, _) = scope.read(id, None, 65_536).expect("read");
        if !matches!(
            handle.status,
            rsia_core::tools::shell::session::SessionStatus::Running
        ) {
            return;
        }
        assert!(std::time::Instant::now() < deadline, "session never ended");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Every completion notice in `session`'s log, in order (spec 52.7 §3 rule
/// 3; spec 52.9 §3 rule 8).
pub fn notice_messages(harness: &Harness, session: SessionId) -> Vec<SessionMessage> {
    harness
        .fixture
        .store
        .read_from(session, 0, 1_000)
        .expect("the log reads")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.source.producer
                    == rsia_core::tools::shell::session::SESSION_NOTICE_PRODUCER =>
            {
                Some(message)
            }
            _ => None,
        })
        .collect()
}

/// The text blocks of one message joined for assertions.
pub fn message_text(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}
