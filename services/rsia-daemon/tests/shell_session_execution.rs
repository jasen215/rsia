#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! Process sessions end to end through one turn's tooling (spec 52.1 §3
//! rules 4, 6 to 9, 13, 14; D-01 to D-08).
//!
//! The harness drives the real [`build_turn_tooling`] over the host backend,
//! so the gate, the policy hook, the precondition, the dispatch, and the
//! turn's session manager are the production ones.

pub mod support;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::{DeploymentConfig, load_deployment};
use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, Responder, RouteError,
    ToolGateOutcome, ToolInvocation,
};
use rsia_core::tools::shell::TerminationReason;
use rsia_core::tools::{TASK_COMPLETE_ID, builtin_tool_specs};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{ToolingDeps, TurnTooling, build_turn_tooling};
use rsia_daemon::{
    DaemonLog, McpHost, MemoryStore, PermissionService, TodoWriteStore, WorkspaceLeases,
};
use rsia_extension::{Capability, ToolCall, ToolId, ToolSpec};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalDecision, ApprovalPolicy, ApprovalRequestedPayload, PromptRole,
    RootMode, Timestamp, ToolCallId,
};
use rustix::process::Pid;
use serde_json::{Value, json};
use support::turn_fixture::{TurnFixture, default_input, empty_deployment};

/// Approves every tool approval request, the way an operator watching the
/// host-backend prompts would.
///
/// The broker is filled in after the hub is built; `send_requested` runs while
/// the broker awaits the answer, so the response goes through a task.
struct ApprovingSender {
    broker: Arc<std::sync::OnceLock<Arc<rsia_core::tools::policy::ApprovalBroker>>>,
    session_id: rsia_protocol::SessionId,
    agent_id: rsia_protocol::AgentId,
}

impl ApprovalSender for ApprovingSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        if let Some(broker) = self.broker.get() {
            let broker = Arc::clone(broker);
            let responder = Responder {
                session_id: self.session_id,
                agent_id: self.agent_id.clone(),
            };
            let approval_id = payload.approval_id;
            tokio::spawn(async move {
                let _ = broker.respond(responder, approval_id, ApprovalDecision::Allow, false);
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

fn parent_builtin_specs() -> Vec<ToolSpec> {
    parent_builtin_specs_with(Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS))
}

/// The parent builtin table whose `shell.exec` description matches
/// `foreground_budget_ms` (spec 52.4 §2.1 item 5).
fn parent_builtin_specs_with(foreground_budget_ms: Option<u64>) -> Vec<ToolSpec> {
    let mut tools = rsia_core::tools::builtin_tool_specs_with_default_handoff(foreground_budget_ms);
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    tools.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    tools.sort_by(|left, right| left.id.cmp(&right.id));
    tools
}

/// Loads a deployment from a temporary `config.toml`.
fn deployment_from(text: &str) -> DeploymentConfig {
    let dir = tempfile::tempdir().expect("temp config root");
    std::fs::write(dir.path().join("config.toml"), text).expect("config.toml");
    load_deployment(dir.path()).expect("the deployment loads")
}

struct Harness {
    fixture: TurnFixture,
    generation: ResolvedWorkspace,
    binding: SessionBinding,
    sandbox: Arc<SandboxService>,
    sandbox_proxy: Arc<rsia_daemon::sandbox_proxy::SandboxProxyRegistry>,
    approvals: Arc<ApprovalHub>,
    todo: Arc<TodoWriteStore>,
    leases: Arc<WorkspaceLeases>,
    write_locks: Arc<WriteLocks>,
    capabilities: Vec<Capability>,
    memory: Arc<MemoryStore>,
    mcp: Arc<McpHost>,
    deployment: DeploymentConfig,
    excluded_tool_ids: Vec<ToolId>,
    /// Keeps the turn's working directory alive for the harness's lifetime.
    _workspace: tempfile::TempDir,
}

impl Harness {
    /// The turn's working directory inside the kept temp root.
    fn workspace(&self) -> PathBuf {
        self._workspace.path().join("workspace")
    }

    fn new(deployment: DeploymentConfig) -> Self {
        Self::with_options(deployment, parent_builtin_specs(), true, Vec::new())
    }

    /// Builds a harness with the given frozen tools, turn source, and excluded
    /// tool ids (spec 52.4 §3 rule 7).
    fn with_options(
        deployment: DeploymentConfig,
        tools: Vec<ToolSpec>,
        local_operator: bool,
        excluded_tool_ids: Vec<ToolId>,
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
        let broker = Arc::new(std::sync::OnceLock::new());
        let router = Arc::new(ApprovalRouter::new());
        router.register_approver(session_id, 1);
        let approvals = Arc::new(ApprovalHub::new(
            router,
            Arc::new(ApprovingSender {
                broker: Arc::clone(&broker),
                session_id,
                agent_id,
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
        let mcp = McpHost::inactive(Arc::clone(&log));
        Self {
            fixture,
            generation,
            binding,
            sandbox,
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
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
        }
    }

    async fn build(&self) -> TurnTooling {
        let fixture = &self.fixture;
        let meter: Arc<dyn Meter> = fixture.meter.clone();
        let goal_store = Arc::new(rsia_daemon::GoalStore::new(
            Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&fixture.writer),
            Arc::clone(&fixture.clock),
            None,
        ));
        let permissions = Arc::new(PermissionService::for_test(
            fixture.temp.root().join("permissions"),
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

fn invocation<'a>(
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

fn executed(outcome: ToolGateOutcome) -> rsia_extension::ToolResult {
    match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    }
}

fn failed(outcome: ToolGateOutcome) -> rsia_core::tools::policy::ToolFailure {
    match outcome {
        ToolGateOutcome::Failed(failure) => failure,
        other => panic!("expected Failed, got {other:?}"),
    }
}

async fn call_tool(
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
fn running_id(text: &str) -> String {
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
fn sleeper(name: &str, secs: u32) -> String {
    format!("echo $$ > {name}.pid; exec sleep {secs}")
}

/// Whether the process recorded for `name` in the harness workspace is alive.
///
/// `kill(pid, 0)` checks existence without signalling. `ps` is not usable
/// here: the macOS network-denial wrapper refuses to execute `/bin/ps`.
fn process_alive(workspace: &Path, name: &str) -> bool {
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
async fn wait_until_gone(workspace: &Path, name: &str, timeout: Duration) {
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
async fn wait_until_alive(workspace: &Path, name: &str, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    while !process_alive(workspace, name) {
        assert!(std::time::Instant::now() < deadline, "{name} never started");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn host_deployment() -> DeploymentConfig {
    empty_deployment()
}

#[tokio::test]
async fn a_running_handoff_reads_and_waits_through_shell_session() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf one; sleep 2; printf two", "yield_ms": 300}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    assert!(
        handoff.output.ends_with(
            " is running. Do not poll it, and do not start another command for the same result."
        ),
        "{}",
        handoff.output
    );
    assert!(!handoff.output.contains("Exit code:"), "{}", handoff.output);
    let id = running_id(&handoff.output);

    let listed = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(!listed.is_error, "{}", listed.output);
    assert!(listed.output.contains(&id), "{}", listed.output);
    assert!(
        listed.output.contains("Sessions: 1/8 active"),
        "{}",
        listed.output
    );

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
    assert!(!waited.output.contains("Exit code:"), "{}", waited.output);
    let _ = abort;
}

#[tokio::test]
async fn turn_end_kills_the_turn_sessions() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("turn-end", 247), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 1/8 active"),
        "{}",
        list.output
    );
    wait_until_alive(&harness.workspace(), "turn-end", Duration::from_secs(5)).await;

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(&harness.workspace(), "turn-end", Duration::from_secs(5)).await;
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn turn_cancel_and_estop_kill_the_turn_sessions() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("turn-cancel", 249), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    wait_until_alive(&harness.workspace(), "turn-cancel", Duration::from_secs(5)).await;

    // Cancel and estop both call the same turn-end shutdown with `Cancelled`.
    tooling
        .shutdown_sessions(TerminationReason::Cancelled)
        .await;
    wait_until_gone(&harness.workspace(), "turn-cancel", Duration::from_secs(5)).await;
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn session_limit_refuses_the_third_session_with_closeable_ids() {
    let harness = Harness::new(deployment_from("[shell]\nsession_max_active = 2\n"));
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let mut ids = Vec::new();
    for (name, secs) in [("limit-one", 251), ("limit-two", 253)] {
        let handoff = call_tool(
            &tooling,
            ctx,
            "shell_exec",
            json!({"command": sleeper(name, secs), "yield_ms": 0}),
        )
        .await;
        assert!(!handoff.is_error, "{}", handoff.output);
        ids.push(running_id(&handoff.output));
        wait_until_alive(&harness.workspace(), name, Duration::from_secs(5)).await;
    }

    let third = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("limit-three", 255), "yield_ms": 0}),
    )
    .await;
    assert!(third.is_error, "{}", third.output);
    let envelope: Value = serde_json::from_str(&third.output).expect("the envelope is JSON");
    assert_eq!(envelope["error"]["code"], "session_limit");
    let mut listed: Vec<String> = envelope["error"]["details"]["sessions"]
        .as_array()
        .expect("the closeable ids are listed")
        .iter()
        .map(|value| value.as_str().expect("an id string").to_owned())
        .collect();
    listed.sort();
    let mut expected = ids.clone();
    expected.sort();
    assert_eq!(listed, expected);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 2/2 active"),
        "{}",
        list.output
    );
    assert!(!process_alive(&harness.workspace(), "limit-three"));

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(&harness.workspace(), "limit-one", Duration::from_secs(5)).await;
    wait_until_gone(&harness.workspace(), "limit-two", Duration::from_secs(5)).await;
}

#[tokio::test]
async fn explicit_timeout_kills_and_missing_timeout_does_not() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let timed_out = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("timeout", 257), "yield_ms": 5_000, "timeout_ms": 200}),
    )
    .await;
    assert!(timed_out.is_error, "{}", timed_out.output);
    assert!(
        timed_out
            .output
            .contains("Command timed out and was terminated."),
        "{}",
        timed_out.output
    );
    assert!(
        timed_out.output.contains("Exit code: 124"),
        "{}",
        timed_out.output
    );
    assert!(
        !process_alive(&harness.workspace(), "timeout"),
        "the group is gone"
    );

    // Without an explicit timeout_ms the session has no hard deadline: the
    // 5 s window collects the natural exit.
    let natural = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "sleep 1; printf done", "yield_ms": 5_000}),
    )
    .await;
    assert!(!natural.is_error, "{}", natural.output);
    assert!(natural.output.contains("done"), "{}", natural.output);
    assert!(
        !natural
            .output
            .contains("Command timed out and was terminated."),
        "{}",
        natural.output
    );
}

#[tokio::test]
async fn shell_session_and_shell_exec_reject_each_others_parameters() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;

    for args in [
        json!({"command": "true", "session_id": "ps-x"}),
        json!({"command": "true", "action": "list"}),
    ] {
        let id = tooling
            .resolve("shell_exec")
            .expect("shell.exec is visible");
        let call = ToolCall::new(ToolCallId::new(), id, args.clone());
        let error = tooling
            .validate(&call)
            .expect_err("shell.exec refuses session fields");
        assert!(
            matches!(error, rsia_extension::ToolError::InvalidParams { .. }),
            "{args}: {error:?}"
        );
    }
    let session_id = tooling
        .resolve("shell_session")
        .expect("shell.session is visible");
    let call = ToolCall::new(
        ToolCallId::new(),
        session_id,
        json!({"action": "list", "command": "true"}),
    );
    let error = tooling
        .validate(&call)
        .expect_err("shell.session refuses shell.exec fields");
    assert!(
        matches!(error, rsia_extension::ToolError::InvalidParams { .. }),
        "{error:?}"
    );
}

#[tokio::test]
async fn an_invalid_action_combination_writes_no_audit_and_changes_nothing() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": sleeper("invalid-action", 259), "yield_ms": 0}),
    )
    .await;
    assert!(!handoff.is_error, "{}", handoff.output);
    wait_until_alive(
        &harness.workspace(),
        "invalid-action",
        Duration::from_secs(5),
    )
    .await;

    let log_before = std::fs::read_to_string(harness.fixture.log.path()).expect("the log reads");
    let audits_before = log_before
        .lines()
        .filter(|line| line.contains("shell.audit "))
        .count();

    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "list", "session_id": "ps-x"}),
    );
    let failure = failed(tooling.invoke(&call, &abort).await);
    assert_eq!(failure.code, rsia_protocol::ErrorCode::InvalidParams);
    assert_eq!(failure.details["field"], json!("session_id"));

    let log_after = std::fs::read_to_string(harness.fixture.log.path()).expect("the log reads");
    let audits_after = log_after
        .lines()
        .filter(|line| line.contains("shell.audit "))
        .count();
    assert_eq!(audits_before, audits_after, "no audit line is written");
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 1/8 active"),
        "{}",
        list.output
    );

    tooling.shutdown_sessions(TerminationReason::Killed).await;
    wait_until_gone(
        &harness.workspace(),
        "invalid-action",
        Duration::from_secs(5),
    )
    .await;
}

#[tokio::test]
async fn session_mode_calls_never_spill() {
    let harness = Harness::new(host_deployment());
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();

    let big = "i=0; while [ $i -lt 7000 ]; do echo aaaaaaaaaa; i=$((i+1)); done; printf tail";
    let handoff = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": big, "yield_ms": 900}),
    )
    .await;
    assert!(
        !handoff.output.contains(" spilling to "),
        "{}",
        handoff.output
    );
    assert!(
        !handoff.output.contains("spill"),
        "no spill line: {}",
        handoff.output
    );
    assert!(
        !harness.fixture.temp.root().join("tmp/spill").exists(),
        "no spill directory is created"
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

fn budget_deployment(budget_ms: u64) -> DeploymentConfig {
    deployment_from(&format!("[shell]\nforeground_budget_ms = {budget_ms}\n"))
}

#[tokio::test]
async fn the_default_foreground_budget_hands_off_and_waits_through_shell_session() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250)),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let handoff = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 2"})).await;
    assert!(!handoff.is_error, "{}", handoff.output);
    assert!(
        handoff.output.ends_with(
            " is running. Do not poll it, and do not start another command for the same result."
        ),
        "{}",
        handoff.output
    );
    let id = running_id(&handoff.output);
    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );

    // The default deployment states the default window in the description.
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(
        spec.description.contains("default window"),
        "{}",
        spec.description
    );
}

#[tokio::test]
async fn a_zero_budget_keeps_the_one_shot_result_and_omits_the_paragraph() {
    let harness = Harness::with_options(
        budget_deployment(0),
        parent_builtin_specs_with(None),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf done"}),
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("=== stdout ==="),
        "{}",
        result.output
    );
    assert!(result.output.contains("done"), "{}", result.output);
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(
        !spec.description.contains("default window"),
        "{}",
        spec.description
    );
}

#[tokio::test]
async fn a_window_exit_under_the_budget_releases_the_record_from_the_listing() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250)),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(
        &tooling,
        ctx,
        "shell_exec",
        json!({"command": "printf short"}),
    )
    .await;
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("=== stdout ==="),
        "{}",
        result.output
    );
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn a_non_local_turn_ignores_the_budget() {
    let harness = Harness::with_options(
        budget_deployment(250),
        parent_builtin_specs_with(Some(250)),
        false,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let result = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 1"})).await;
    // A non-local turn runs on the process backend, which the test
    // environment refuses; the point is that nothing was handed off.
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    let list = call_tool(&tooling, ctx, "shell_session", json!({"action": "list"})).await;
    assert!(
        list.output.contains("Sessions: 0/8 active"),
        "{}",
        list.output
    );
}

#[tokio::test]
async fn a_turn_without_visible_shell_session_ignores_the_budget() {
    let mut tools = parent_builtin_specs_with(Some(250));
    tools.retain(|spec| spec.id.as_str() != "shell.session");
    let excluded = vec![ToolId::new("shell.session").expect("id")];
    let harness = Harness::with_options(budget_deployment(250), tools, true, excluded);
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    // The command outlives the budget: a budget handoff would return at once
    // with a `Running` handle, so a completed one-shot result proves the
    // budget was ignored.
    let started = std::time::Instant::now();
    let result = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 1"})).await;
    assert!(!result.is_error, "{}", result.output);
    assert!(!result.output.contains("Session ps-"), "{}", result.output);
    assert!(
        started.elapsed() >= std::time::Duration::from_millis(800),
        "the command ran to completion instead of handing off"
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}

#[tokio::test]
async fn a_custom_budget_hands_off_after_its_own_window() {
    let harness = Harness::with_options(
        budget_deployment(400),
        parent_builtin_specs_with(Some(400)),
        true,
        Vec::new(),
    );
    let tooling = harness.build().await;
    let ctx = harness.fixture.build.context.as_ref();
    let spec = tooling
        .specs
        .iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("shell.exec is visible");
    assert!(spec.description.contains("400 ms"), "{}", spec.description);
    assert!(
        !spec.description.contains("15000 ms"),
        "{}",
        spec.description
    );
    let handoff = call_tool(&tooling, ctx, "shell_exec", json!({"command": "sleep 2"})).await;
    assert!(!handoff.is_error, "{}", handoff.output);
    let id = running_id(&handoff.output);
    let waited = call_tool(
        &tooling,
        ctx,
        "shell_session",
        json!({"action": "wait", "session_id": id, "timeout_ms": 5_000}),
    )
    .await;
    assert!(!waited.is_error, "{}", waited.output);
    assert!(
        waited.output.contains("Wait returned: exited after "),
        "{}",
        waited.output
    );
    tooling.shutdown_sessions(TerminationReason::Killed).await;
}
