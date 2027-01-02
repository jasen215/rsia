#![allow(dead_code, unused_imports)]
#![cfg(unix)]
//! `memory_write` registration, role gating, dispatch, and approval behavior
//! (spec 128 §3.5, AC-5, AC-11, AC-18, AC-19, AC-20).

use rsia_protocol::RootMode;

use crate::support;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::memory::{MEMORY_WRITE_ID, memory_slice, section_overhead};
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, Responder, RouteError,
    ToolGateOutcome, ToolInvocation,
};
use rsia_core::tools::{
    TASK_COMPLETE_ID, builtin_tool_specs, tool_array_tokens, tool_token_budget,
};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{DaemonShellSessions, ToolingDeps, build_turn_tooling};
use rsia_daemon::{
    DaemonLog, McpHost, MemoryStore, MemoryTool, PermissionService, TodoWriteStore, WorkspaceLeases,
};
use rsia_extension::{
    CallCtx, CancelToken, Capability, Limits, ToolCall, ToolError, ToolId, ToolSpec,
};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalDecision, ApprovalPolicy, ApprovalRequestedPayload, ErrorCode,
    PromptRole, Timestamp, ToolCallId,
};
use serde_json::{Value, json};
use support::turn_fixture::{TurnFixture, default_input, empty_deployment};

const POLL: Duration = Duration::from_secs(10);

/// An approval sender that records every request.
#[derive(Debug, Default)]
struct CapturingSender {
    payloads: Arc<Mutex<Vec<ApprovalRequestedPayload>>>,
}

impl ApprovalSender for CapturingSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        self.payloads
            .lock()
            .expect("approval payload lock")
            .push(payload.clone());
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

struct Harness {
    fixture: TurnFixture,
    generation: ResolvedWorkspace,
    binding: SessionBinding,
    sandbox: Arc<SandboxService>,
    sandbox_proxy: Arc<rsia_daemon::sandbox_proxy::SandboxProxyRegistry>,
    approvals: Arc<ApprovalHub>,
    approval_payloads: Arc<Mutex<Vec<ApprovalRequestedPayload>>>,
    todo: Arc<TodoWriteStore>,
    leases: Arc<WorkspaceLeases>,
    write_locks: Arc<WriteLocks>,
    capabilities: Vec<Capability>,
    memory: Arc<MemoryStore>,
    mcp: Arc<McpHost>,
}

fn parent_builtin_specs() -> Vec<ToolSpec> {
    let mut tools = builtin_tool_specs();
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    // The default `[goal]` table is disabled, so turn start hides the goal
    // tools; the hand-built frozen table mirrors that.
    tools.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    tools.sort_by(|left, right| left.id.cmp(&right.id));
    tools
}

impl Harness {
    fn new(role: PromptRole, policy: ApprovalPolicy, tools: Vec<ToolSpec>) -> Self {
        Self::with_memory_allowed(role, policy, tools, true)
    }

    /// The one constructor behind [`Self::new`] and [`Self::no_scope`]; the
    /// flag selects whether the frozen turn scope permits memory access.
    fn with_memory_allowed(
        role: PromptRole,
        policy: ApprovalPolicy,
        tools: Vec<ToolSpec>,
        memory_allowed: bool,
    ) -> Self {
        let mut input = default_input();
        input.tools = tools;
        input.approval_policy = policy;
        input.prompt_role = role;
        if !memory_allowed {
            input.memory_scope = None;
        }
        Self::assemble(input)
    }

    fn parent(policy: ApprovalPolicy) -> Self {
        Self::new(PromptRole::Parent, policy, parent_builtin_specs())
    }

    fn no_scope(policy: ApprovalPolicy) -> Self {
        Self::with_memory_allowed(PromptRole::Parent, policy, parent_builtin_specs(), false)
    }

    /// A parent harness whose turn configures `[context] workspace_memory`.
    fn with_memory_budget(policy: ApprovalPolicy, workspace_memory: usize) -> Self {
        let mut input = default_input();
        input.tools = parent_builtin_specs();
        input.approval_policy = policy;
        input.prompt_role = PromptRole::Parent;
        input.context_budget.workspace_memory = workspace_memory;
        Self::assemble(input)
    }

    fn capabilities() -> Vec<Capability> {
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::MemoryWrite,
        ]
    }

    fn assemble(input: TurnContextInput) -> Self {
        let fixture = TurnFixture::new_with_input(input, vec![], "");
        let context = &fixture.build.context;

        let workspace = fixture.temp.root().join("workspace");
        std::fs::create_dir_all(&workspace).expect("the workspace root is creatable");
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
        let approval_payloads = Arc::new(Mutex::new(Vec::new()));
        let approvals = Arc::new(ApprovalHub::new(
            Arc::new(ApprovalRouter::new()),
            Arc::new(CapturingSender {
                payloads: Arc::clone(&approval_payloads),
            }),
        ));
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
            approval_payloads,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            capabilities: Self::capabilities(),
            memory,
            mcp,
        }
    }

    async fn build(
        &self,
    ) -> Result<rsia_daemon::turn::TurnTooling, rsia_daemon::turn::ToolingError> {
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
        let deployment = empty_deployment();
        let shell_sessions = Arc::new(DaemonShellSessions::detached());
        build_turn_tooling(
            &fixture.build,
            &self.binding,
            &self.generation,
            ToolingDeps {
                index: &fixture.index,
                writer: &fixture.writer,
                todo_store: &self.todo,
                goal_store: &goal_store,
                shell_sessions: &shell_sessions,
                goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
                sandbox: &self.sandbox,
                sandbox_proxy: &self.sandbox_proxy,
                deployment: &deployment,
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
                excluded_tool_ids: &[],
                excluded_tool_prefixes: &[],
            },
        )
        .await
    }

    fn memory_path(&self) -> std::path::PathBuf {
        self.memory.path(self.fixture.build.context.workspace_id())
    }
}

fn invocation<'a>(
    tooling: &'a rsia_daemon::turn::TurnTooling,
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

#[tokio::test]
async fn a_parent_with_the_capability_sees_and_calls_memory_write() {
    let harness = Harness::parent(ApprovalPolicy::Never);
    let tooling = harness.build().await.expect("tooling builds");
    assert!(
        tooling
            .specs
            .iter()
            .any(|spec| spec.id.as_str() == MEMORY_WRITE_ID),
        "the parent table carries memory.write"
    );
    assert!(tooling.resolve("memory_write").is_ok());

    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "memory_write",
        json!({"action": "add", "content": "alpha"}),
    );
    let result = executed(tooling.invoke(&call, &abort).await);
    assert!(!result.is_error, "{}", result.output);
    let parsed: Value = serde_json::from_str(&result.output).expect("the result is JSON");
    assert_eq!(parsed["entries"], json!(["alpha"]));
    assert_eq!(parsed["entry_count"], json!(1));
    assert_eq!(parsed["changed"], json!(true));
    assert_eq!(
        parsed["tokens_limit"],
        json!(memory_slice(4_000)),
        "the turn's default workspace_memory budget sets the limit"
    );
    assert!(parsed["tokens_used"].as_u64().unwrap() > 0);
    assert_eq!(
        std::fs::read_to_string(harness.memory_path()).unwrap(),
        "alpha\n"
    );
}

#[tokio::test]
async fn a_turn_without_memory_scope_gets_forbidden_and_writes_no_file() {
    let harness = Harness::no_scope(ApprovalPolicy::Never);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "memory_write",
        json!({"action": "add", "content": "alpha"}),
    );

    let result = executed(tooling.invoke(&call, &abort).await);
    assert!(result.is_error, "{}", result.output);
    let parsed: Value = serde_json::from_str(&result.output).expect("the result is JSON");
    assert_eq!(parsed["reason"], json!("forbidden"));
    assert!(
        !harness.memory_path().exists(),
        "a refused write creates no memory file"
    );
}

#[tokio::test]
async fn a_tool_without_a_workspace_scope_is_forbidden() {
    let fixture = TurnFixture::new_with_input(
        {
            let mut input = default_input();
            input.memory_scope = None;
            input
        },
        vec![],
        "",
    );
    let log =
        Arc::new(DaemonLog::open(&fixture.temp.root().join("logs")).expect("the daemon log opens"));
    let store = Arc::new(MemoryStore::new(fixture.temp.root().join("workspaces")));
    let tool = MemoryTool::new(store, None, 1_800, log);
    let limits = Limits::new(1_000, 32_768);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(
        Some(rsia_protocol::TurnId::new()),
        Some(ToolCallId::new()),
        &limits,
        &cancel,
    );
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new(MEMORY_WRITE_ID).expect("a non-empty tool id"),
        json!({"action": "add", "content": "alpha"}),
    );

    let result = tool
        .execute(call, &ctx)
        .expect("a rejection is a tool result");
    assert!(result.is_error, "{}", result.output);
    let parsed: Value = serde_json::from_str(&result.output).expect("the result is JSON");
    assert_eq!(parsed["reason"], json!("forbidden"));
    assert!(
        !fixture.temp.root().join("workspaces").exists(),
        "a refused write creates nothing"
    );
}

#[tokio::test]
async fn a_subagent_table_does_not_contain_memory_write() {
    // Turn start freezes a subagent table without the parent-only tool; this is
    // the table `build_turn_tooling` must accept and a child must never see.
    let mut tools: Vec<ToolSpec> = builtin_tool_specs()
        .into_iter()
        .filter(|spec| {
            !matches!(
                spec.id.as_str(),
                rsia_core::tools::TASK_DELEGATE_ID | MEMORY_WRITE_ID
            ) && !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str())
        })
        .collect();
    tools.sort_by(|left, right| left.id.cmp(&right.id));
    let harness = Harness::new(PromptRole::Subagent, ApprovalPolicy::Never, tools);
    let tooling = harness.build().await.expect("tooling builds");
    assert!(
        !tooling
            .specs
            .iter()
            .any(|spec| spec.id.as_str() == MEMORY_WRITE_ID),
        "a child never sees memory.write"
    );
    assert!(matches!(
        tooling.resolve("memory_write"),
        Err(ToolError::ToolNotFound)
    ));
}

#[tokio::test]
async fn a_rejected_call_is_a_tool_result_and_the_turn_continues() {
    let harness = Harness::parent(ApprovalPolicy::Never);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let call = invocation(
        &tooling,
        ctx,
        "memory_write",
        json!({"action": "remove", "old": "nope"}),
    );
    let result = executed(tooling.invoke(&call, &abort).await);
    assert!(result.is_error, "the rejection is a tool result");
    let parsed: Value = serde_json::from_str(&result.output).expect("the result is JSON");
    assert_eq!(parsed["reason"], json!("no_match"));
    assert!(!harness.memory_path().exists(), "the file is not created");
}

#[tokio::test]
async fn memory_write_never_asks_under_ask_and_still_asks_under_always() {
    // Ask: the builtin hook answers NotRequired, so no approval is requested.
    let ask = Harness::parent(ApprovalPolicy::Ask);
    ask.approvals
        .router()
        .register_approver(ask.fixture.build.context.session_id(), 1);
    let tooling = ask.build().await.expect("tooling builds");
    let ctx = ask.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let call = invocation(
        &tooling,
        ctx,
        "memory_write",
        json!({"action": "add", "content": "alpha"}),
    );
    let result = executed(tooling.invoke(&call, &abort).await);
    assert!(!result.is_error, "{}", result.output);
    assert!(
        ask.approval_payloads.lock().unwrap().is_empty(),
        "Ask must not prompt for memory.write"
    );

    // Always: every call asks, so the same tool produces one request.
    let always = Harness::parent(ApprovalPolicy::Always);
    always
        .approvals
        .router()
        .register_approver(always.fixture.build.context.session_id(), 1);
    let tooling = always.build().await.expect("tooling builds");
    let ctx = always.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "memory_write",
        json!({"action": "add", "content": "beta"}),
    );
    let payloads = Arc::clone(&always.approval_payloads);
    let broker = Arc::clone(always.approvals.broker());
    let session_id = ctx.session_id();
    let agent_id = ctx.agent_id();
    let respond = async move {
        let deadline = tokio::time::Instant::now() + POLL;
        loop {
            let payload = payloads.lock().expect("payload lock").first().cloned();
            if let Some(payload) = payload {
                broker
                    .respond(
                        Responder {
                            session_id,
                            agent_id,
                        },
                        payload.approval_id,
                        ApprovalDecision::Deny,
                        false,
                    )
                    .expect("the test owns the pending approval");
                return;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no approval.requested reached the sender"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    let (outcome, ()) = tokio::join!(tooling.invoke(&call, &abort), respond);
    let failure = failed(outcome);
    assert_eq!(failure.code, ErrorCode::ApprovalDenied, "{failure:?}");
    assert_eq!(always.approval_payloads.lock().unwrap().len(), 1);
    assert!(
        !always.memory_path().exists(),
        "a denied call writes nothing"
    );
}

#[test]
fn the_default_visible_tool_table_stays_within_its_budget() {
    use rsia_core::context::budget::ContextBudget;
    use rsia_core::context::model_limits::ModelLimits;

    let window = 128_000u32;
    let reserved = 4_096u32;
    let limits = ModelLimits::from_config(window, reserved);
    let total = ContextBudget::default()
        .effective_total(limits.context_window, limits.call_input_limit(0))
        .expect("the default budget fits");
    let specs = parent_builtin_specs();
    assert!(
        tool_array_tokens(&specs) <= tool_token_budget(total),
        "the ten builtins fit the tool-table share (AC-20)"
    );
}

/// One 240-char filler entry with a unique leading tag.
fn filler(index: usize) -> String {
    let tag = format!("entry-{index:02} ");
    format!("{tag}{}", "x".repeat(240 - tag.len()))
}

#[tokio::test]
async fn the_write_limit_is_the_memory_slice() {
    // A non-default `workspace_memory` below the 1_800 clamp: the limit can
    // only match if the tool reads the same slice the injection uses. The
    // injection side of the same boundary is pinned in `memory_context`
    // (`a_body_of_exactly_the_slice_is_kept` and the 1_801 drop case).
    let harness = Harness::with_memory_budget(ApprovalPolicy::Never, 1_000);
    let limit = memory_slice(1_000);
    assert_eq!(limit, 1_000 - section_overhead());
    assert!(limit < 1_800, "the configured budget is the binding cap");

    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let add = |content: String| {
        let tooling = &tooling;
        let abort = &abort;
        async move {
            let call = invocation(
                tooling,
                ctx,
                "memory_write",
                json!({"action": "add", "content": content}),
            );
            executed(tooling.invoke(&call, abort).await)
        }
    };

    // Fill the file to just under the slice: 16 entries of 240 chars.
    for index in 0..16 {
        let result = add(filler(index)).await;
        assert!(!result.is_error, "{}", result.output);
    }
    let before = std::fs::read(harness.memory_path()).expect("the memory file exists");

    // The next entry crosses the slice and is refused with the same limit the
    // injection charges against.
    let rejected = add(filler(16)).await;
    assert!(rejected.is_error, "{}", rejected.output);
    let parsed: Value = serde_json::from_str(&rejected.output).expect("the result is JSON");
    assert_eq!(parsed["reason"], json!("over_budget"));
    assert_eq!(parsed["tokens_limit"], json!(limit));
    assert!(
        parsed["tokens_used"].as_u64().unwrap() > limit as u64,
        "{}",
        rejected.output
    );
    assert_eq!(
        std::fs::read(harness.memory_path()).expect("the memory file exists"),
        before,
        "an over-budget call leaves the file unchanged"
    );

    // Shrink the file, then the same add succeeds.
    for args in [
        json!({"action": "replace", "old": "entry-00 ", "content": "short"}),
        json!({"action": "remove", "old": "entry-01 "}),
    ] {
        let call = invocation(&tooling, ctx, "memory_write", args);
        let result = executed(tooling.invoke(&call, &abort).await);
        assert!(!result.is_error, "{}", result.output);
    }
    let accepted = add(filler(16)).await;
    assert!(!accepted.is_error, "{}", accepted.output);
    let parsed: Value = serde_json::from_str(&accepted.output).expect("the result is JSON");
    assert_eq!(parsed["tokens_limit"], json!(limit));
    assert_eq!(parsed["changed"], json!(true));
    assert_eq!(parsed["entry_count"], json!(16));
}
