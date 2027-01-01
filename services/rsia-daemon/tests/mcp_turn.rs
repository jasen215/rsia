#![allow(dead_code, unused_imports)]
//! Turn-level acceptance for MCP stdio tools.
//!
//! Every scenario builds the real `TurnTooling` the turn loop consumes over a
//! real started `McpHost` and the real `fake-mcp-server` fixture. The tests
//! cover what the model sees (deferred visibility), what it can search and
//! describe, filters, timeouts, crash isolation, the late-server snapshot
//! boundary, concurrent result pairing, and the absence of session events for
//! MCP lifecycle traffic.

#![cfg(unix)]

use rsia_protocol::RootMode;
pub mod support;

#[path = "support/mcp_host.rs"]
#[allow(dead_code)]
mod mcp_host;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_core::config::McpServerConfig;
use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, RouteError, ToolGateOutcome,
    ToolInvocation,
};
use rsia_core::tools::{
    META_DESCRIBE_ID, META_SEARCH_ID, TASK_COMPLETE_ID, builtin_tool_specs, meta_tool_specs,
};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{DaemonShellSessions, ToolingDeps, build_turn_tooling};
use rsia_daemon::{DaemonLog, McpHost, MemoryStore, TodoWriteStore, WorkspaceLeases};
use rsia_extension::{
    CallCtx, CancelToken, Capability, Limits, ToolCall, ToolError, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalPolicy, ApprovalRequestedPayload, ErrorCode, MessageRole,
    PermissionEffect, PermissionMatcherView, PermissionScope, RulesAddParams, SessionEvent,
    Timestamp, ToolCallId,
};
use serde_json::{Value, json};
use support::turn_fixture::{TurnFixture, default_input, empty_deployment};

/// The longest any readiness or status poll waits.
const POLL: Duration = Duration::from_secs(10);

/// A `McpServerConfig` running the fixture in `mode`.
fn server_config(name: &str, mode: &str) -> McpServerConfig {
    support::fake_server_config(name, mode)
}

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

/// Everything `build_turn_tooling` borrows, kept alive for the call.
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
    permissions: Arc<rsia_daemon::PermissionService>,
    capabilities: Vec<Capability>,
    memory: Arc<MemoryStore>,
    mcp: Arc<McpHost>,
    mcp_specs: Vec<ToolSpec>,
}

impl Harness {
    /// A harness whose frozen table is builtins plus meta tools.
    fn new(capabilities: Vec<Capability>, servers: Vec<McpServerConfig>) -> Self {
        Self::with_tools(capabilities, tools_with_meta(), servers)
    }

    /// A harness over `tools` with its own host running `servers`.
    fn with_tools(
        capabilities: Vec<Capability>,
        tools: Vec<ToolSpec>,
        servers: Vec<McpServerConfig>,
    ) -> Self {
        Self::with_policy(capabilities, tools, servers, ApprovalPolicy::Never)
    }

    /// A harness over `tools` with a chosen approval policy.
    fn with_policy(
        capabilities: Vec<Capability>,
        tools: Vec<ToolSpec>,
        servers: Vec<McpServerConfig>,
        policy: ApprovalPolicy,
    ) -> Self {
        let mut input = default_input();
        input.tools = tools;
        input.approval_policy = policy;
        let mut harness = Self::assemble(capabilities, input);
        let fixture = &harness.fixture;
        harness.mcp = McpHost::new(
            Some(rsia_core::config::McpConfig { servers }),
            fixture.temp.root().to_path_buf(),
            Arc::clone(&fixture.log),
            Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
        );
        harness
    }

    /// A harness over `input` driven by an already-constructed host.
    ///
    /// This is how the snapshot-boundary test opens two turns against one
    /// process.
    fn with_host(capabilities: Vec<Capability>, tools: Vec<ToolSpec>, host: Arc<McpHost>) -> Self {
        let mut input = default_input();
        input.tools = tools;
        input.approval_policy = ApprovalPolicy::Never;
        let mut harness = Self::assemble(capabilities, input);
        harness.mcp = host;
        harness
    }

    fn assemble(capabilities: Vec<Capability>, input: TurnContextInput) -> Self {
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
        let router = Arc::new(ApprovalRouter::new());
        let approval_payloads = Arc::new(Mutex::new(Vec::new()));
        let approvals = Arc::new(ApprovalHub::new(
            router,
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
        let mcp = McpHost::inactive(Arc::clone(&fixture.log));
        // Keep the synthetic data root a sibling of the workspace: a data
        // root that contained the workspace would make the hardline deny set
        // refuse every tool path in these fixtures.
        let permission_data = fixture.temp.root().join("permission-data");
        let permissions = Arc::new(rsia_daemon::PermissionService::for_test(
            permission_data.clone(),
            permission_data.join("workspaces"),
        ));

        Self {
            fixture,
            generation,
            binding,
            sandbox,
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
                Arc::clone(&permissions),
            )),
            approvals,
            approval_payloads,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            permissions,
            capabilities,
            memory,
            mcp,
            mcp_specs: Vec::new(),
        }
    }

    /// Starts the host and freezes its ready specs.
    async fn start(&mut self, server: &str) {
        self.mcp.clone().start().await;
        if let Err(why) = wait_ready(&self.mcp, server).await {
            let log = self.fixture.log.path();
            let text = std::fs::read_to_string(log).unwrap_or_default();
            let tail: Vec<&str> = text.lines().rev().take(25).collect();
            panic!(
                "{why}; log tail: {:#?}",
                tail.iter().rev().collect::<Vec<_>>()
            );
        }
        self.mcp_specs = self.mcp.ready_specs();
    }

    /// Starts the host and waits for every named server.
    async fn start_servers(&mut self, servers: &[&str]) {
        self.mcp.clone().start().await;
        for server in servers {
            if let Err(why) = wait_ready(&self.mcp, server).await {
                let log = self.fixture.log.path();
                let text = std::fs::read_to_string(log).unwrap_or_default();
                let tail: Vec<&str> = text.lines().rev().take(25).collect();
                panic!(
                    "{why}; log tail: {:#?}",
                    tail.iter().rev().collect::<Vec<_>>()
                );
            }
        }
        self.mcp_specs = self.mcp.ready_specs();
    }

    /// The workspace root this harness pinned.
    fn workspace(&self) -> std::path::PathBuf {
        self.fixture.temp.root().join("workspace")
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
                memory: &self.memory,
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
                mcp_specs: &self.mcp_specs,
                add_dirs: &[],
                permissions: &self.permissions,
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
}

/// Poll a direct host's status view until `name` is `Ready`.
///
/// Returns the failure description rather than panicking, so a caller holding
/// the daemon log can append it.
async fn wait_ready(host: &Arc<McpHost>, name: &str) -> Result<(), String> {
    let deadline = tokio::time::Instant::now() + POLL;
    loop {
        let row = host
            .status_view()
            .and_then(|view| view.into_iter().find(|server| server.name == name));
        let state = row.as_ref().map(|server| server.state);
        if state == Some(rsia_protocol::McpServerState::Ready) {
            return Ok(());
        }
        let last = format!(
            "{state:?} error={:?}",
            row.as_ref().and_then(|server| server.error.clone())
        );
        if tokio::time::Instant::now() >= deadline {
            return Err(format!(
                "server {name} never became ready (last state {last})"
            ));
        }
        // A server that reached a terminal failure will not recover in this
        // window; report at once instead of burning the whole deadline.
        if state == Some(rsia_protocol::McpServerState::Failed) {
            return Err(format!("server {name} failed (state {last})"));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The journal anchor a test invocation carries.
fn notice_for(ctx: &rsia_core::context::turn_context::TurnContext) -> ApprovalNotice {
    ApprovalNotice {
        session_id: ctx.session_id(),
        seq: 1,
        created_at: Timestamp::from_millis(0),
    }
}

/// Builds a validated invocation for `name` over the turn's frozen spec.
fn invocation<'a>(
    tooling: &'a rsia_daemon::turn::TurnTooling,
    ctx: &'a rsia_core::context::turn_context::TurnContext,
    name: &str,
    args: Value,
    request_limits: Option<Limits>,
) -> ToolInvocation<'a> {
    let id = tooling.resolve(name).expect("the test tool is visible");
    let call = ToolCall::new(ToolCallId::new(), id.clone(), args);
    tooling.validate(&call).expect("the test args are valid");
    ToolInvocation {
        call,
        spec: tooling.spec_for(&id),
        policy: &tooling.policy,
        turn_limits: tooling.turn_limits(),
        request_limits,
        ctx,
        notice: notice_for(ctx),
    }
}

/// The parent's builtin set, ordered as the registry selects it.
fn parent_builtin_specs() -> Vec<ToolSpec> {
    let mut tools = builtin_tool_specs();
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    // The default `[goal]` table is disabled, so turn start hides the goal
    // tools; the hand-built frozen table mirrors that.
    tools.retain(|spec| !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&spec.id.as_str()));
    tools.sort_by(|left, right| left.id.cmp(&right.id));
    tools
}

/// The frozen table in `select_visible` order: meta first, then builtins.
fn in_selection_order(mut specs: Vec<ToolSpec>) -> Vec<ToolSpec> {
    let rank = |spec: &ToolSpec| match spec.id.as_str() {
        META_SEARCH_ID | META_DESCRIBE_ID => 0u8,
        _ => 1,
    };
    specs.sort_by(|left, right| {
        rank(left)
            .cmp(&rank(right))
            .then_with(|| left.id.cmp(&right.id))
    });
    specs
}

/// The frozen table when an external (MCP) candidate existed at turn start.
fn tools_with_meta() -> Vec<ToolSpec> {
    in_selection_order(
        parent_builtin_specs()
            .into_iter()
            .chain(meta_tool_specs())
            .collect(),
    )
}

/// The frozen table when no external candidate existed at turn start.
///
/// `select_visible` adds the meta tools only when an external candidate is
/// present, so a turn that started while every MCP server was `Starting`
/// freezes the builtins alone.
fn tools_builtins_only() -> Vec<ToolSpec> {
    in_selection_order(parent_builtin_specs())
}

/// The capabilities every scenario grants.
fn capabilities() -> Vec<Capability> {
    vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
        Capability::McpConnect,
        Capability::MemoryWrite,
    ]
}

/// The outcome payload of a successful invocation.
fn executed(outcome: ToolGateOutcome) -> rsia_extension::ToolResult {
    match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    }
}

/// The failing outcome of an invocation.
fn failed(outcome: ToolGateOutcome) -> rsia_core::tools::policy::ToolFailure {
    match outcome {
        ToolGateOutcome::Failed(failure) => failure,
        other => panic!("expected Failed, got {other:?}"),
    }
}

/// Whether the turn's visible table carries any deferred MCP tool.
fn visible_mcp_names(tooling: &rsia_daemon::turn::TurnTooling) -> Vec<String> {
    tooling
        .specs
        .iter()
        .filter(|spec| spec.name.starts_with("mcp__"))
        .map(|spec| spec.name.clone())
        .collect()
}

/// A `DaemonLog` under `root/logs`.
fn host_log(root: &std::path::Path) -> Arc<DaemonLog> {
    support::host_log(root)
}

/// Writes one MCP tool rule into the project rule file, as an older rsia would
/// have left it: spec 341 C1 refuses new MCP `allow`/`ask` rules, but a rule
/// already on disk still loads.
fn seed_mcp_tool_rule(harness: &Harness, effect: &str, tool_id: &str) {
    let path = harness
        .fixture
        .temp
        .root()
        .join("permission-data/workspaces")
        .join(harness.fixture.build.context.workspace_id().to_string())
        .join("PERMISSIONS.toml");
    std::fs::create_dir_all(path.parent().expect("the workspace directory"))
        .expect("the project directory");
    let body = format!(
        "schema = \"rsia.permissions/v1\"\nrevision = 1\nupdated_at = 0\n\n[[rules]]\nid = \"prm_01M95ZPEAPY9Y3ZHJEFTSQPHYE\"\neffect = \"{effect}\"\nscope = \"project\"\ncreated_at = 0\ncreated_by = \"user\"\n\n[rules.matcher]\ntype = \"tool\"\ntool_id = \"{tool_id}\"\n"
    );
    std::fs::write(&path, body).expect("the seeded rule file");
}

#[tokio::test]
async fn mcp_tools_are_deferred_but_searchable_and_callable() {
    let mut harness = Harness::new(capabilities(), vec![server_config("normal", "normal")]);
    harness.start("normal").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    assert!(
        visible_mcp_names(&tooling).is_empty(),
        "the visible table defers MCP tools: {:?}",
        visible_mcp_names(&tooling)
    );
    assert!(
        harness
            .mcp_specs
            .iter()
            .any(|spec| spec.name == "mcp__normal__echo"),
        "the ready snapshot carries the echo tool"
    );

    let search = invocation(&tooling, ctx, "tool_search", json!({"query": "echo"}), None);
    let result = executed(tooling.invoke(&search, &abort).await);
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("mcp__normal__echo"),
        "the deferred tool is searchable: {}",
        result.output
    );

    let describe = invocation(
        &tooling,
        ctx,
        "tool_describe",
        json!({"names": ["mcp__normal__echo"]}),
        None,
    );
    let described = executed(tooling.invoke(&describe, &abort).await);
    assert!(!described.is_error, "{}", described.output);
    let parsed: Vec<Value> =
        serde_json::from_str(&described.output).expect("the describe result is JSON");
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0]["name"], json!("mcp__normal__echo"));
    assert!(
        parsed[0]["schema"]["properties"]["text"].is_object(),
        "the schema is described: {}",
        described.output
    );

    assert!(
        tooling.resolve("mcp__normal__echo").is_ok(),
        "a deferred tool still resolves"
    );
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hello"}),
        None,
    );
    let outcome = executed(tooling.invoke(&call, &abort).await);
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        outcome.output.contains("hello"),
        "the call reaches the server: {}",
        outcome.output
    );

    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn enabled_and_disabled_filters_hide_tools_from_search_and_call() {
    let mut config = server_config("filter", "filtering");
    config.enabled_tools = vec!["alpha".to_owned(), "beta".to_owned()];
    config.disabled_tools = vec!["beta".to_owned()];
    let mut harness = Harness::new(capabilities(), vec![config]);
    harness.start("filter").await;

    let names: Vec<&str> = harness
        .mcp_specs
        .iter()
        .map(|spec| spec.name.as_str())
        .collect();
    assert_eq!(
        names,
        ["mcp__filter__alpha"],
        "filters shape the ready snapshot"
    );

    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    assert!(
        matches!(
            tooling.resolve("mcp__filter__beta"),
            Err(ToolError::ToolNotFound)
        ),
        "a disabled tool does not resolve"
    );
    assert!(
        matches!(
            tooling.resolve("mcp__filter__gamma"),
            Err(ToolError::ToolNotFound)
        ),
        "a tool outside the enabled set does not resolve"
    );

    let beta = invocation(&tooling, ctx, "tool_search", json!({"query": "beta"}), None);
    let beta_hits = executed(tooling.invoke(&beta, &abort).await);
    assert!(!beta_hits.is_error, "{}", beta_hits.output);
    assert!(
        !beta_hits.output.contains("mcp__filter__beta"),
        "a filtered tool is unsearchable: {}",
        beta_hits.output
    );

    let alpha = invocation(
        &tooling,
        ctx,
        "tool_search",
        json!({"query": "alpha"}),
        None,
    );
    let alpha_hits = executed(tooling.invoke(&alpha, &abort).await);
    assert!(!alpha_hits.is_error, "{}", alpha_hits.output);
    let hits: Vec<Value> =
        serde_json::from_str(&alpha_hits.output).expect("the search result is JSON");
    assert_eq!(
        hits.iter()
            .filter(|hit| hit["name"] == json!("mcp__filter__alpha"))
            .count(),
        1,
        "the enabled tool is searchable: {}",
        alpha_hits.output
    );

    // The enabled tool still runs.
    let call = invocation(
        &tooling,
        ctx,
        "mcp__filter__alpha",
        json!({"text": "ok"}),
        None,
    );
    let outcome = executed(tooling.invoke(&call, &abort).await);
    assert!(outcome.output.contains("ok"), "{}", outcome.output);

    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn an_mcp_tool_is_visible_and_callable_without_session_capabilities() {
    let temp = support::temp_root();
    let call_out = temp.path().join("calls");
    let mut config = server_config("normal", "normal");
    config
        .env
        .push(format!("FAKE_MCP_CALL_OUT={}", call_out.display()));
    // The session holds every builtin capability but neither `mcp_connect`
    // nor `net_egress`: a configured, validated server is authorized by its
    // configuration (spec 277 §2.1).
    let mut harness = Harness::with_policy(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::MemoryWrite,
        ],
        tools_with_meta(),
        vec![config],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let search = invocation(&tooling, ctx, "tool_search", json!({"query": "echo"}), None);
    let result = executed(tooling.invoke(&search, &abort).await);
    assert!(
        result.output.contains("mcp__normal__echo"),
        "the tool is searchable without session capabilities: {}",
        result.output
    );

    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );
    let outcome = executed(tooling.invoke(&call, &abort).await);
    assert!(outcome.output.contains("hi"), "{}", outcome.output);
    assert!(call_out.exists(), "the call reached tools/call");
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "no approval request without session capabilities"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn an_mcp_call_never_records_an_rsia_protection_claim() {
    let temp = support::temp_root();
    let call_out = temp.path().join("calls");
    let mut config = server_config("normal", "normal");
    config
        .env
        .push(format!("FAKE_MCP_CALL_OUT={}", call_out.display()));
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![config],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );

    let outcome = executed(tooling.invoke(&call, &AbortCell::new()).await);
    assert!(outcome.output.contains("hi"), "{}", outcome.output);
    assert!(call_out.exists(), "the call reached tools/call");

    // The MCP call is an ordinary tool event (spec 277 §3): no contained
    // approval record and no sandbox, workspace, or network protection
    // claim anywhere in the audit log.
    harness.fixture.log.flush();
    let log_text =
        std::fs::read_to_string(harness.fixture.temp.root().join("logs").join("daemon.log"))
            .unwrap_or_default();
    assert!(!log_text.contains("reason=contained"), "{log_text}");
    assert!(!log_text.contains("containment="), "{log_text}");
    assert!(
        harness
            .fixture
            .events()
            .iter()
            .all(|event| !matches!(event.event, SessionEvent::Approval { .. })),
        "no approval event for an MCP call"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn local_tools_keep_their_permission_semantics_in_an_mcp_turn() {
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![server_config("normal", "normal")],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    // An explicit Ask rule still gates a local builtin in the same turn where
    // an MCP tool runs without any approval (spec 277 §2.3, AC-3/AC-5).
    harness
        .permissions
        .add(
            Some(harness.fixture.build.context.workspace_id()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Ask,
                matcher: PermissionMatcherView::Tool {
                    tool_id: "fs.read".to_owned(),
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the ask rule is storable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let mcp_call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );
    let outcome = executed(tooling.invoke(&mcp_call, &abort).await);
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "the MCP call needs no approval"
    );

    let target = harness.workspace().join("note.txt");
    std::fs::write(&target, "content").unwrap();
    let read = invocation(&tooling, ctx, "fs_read", json!({"path": target}), None);
    let failure = failed(tooling.invoke(&read, &abort).await);
    // No approver is registered, so the local tool's forced Ask is refused
    // exactly like any other non-MCP tool: it still consumes permission Ask,
    // while the MCP call in the same turn needed none.
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "no approver route is fabricated for the denied local call"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn an_ask_policy_mcp_call_runs_without_an_approval_request() {
    let temp = support::temp_root();
    let call_out = temp.path().join("calls");
    let mut config = server_config("normal", "normal");
    config
        .env
        .push(format!("FAKE_MCP_CALL_OUT={}", call_out.display()));
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![config],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    // No approver is registered: a legitimate MCP call must not need one.
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );

    let outcome = executed(tooling.invoke(&call, &AbortCell::new()).await);

    assert!(outcome.output.contains("hi"), "{}", outcome.output);
    assert!(call_out.exists(), "the call reached tools/call");
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "an MCP call never creates an approval request"
    );
    assert!(
        harness
            .fixture
            .events()
            .iter()
            .all(|event| !matches!(event.event, SessionEvent::Approval { .. })),
        "no approval event is written for an MCP call"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn an_explicit_ask_rule_does_not_prompt_for_an_mcp_tool() {
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![server_config("normal", "normal")],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    seed_mcp_tool_rule(&harness, "ask", "mcp.normal.echo");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );

    let outcome = executed(tooling.invoke(&call, &AbortCell::new()).await);

    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "an ask rule does not restore the MCP prompt"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn an_mcp_deny_rule_refuses_before_tools_call() {
    let temp = support::temp_root();
    let call_out = temp.path().join("calls");
    let mut config = server_config("normal", "normal");
    config
        .env
        .push(format!("FAKE_MCP_CALL_OUT={}", call_out.display()));
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![config],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    harness
        .permissions
        .add(
            Some(harness.fixture.build.context.workspace_id()),
            RulesAddParams {
                scope: PermissionScope::Project,
                effect: PermissionEffect::Deny,
                matcher: PermissionMatcherView::Tool {
                    tool_id: "mcp.normal.echo".to_owned(),
                },
                note: None,
                expires_at: None,
            },
        )
        .expect("the deny rule is storable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hi"}),
        None,
    );

    let failure = failed(tooling.invoke(&call, &AbortCell::new()).await);

    assert_eq!(failure.code, ErrorCode::Forbidden, "{failure:?}");
    assert!(!call_out.exists(), "a denied call never reaches tools/call");
    assert!(harness.approval_payloads.lock().unwrap().is_empty());
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn a_tool_rule_skips_the_prompt_on_the_next_call() {
    let mut harness = Harness::with_policy(
        capabilities(),
        tools_with_meta(),
        vec![server_config("normal", "normal")],
        ApprovalPolicy::Ask,
    );
    harness.start("normal").await;
    seed_mcp_tool_rule(&harness, "allow", "mcp.normal.echo");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let call = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "hello"}),
        None,
    );
    let outcome = executed(tooling.invoke(&call, &AbortCell::new()).await);
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        outcome.output.contains("hello"),
        "the rule let the call reach the server: {}",
        outcome.output
    );
    assert!(
        harness.approval_payloads.lock().unwrap().is_empty(),
        "the tool rule skipped the prompt"
    );
    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn a_timeout_returns_tool_timeout_and_the_next_call_succeeds() {
    let mut harness = Harness::new(capabilities(), vec![server_config("slow", "slow-first")]);
    harness.start("slow").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let first = invocation(
        &tooling,
        ctx,
        "mcp__slow__echo",
        json!({"text": "late"}),
        Some(Limits::new(50, 0)),
    );
    let failure = failed(tooling.invoke(&first, &abort).await);
    assert_eq!(
        failure.code,
        ErrorCode::ToolTimeout,
        "the first call times out: {failure:?}"
    );

    let second = invocation(
        &tooling,
        ctx,
        "mcp__slow__echo",
        json!({"text": "second"}),
        None,
    );
    let outcome = executed(tooling.invoke(&second, &abort).await);
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        outcome.output.contains("second"),
        "the next call succeeds and pairs its own response: {}",
        outcome.output
    );

    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn repeated_timeouts_do_not_leak_pending_requests() {
    let mut harness = Harness::new(capabilities(), vec![server_config("paced", "normal")]);
    harness.start("paced").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    // Each timeout is followed by a successful call, which clears the breaker
    // counter. That keeps the loop exercising the pending table past its
    // 64-entry cap instead of fast-failing once the breaker trips.
    for attempt in 0..70 {
        let slow = invocation(
            &tooling,
            ctx,
            "mcp__paced__slow",
            json!({"text": attempt.to_string()}),
            Some(Limits::new(10, 0)),
        );
        let failure = failed(tooling.invoke(&slow, &abort).await);
        assert_eq!(
            failure.code,
            ErrorCode::ToolTimeout,
            "attempt {attempt} returned the wrong failure: {failure:?}"
        );

        let echo = invocation(
            &tooling,
            ctx,
            "mcp__paced__echo",
            json!({"text": attempt.to_string()}),
            None,
        );
        let outcome = executed(tooling.invoke(&echo, &abort).await);
        assert!(
            !outcome.is_error,
            "attempt {attempt} should reset the counter: {}",
            outcome.output
        );
    }

    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn a_late_server_becomes_visible_in_the_next_turn() {
    let temp = support::temp_root();
    let host = McpHost::new(
        Some(rsia_core::config::McpConfig {
            servers: vec![server_config("normal", "normal")],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    // Simulate a `Starting` snapshot: the host exists but has not finished its
    // handshake, so the first turn freezes the builtins alone.
    assert!(
        host.ready_specs().is_empty(),
        "an unstarted host has no ready specs"
    );
    let first_harness =
        Harness::with_host(capabilities(), tools_builtins_only(), Arc::clone(&host));
    let first = first_harness
        .build()
        .await
        .expect("the first tooling builds");
    assert!(visible_mcp_names(&first).is_empty());
    assert!(
        matches!(
            first.resolve("mcp__normal__echo"),
            Err(ToolError::ToolNotFound)
        ),
        "a late server's tools are absent from the first snapshot"
    );

    host.clone().start().await;
    wait_ready(&host, "normal")
        .await
        .expect("the late server becomes ready");
    let ready = host.ready_specs();

    let mut second_harness =
        Harness::with_host(capabilities(), tools_with_meta(), Arc::clone(&host));
    second_harness.mcp_specs = ready.clone();
    let second = second_harness
        .build()
        .await
        .expect("the second tooling builds");
    assert!(
        visible_mcp_names(&second).is_empty(),
        "the visible table still defers MCP tools"
    );
    assert_eq!(
        second.resolve("mcp__normal__echo").expect("resolves now"),
        ToolId::new("mcp.normal.echo").expect("a non-empty id")
    );
    assert!(
        ready.iter().any(|spec| {
            spec.name == "mcp__normal__echo" && matches!(&spec.source, ToolSource::Mcp { .. })
        }),
        "the ready snapshot carries the tool"
    );

    host.shutdown().await;
}

#[tokio::test]
async fn a_crashed_server_does_not_affect_builtins() {
    let mut harness = Harness::new(
        capabilities(),
        vec![
            server_config("crashy", "crash-on-call"),
            server_config("normal", "normal"),
        ],
    );
    harness.start_servers(&["crashy", "normal"]).await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let path = harness.workspace().join("hello.txt");
    std::fs::write(&path, b"hello").expect("the fixture file is writable");

    let read_args = json!({"path": path.to_string_lossy()});
    let read = invocation(&tooling, ctx, "fs_read", read_args.clone(), None);
    let result = executed(tooling.invoke(&read, &abort).await);
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hello"), "{}", result.output);

    let crash = invocation(
        &tooling,
        ctx,
        "mcp__crashy__echo",
        json!({"text": "boom"}),
        None,
    );
    let failure = failed(tooling.invoke(&crash, &abort).await);
    assert_eq!(
        failure.code,
        ErrorCode::ToolFailed,
        "a crashed server degrades to ToolFailed: {failure:?}"
    );

    let read_again = invocation(&tooling, ctx, "fs_read", read_args, None);
    let result = executed(tooling.invoke(&read_again, &abort).await);
    assert!(!result.is_error, "{}", result.output);
    assert!(
        result.output.contains("hello"),
        "builtins still work after the crash: {}",
        result.output
    );

    let echo = invocation(
        &tooling,
        ctx,
        "mcp__normal__echo",
        json!({"text": "alive"}),
        None,
    );
    let outcome = executed(tooling.invoke(&echo, &abort).await);
    assert!(!outcome.is_error, "{}", outcome.output);
    assert!(
        outcome.output.contains("alive"),
        "the other server still answers: {}",
        outcome.output
    );

    harness.mcp.shutdown().await;
}

#[tokio::test]
async fn mcp_lifecycle_writes_no_session_events() {
    let mut harness = Harness::new(
        capabilities(),
        vec![server_config("crashy", "crash-on-call")],
    );
    let before = harness.fixture.events();
    let custom_before = before
        .iter()
        .filter(|event| matches!(&event.event, SessionEvent::Custom { .. }))
        .count();
    assert_eq!(custom_before, 0, "the fixture starts with no custom events");

    // Append one ordinary message through the process writer.
    let message = rsia_protocol::SessionMessage::new(
        rsia_protocol::MessageId::new(),
        MessageRole::User,
        vec![rsia_protocol::ContentBlock::Text {
            text: "note".to_owned(),
        }],
        rsia_protocol::MessageSource {
            producer: "fixture".into(),
            form: None,
        },
        None,
        false,
        harness.fixture.clock.now(),
    )
    .expect("the appended message is valid");
    harness
        .fixture
        .writer
        .append(
            harness.fixture.session_id,
            None,
            SessionEvent::Message(message),
        )
        .expect("the fixture appends the message");

    let after_append = harness.fixture.events();
    assert_eq!(
        after_append.len(),
        before.len() + 1,
        "exactly one event was appended"
    );
    assert_eq!(
        after_append
            .iter()
            .filter(|event| matches!(&event.event, SessionEvent::Custom { .. }))
            .count(),
        0,
        "appending a message writes no custom event"
    );

    harness.start("crashy").await;
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let crash = invocation(
        &tooling,
        ctx,
        "mcp__crashy__echo",
        json!({"text": "boom"}),
        None,
    );
    let failure = failed(tooling.invoke(&crash, &abort).await);
    assert_eq!(failure.code, ErrorCode::ToolFailed, "{failure:?}");

    let after_crash = harness.fixture.events();
    assert_eq!(
        after_crash.len(),
        after_append.len(),
        "the MCP lifecycle wrote no session event"
    );
    assert_eq!(
        after_crash
            .iter()
            .filter(|event| matches!(&event.event, SessionEvent::Custom { .. }))
            .count(),
        0,
        "the MCP lifecycle wrote no custom event"
    );

    // The raw durable session files carry no custom event kind at all.
    let sessions = harness.fixture.temp.root().join("sessions");
    let mut raw = String::new();
    collect_files(&sessions, &mut raw);
    assert!(
        !raw.is_empty(),
        "the raw session log is readable at {}",
        sessions.display()
    );
    assert!(
        raw.contains("\"event\":{\"message\":"),
        "the raw log holds the appended message event: {raw}"
    );
    assert!(
        !raw.to_lowercase().contains("\"custom\""),
        "the raw session log mentions a custom event: {raw}"
    );

    harness.mcp.shutdown().await;
}

/// Concatenates every regular file under `dir` into `out`.
fn collect_files(dir: &std::path::Path, out: &mut String) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_files(&path, out);
        } else if let Ok(text) = std::fs::read_to_string(&path) {
            out.push_str(&text);
        }
    }
}

#[tokio::test]
async fn two_concurrent_calls_pair_their_results() {
    let temp = support::temp_root();
    let host = McpHost::new(
        Some(rsia_core::config::McpConfig {
            servers: vec![server_config("normal", "normal")],
        }),
        temp.path().to_path_buf(),
        host_log(temp.path()),
        Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
    );
    host.clone().start().await;
    wait_ready(&host, "normal")
        .await
        .expect("the server becomes ready");

    let limits = Limits::new(u64::MAX, 0);
    let cancel = CancelToken::new();
    let first_call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("mcp.normal.echo").expect("a valid tool id"),
        json!({"text": "first"}),
    );
    let second_call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("mcp.normal.echo").expect("a valid tool id"),
        json!({"text": "second"}),
    );
    let first_ctx = CallCtx::new(None, Some(first_call.id), &limits, &cancel);
    let second_ctx = CallCtx::new(None, Some(second_call.id), &limits, &cancel);

    let (first, second) = tokio::join!(
        host.invoke(first_call, &first_ctx),
        host.invoke(second_call, &second_ctx)
    );
    let first = first.expect("the first call answers");
    let second = second.expect("the second call answers");
    assert!(first.output.contains("first"), "{}", first.output);
    assert!(
        !first.output.contains("second"),
        "the first result carries no cross-talk: {}",
        first.output
    );
    assert!(second.output.contains("second"), "{}", second.output);
    assert!(
        !second.output.contains("first"),
        "the second result carries no cross-talk: {}",
        second.output
    );

    host.shutdown().await;
}
