#![allow(dead_code, unused_imports)]
//! Per-turn tooling construction (spec 44.1 §3.2).
//!
//! Every test builds the real `TurnBuild` the fixture produces and constructs a
//! `TurnTooling` over a real in-memory index, approval hub, and sandbox
//! service, so the assertions cover the frozen set the model actually sees.

use rsia_protocol::RootMode;
pub mod support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_core::config::{GitConfig, GitRemoteConfig, SshHostConfig, SshProfileTable};
use rsia_core::context::turn_context::{TurnContext, TurnContextInput};
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::sandbox::NetworkPolicy;
use rsia_core::sandbox::{
    NetworkEgress, NetworkOnDenied, Platform, PlatformInfo, SandboxConfig, SandboxPaths,
    SandboxService,
};
use rsia_core::todo::{TodoItem, todo_fingerprint};
use rsia_core::tools::fs::WriteLocks;
use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, RouteError, ToolGateOutcome,
    ToolInvocation, approval_key,
};
use rsia_core::tools::{
    META_DESCRIBE_ID, META_SEARCH_ID, TASK_COMPLETE_ID, builtin_tool_specs, meta_tool_specs,
};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{ToolingDeps, ToolingError, build_turn_tooling};
use rsia_daemon::{McpHost, MemoryStore, TodoWriteStore, WorkspaceLeases};
use rsia_extension::{Capability, ModuleId, ToolCall, ToolError, ToolId, ToolSource, ToolSpec};
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalPolicy, ApprovalRequestedPayload, BotId, ChannelId,
    ConversationKey, ErrorCode, PeerId, SessionEvent, TargetKind, Timestamp, ToolCallId,
};
use serde_json::{Value, json};
use support::turn_fixture::{TurnFixture, default_input, empty_deployment};

/// An approval sender that accepts every request and counts them.
#[derive(Debug, Default)]
struct AcceptingSender {
    requests: Arc<AtomicUsize>,
}

impl ApprovalSender for AcceptingSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        self.requests.fetch_add(1, Ordering::SeqCst);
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
    approval_requests: Arc<AtomicUsize>,
    todo: Arc<TodoWriteStore>,
    leases: Arc<WorkspaceLeases>,
    write_locks: Arc<WriteLocks>,
    permissions: Arc<rsia_daemon::PermissionService>,
    capabilities: Vec<Capability>,
    memory: Arc<MemoryStore>,
    mcp: Arc<McpHost>,
    mcp_specs: Vec<ToolSpec>,
    cron_origin: bool,
    approval_key: Option<ConversationKey>,
    deployment: rsia_core::config::DeploymentConfig,
}

impl Harness {
    fn new(capabilities: Vec<Capability>) -> Self {
        let mut input = default_input();
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        Self::from_input(capabilities, input)
    }

    /// A harness over a caller-chosen frozen table.
    fn from_input(capabilities: Vec<Capability>, input: TurnContextInput) -> Self {
        Self::from_input_with(capabilities, input, false)
    }

    /// A harness over `input` with an optional sandbox data root that cannot be
    /// created, forcing the turn's sandbox to `Unavailable`.
    fn from_input_with(
        capabilities: Vec<Capability>,
        input: TurnContextInput,
        block_sandbox: bool,
    ) -> Self {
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
        if block_sandbox {
            // A file where the probe wants a directory makes `prepare` fail
            // deterministically.
            std::fs::write(&data, b"not a directory").expect("the data root file is writable");
        }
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
        let approval_requests = Arc::new(AtomicUsize::new(0));
        let approvals = Arc::new(ApprovalHub::new(
            router,
            Arc::new(AcceptingSender {
                requests: Arc::clone(&approval_requests),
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
            )),
            approvals,
            approval_requests,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            permissions,
            capabilities,
            memory,
            mcp,
            mcp_specs: Vec::new(),
            cron_origin: false,
            approval_key: None,
            deployment: empty_deployment(),
        }
    }

    /// A harness over the default table with `policy` frozen and an optionally
    /// uncreatable sandbox data root.
    fn from_default_input(policy: ApprovalPolicy, block_sandbox: bool) -> Self {
        let mut input = default_input();
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        input.approval_policy = policy;
        Self::from_input_with(
            vec![
                Capability::FsRead,
                Capability::FsWrite,
                Capability::CodeExecute,
            ],
            input,
            block_sandbox,
        )
    }

    /// A harness whose approvals route to `key`'s channel conversation.
    fn with_approval_key(mut self, key: ConversationKey) -> Self {
        self.approval_key = Some(key);
        self
    }

    /// A harness whose turn snapshots `specs` as the ready MCP tool set.
    fn with_mcp_specs(mut self, specs: Vec<ToolSpec>) -> Self {
        self.mcp_specs = specs;
        self
    }

    /// A harness whose dispatch treats the turn as cron-originated.
    fn with_cron_origin(mut self, origin: bool) -> Self {
        self.cron_origin = origin;
        self
    }

    /// A harness whose shell calls need no approval prompt.
    fn shell_harness(block_sandbox: bool) -> Self {
        Self::from_default_input(ApprovalPolicy::Never, block_sandbox)
    }

    /// A harness for a channel-originated turn: no local operator.
    fn remote_shell_harness(block_sandbox: bool) -> Self {
        Self::remote_with_approval_policy_and_sandbox(ApprovalPolicy::Never, block_sandbox)
    }

    /// A harness for a channel-originated turn under `policy`: the sandbox
    /// path stays in use because only a local operator reaches the host.
    fn remote_with_approval_policy(policy: ApprovalPolicy) -> Self {
        Self::remote_with_approval_policy_and_sandbox(policy, false)
    }

    fn remote_with_approval_policy_and_sandbox(
        policy: ApprovalPolicy,
        block_sandbox: bool,
    ) -> Self {
        let mut input = default_input();
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        input.approval_policy = policy;
        input.local_operator = false;
        Self::from_input_with(
            vec![
                Capability::FsRead,
                Capability::FsWrite,
                Capability::CodeExecute,
            ],
            input,
            block_sandbox,
        )
    }

    /// A harness whose frozen turn limits cap `tool_calls`.
    fn with_tool_calls_budget(tool_calls: u32) -> Self {
        let mut input = default_input();
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        input.budget_limits.tool_calls = tool_calls;
        Self::from_input(
            vec![
                Capability::FsRead,
                Capability::FsWrite,
                Capability::CodeExecute,
            ],
            input,
        )
    }

    /// The workspace root this harness pinned.
    fn workspace(&self) -> std::path::PathBuf {
        self.fixture.temp.root().join("workspace")
    }

    /// A harness whose sandbox is a proxy that asks about denied hosts.
    fn with_on_denied(self, on_denied: NetworkOnDenied) -> Self {
        self.with_sandbox_snapshot(SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            policy: Some(NetworkPolicy {
                on_denied,
                ..NetworkPolicy::default()
            }),
            ..SandboxConfig::default()
        })
    }

    /// Replace the sandbox service, as the daemon does when it derives one
    /// service per session snapshot.
    fn with_sandbox_snapshot(mut self, config: SandboxConfig) -> Self {
        let data = self.fixture.temp.root().join("snapshot-sandbox");
        std::fs::create_dir_all(&data).expect("the snapshot sandbox data root is creatable");
        self.sandbox = Arc::new(SandboxService::for_test(
            config.clone(),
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
        self
    }

    /// Register one `[ssh.hosts.<id>]` profile in the deployment this harness
    /// freezes.
    fn with_ssh_profile(mut self, id: &str, config: SshHostConfig) -> Self {
        let table = self
            .deployment
            .ssh
            .get_or_insert_with(SshProfileTable::default);
        table.hosts.insert(id.to_owned(), config);
        self
    }

    /// Register one remote and its matching SSH profile in the deployment.
    fn with_git_remote(mut self, id: &str, url: &str, host: &str, user: &str) -> Self {
        let root = self.fixture.temp.root().to_path_buf();
        let identity = root.join("fetch-id");
        let known = root.join("fetch-known_hosts");
        std::fs::write(&identity, b"key").expect("the identity fixture");
        std::fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("the known_hosts fixture");
        self = self.with_ssh_profile(
            "fetch",
            SshHostConfig {
                address: host.into(),
                user: user.into(),
                port: 22,
                identity_file: identity.display().to_string(),
                known_hosts: known.display().to_string(),
                timeout_ms: 30_000,
            },
        );
        let git = self.deployment.git.get_or_insert_with(GitConfig::default);
        git.remotes.insert(
            id.into(),
            GitRemoteConfig {
                url: url.into(),
                ssh_host: "fetch".into(),
            },
        );
        self
    }

    async fn build(&self) -> Result<rsia_daemon::turn::TurnTooling, ToolingError> {
        let fixture = &self.fixture;
        let meter: Arc<dyn Meter> = fixture.meter.clone();
        let goal_store = Arc::new(rsia_daemon::GoalStore::new(
            Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&fixture.writer),
            Arc::clone(&fixture.clock),
            None,
        ));
        let deployment = self.deployment.clone();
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
                approval_key: self.approval_key.as_ref(),
                client_env: None,
                cron_origin: self.cron_origin,
                excluded_tool_ids: &[],
                excluded_tool_prefixes: &[],
                write_authorizations: &fixture.write_authorizations,
            },
        )
        .await
    }
}

/// The journal anchor a test invocation carries.
fn notice_for(ctx: &TurnContext) -> ApprovalNotice {
    ApprovalNotice {
        session_id: ctx.session_id(),
        seq: 1,
        created_at: Timestamp::from_millis(0),
    }
}

/// Builds a validated invocation for `name` over the turn's frozen spec.
fn invocation<'a>(
    tooling: &'a rsia_daemon::turn::TurnTooling,
    ctx: &'a TurnContext,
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
        notice: notice_for(ctx),
    }
}

/// A hand-built `cron.create` invocation.
///
/// A real cron turn hides the id from the ToolView, so `resolve` cannot see
/// it; the dispatch branch is what this exercises.
fn cron_invocation<'a>(
    tooling: &'a rsia_daemon::turn::TurnTooling,
    ctx: &'a TurnContext,
    args: Value,
) -> ToolInvocation<'a> {
    let id = ToolId::new("cron.create").expect("the cron tool id is static");
    let call = ToolCall::new(ToolCallId::new(), id.clone(), args);
    ToolInvocation {
        call,
        spec: tooling.spec_for(&id),
        policy: &tooling.policy,
        turn_limits: tooling.turn_limits(),
        request_limits: None,
        ctx,
        notice: notice_for(ctx),
    }
}

#[tokio::test]
async fn a_registered_ssh_host_requires_approval() {
    let root = tempfile::tempdir().expect("the tempdir");
    let identity = root.path().join("id");
    let known = root.path().join("known_hosts");
    std::fs::write(&identity, b"key").expect("the key fixture");
    std::fs::write(&known, b"host ssh-ed25519 AAAA\n").expect("the known_hosts fixture");
    if rsia_core::host_ssh::resolve_ssh().is_none() {
        return;
    }
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ])
    .with_ssh_profile(
        "build",
        SshHostConfig {
            address: "127.0.0.1".into(),
            user: "git".into(),
            port: 22,
            identity_file: identity.display().to_string(),
            known_hosts: known.display().to_string(),
            timeout_ms: 10_000,
        },
    );
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "ssh_exec",
        serde_json::json!({
            "host": "build",
            "command": ["uname"],
            "timeout_ms": 1000
        }),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::ApprovalDenied
        ),
        "got {outcome:?}"
    );
}

#[tokio::test]
async fn an_unregistered_ssh_host_is_forbidden_before_approval() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "ssh_exec",
        serde_json::json!({
            "host": "build",
            "command": ["uname"],
            "timeout_ms": 1000
        }),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::Forbidden
        ),
        "got {outcome:?}"
    );
    assert_eq!(
        harness.approval_requests.load(Ordering::SeqCst),
        0,
        "an unregistered host must not ask for approval"
    );
}

#[tokio::test]
async fn a_git_fetch_clone_requires_approval_before_any_git_process() {
    let mut input = default_input();
    input.tools.sort_by(|left, right| left.id.cmp(&right.id));
    input.permission_preset = "workspace-write".into();
    input.workspace_trust = rsia_protocol::WorkspaceTrust::Trusted;
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
        ],
        input,
    )
    .with_git_remote(
        "origin",
        "ssh://git@example.invalid/owner/repo.git",
        "example.invalid",
        "git",
    );
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "git_fetch",
        serde_json::json!({
            "operation": "clone",
            "repo": harness.workspace().join("checkout").display().to_string(),
            "remote": "origin"
        }),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::ApprovalDenied
        ),
        "got {outcome:?}"
    );
}

#[tokio::test]
async fn the_turn_tooling_freezes_fifteen_parent_tools_in_id_order() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let tooling = harness.build().await.expect("tooling builds");
    assert_eq!(tooling.specs, harness.fixture.build.frozen.tools);
    let ids: Vec<&str> = tooling.specs.iter().map(|s| s.id.as_str()).collect();
    assert_eq!(
        ids,
        [
            "cron.create",
            "cron.delete",
            "cron.get",
            "cron.list",
            "cron.update",
            "fs.edit",
            "fs.list",
            "fs.read",
            "fs.write",
            "git.fetch",
            "git.push",
            "shell.exec",
            "skill.manage",
            "ssh.exec",
            "task.delegate",
            "todo.write"
        ]
    );
    for name in [
        "cron_create",
        "cron_delete",
        "cron_get",
        "cron_list",
        "cron_update",
        "fs_read",
        "fs_list",
        "fs_write",
        "fs_edit",
        "git_fetch",
        "git_push",
        "shell_exec",
        "skill_manage",
        "ssh_exec",
        "task_delegate",
        "todo_write",
    ] {
        assert!(tooling.resolve(name).is_ok(), "{name}");
    }
    assert!(matches!(
        tooling.resolve("nope"),
        Err(ToolError::ToolNotFound)
    ));
}

#[tokio::test]
async fn the_parent_tooling_carries_the_parent_approval_scope() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let tooling = harness.build().await.expect("tooling builds");
    assert_eq!(
        tooling.policy.approval_root,
        harness.fixture.build.context.session_id()
    );
    assert_eq!(tooling.policy.approval_anchor, None);
    assert_eq!(
        &tooling.policy.approval_policy_hash,
        harness.fixture.build.context.tool_policy_hash()
    );
}

#[tokio::test]
async fn two_turns_of_one_session_share_the_cache_and_breaker() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let first = harness.build().await.expect("first tooling builds");
    let second = harness.build().await.expect("second tooling builds");

    assert!(
        std::ptr::eq(first.gate().cache(), second.gate().cache()),
        "both turns use one approval cache"
    );
    assert!(
        std::ptr::eq(first.gate().breaker(), second.gate().breaker()),
        "both turns use one denial breaker"
    );
    assert!(
        std::ptr::eq(first.gate().cache(), harness.approvals.cache().as_ref()),
        "the per-turn gate uses the hub's cache"
    );

    // An approval remembered through one turn's gate is visible to the other.
    let ctx = &harness.fixture.build.context;
    let tool_id = ToolId::new("fs.read").expect("a non-empty id");
    let key = approval_key(ctx, &first.policy, &tool_id, &json!({"path": "hello.txt"}));
    first.gate().cache().insert(ctx.session_id(), key);
    assert!(
        second.gate().cache().contains(ctx.session_id(), &key),
        "the remembered approval crosses turns"
    );
}

#[tokio::test]
async fn a_reordered_frozen_table_is_spec_mismatch() {
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
        ],
        default_input(),
    );
    match harness.build().await {
        Err(ToolingError::SpecMismatch) => {}
        Ok(_) => panic!("expected SpecMismatch, tooling built"),
        Err(other) => panic!("expected SpecMismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn a_capability_mismatch_is_spec_mismatch() {
    let harness = Harness::new(vec![Capability::FsRead]);
    match harness.build().await {
        Err(ToolingError::SpecMismatch) => {}
        Ok(_) => panic!("expected SpecMismatch, tooling built"),
        Err(other) => panic!("expected SpecMismatch, got {other:?}"),
    }
}

/// The parent's builtin set, ordered as the registry selects it.
fn parent_builtin_specs() -> Vec<ToolSpec> {
    let mut tools = builtin_tool_specs();
    tools.retain(|spec| spec.id.as_str() != TASK_COMPLETE_ID);
    // These harnesses grant only the fs/shell/MCP capabilities, so the frozen
    // table must not carry the MemoryWrite-gated tool.
    tools.retain(|spec| spec.id.as_str() != rsia_core::memory::MEMORY_WRITE_ID);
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

/// An `echo` tool on server `srv`, requiring `McpConnect`.
fn mcp_echo_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new("mcp.srv.echo").expect("a non-empty id"),
        "mcp__srv__echo",
        "echo on srv",
        json!({
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": false
        }),
        ToolSource::Mcp {
            server: "srv".to_owned(),
        },
    );
    spec.capabilities = vec![Capability::McpConnect];
    spec
}

/// `input` over a caller-chosen frozen table.
fn input_with_tools(tools: Vec<ToolSpec>) -> TurnContextInput {
    let mut input = default_input();
    input.tools = tools;
    input
}

#[tokio::test]
async fn a_deferred_mcp_tool_has_a_spec_for_activation() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input_with_tools(in_selection_order(frozen)),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");

    let id = ToolId::new("mcp.srv.echo").expect("a non-empty id");
    assert!(
        !tooling.specs.iter().any(|spec| spec.id == id),
        "the default visible set defers the MCP tool"
    );
    assert_eq!(
        tooling
            .resolve("mcp__srv__echo")
            .expect("the name resolves"),
        id
    );
    assert_eq!(tooling.spec_for(&id).name, "mcp__srv__echo");
}

#[tokio::test]
async fn a_missing_mcp_capability_still_dispatches() {
    // The configured server is authorized by its configuration (spec 277
    // §2.1): a session without mcp_connect still resolves and dispatches an
    // MCP tool, legacy spec capabilities or not. The inactive host then
    // answers with its fast-fail degradation instead of a capability denial.
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
        ],
        input_with_tools(in_selection_order(parent_builtin_specs())),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");

    assert!(
        tooling.resolve("mcp__srv__echo").is_ok(),
        "a capability-free session still resolves the configured tool"
    );
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(&tooling, ctx, "mcp__srv__echo", json!({"text": "hi"}));
    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure)
                if failure.code == ErrorCode::ToolFailed && failure.message.contains("degraded")
        ),
        "got {outcome:?}"
    );
}

#[tokio::test]
async fn an_mcp_tool_without_an_approver_is_dispatched() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input_with_tools(in_selection_order(frozen)),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    assert_eq!(
        harness.fixture.build.context.approval_policy(),
        ApprovalPolicy::Ask
    );
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(&tooling, ctx, "mcp__srv__echo", json!({"text": "hi"}));

    let outcome = tooling.invoke(&inv, &abort).await;
    // The call now reaches the dispatcher, so the inactive host answers with
    // its fast-fail degradation instead of an approval denial (spec 269 §2.2).
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure)
                if failure.code == ErrorCode::ToolFailed && failure.message.contains("degraded")
        ),
        "got {outcome:?}"
    );
    assert_eq!(
        harness
            .fixture
            .meter
            .usage(tooling.turn_id)
            .budget
            .tool_calls,
        1,
        "the dispatch was reached, so the call was charged"
    );
}

#[tokio::test]
async fn a_non_mcp_external_frozen_spec_is_spec_mismatch() {
    let mut frozen = parent_builtin_specs();
    frozen.push(ToolSpec::new(
        ToolId::new("wasm.echo").expect("a non-empty id"),
        "wasm_echo",
        "echo from wasm",
        json!({"type": "object", "properties": {}}),
        ToolSource::Wasm {
            module: ModuleId::new("echo").expect("a non-empty id"),
        },
    ));
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
        ],
        input_with_tools(in_selection_order(frozen)),
    );
    match harness.build().await {
        Err(ToolingError::SpecMismatch) => {}
        Ok(_) => panic!("expected SpecMismatch, tooling built"),
        Err(other) => panic!("expected SpecMismatch, got {other:?}"),
    }
}

#[tokio::test]
async fn a_deferred_mcp_tool_validates() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input_with_tools(in_selection_order(frozen)),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");

    let id = tooling
        .resolve("mcp__srv__echo")
        .expect("the deferred name resolves");
    let good = ToolCall::new(ToolCallId::new(), id.clone(), json!({"text": "hi"}));
    tooling
        .validate(&good)
        .expect("valid args validate against the MCP schema");
    let missing = ToolCall::new(ToolCallId::new(), id.clone(), json!({}));
    assert!(
        matches!(
            tooling.validate(&missing),
            Err(ToolError::InvalidParams { .. })
        ),
        "a missing required property is rejected"
    );
    let extra = ToolCall::new(ToolCallId::new(), id, json!({"text": "hi", "nope": 1}));
    assert!(
        matches!(
            tooling.validate(&extra),
            Err(ToolError::InvalidParams { .. })
        ),
        "an undeclared property is rejected"
    );
}

#[tokio::test]
async fn meta_search_finds_the_deferred_mcp_tool() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input_with_tools(in_selection_order(frozen)),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(&tooling, ctx, "tool_search", json!({"query": "echo"}));

    let result = match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(!result.is_error, "{}", result.output);
    let hits: Vec<Value> = serde_json::from_str(&result.output).expect("the search result is JSON");
    assert!(
        hits.iter()
            .any(|hit| hit["name"] == json!("mcp__srv__echo")),
        "the deferred MCP tool is searchable: {}",
        result.output
    );
}

#[tokio::test]
async fn meta_describe_returns_the_mcp_schema() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input_with_tools(in_selection_order(frozen)),
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "tool_describe",
        json!({"names": ["mcp__srv__echo"]}),
    );

    let result = match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(!result.is_error, "{}", result.output);
    let described: Vec<Value> =
        serde_json::from_str(&result.output).expect("the describe result is JSON");
    assert_eq!(described.len(), 1);
    assert_eq!(described[0]["name"], json!("mcp__srv__echo"));
    assert_eq!(described[0]["schema"], mcp_echo_spec().schema);
    // Describe activates the deferred id, so the visible-spec lookup still
    // works while the dispatch branch remains the MCP host.
    assert!(tooling.resolve("mcp__srv__echo").is_ok());
}

#[tokio::test]
async fn builtin_dispatch_routes_mcp_ids() {
    let mut frozen = parent_builtin_specs();
    frozen.extend(meta_tool_specs());
    let mut input = input_with_tools(in_selection_order(frozen));
    input.approval_policy = ApprovalPolicy::Never;
    let harness = Harness::from_input(
        vec![
            Capability::FsRead,
            Capability::FsWrite,
            Capability::CodeExecute,
            Capability::McpConnect,
        ],
        input,
    )
    .with_mcp_specs(vec![mcp_echo_spec()]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(&tooling, ctx, "mcp__srv__echo", json!({"text": "hi"}));

    let outcome = tooling.invoke(&inv, &abort).await;
    // The inactive host has no route, but the turn's frozen table names this
    // id, so the dispatch branch reports the fast-fail degradation instead of
    // the builtin fallback's catalog miss.
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure)
                if failure.code == ErrorCode::ToolFailed && failure.message.contains("degraded")
        ),
        "got {outcome:?}"
    );
}

#[tokio::test]
async fn a_fs_read_call_returns_the_file_text() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let path = harness.workspace().join("hello.txt");
    std::fs::write(&path, b"hello").expect("the fixture file is writable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": path.to_string_lossy()}),
    );

    match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            assert!(!result.is_error, "the read succeeded");
            assert!(result.output.contains("hello"), "{}", result.output);
        }
        other => panic!("expected Executed, got {other:?}"),
    }
}

#[tokio::test]
async fn an_oversized_read_reports_truncation_and_line_accounting() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let path = harness.workspace().join("large.txt");
    // Long lines make the 200-line window exceed the 64 KiB body budget.
    let content: String = (1..=300)
        .map(|line| format!("line {line} {}\n", "x".repeat(400)))
        .collect();
    std::fs::write(&path, content).expect("the fixture file is writable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({
            "path": path.to_string_lossy(),
            "start_line": 1,
            "end_line": 200,
        }),
    );

    match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            assert!(!result.is_error, "the read succeeded");
            let meta = result
                .output_meta
                .as_ref()
                .expect("fs.read reports output accounting");
            assert!(meta.truncated, "the body budget truncated the read");
            assert!(
                !meta.capture_truncated,
                "the fixed 256 KiB capture is not the limiting factor"
            );
            assert!(
                meta.bytes_omitted > 0,
                "omitted bytes are accounted: {}",
                meta.bytes_omitted
            );
            let selection = meta
                .selection
                .expect("a ranged read reports its line window");
            assert_eq!(
                (
                    selection.start_line,
                    selection.end_line,
                    selection.total_lines
                ),
                (1, 200, 300),
                "the line accounting names the requested window and the file total"
            );
            assert!(
                result
                    .output
                    .starts_with(&format!("[lines 1-{} of 300]\n", meta.lines_kept)),
                "the selection header reports the lines that fit: {}",
                result.output
            );
            assert!(
                result.output.contains("[truncated"),
                "the rendered marker matches the meta flag: {}",
                result.output
            );
        }
        other => panic!("expected Executed, got {other:?}"),
    }
}

#[tokio::test]
async fn a_forbidden_capability_fails_before_dispatch() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let mut tooling = harness.build().await.expect("tooling builds");
    // Construction rejects a frozen table that needs an unheld capability, so
    // the gate's own check is exercised by narrowing the frozen policy.
    tooling.policy.capabilities.clear();
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(&tooling, ctx, "fs_read", json!({"path": "/work/hello.txt"}));

    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(outcome, ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::Forbidden),
        "got {outcome:?}"
    );
    assert_eq!(
        harness
            .fixture
            .meter
            .usage(tooling.turn_id)
            .budget
            .tool_calls,
        0,
        "a refused call is never charged"
    );
}

#[tokio::test]
async fn the_tool_calls_budget_charges_before_dispatch() {
    let harness = Harness::with_tool_calls_budget(1);
    let path = harness.workspace().join("hello.txt");
    std::fs::write(&path, b"hello").expect("the fixture file is writable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let first = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({"path": path.to_string_lossy()}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(first, ToolGateOutcome::Executed(_)),
        "got {first:?}"
    );

    let second = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({"path": path.to_string_lossy()}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            second,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::BudgetExceeded
        ),
        "got {second:?}"
    );
    assert_eq!(
        harness
            .fixture
            .meter
            .usage(tooling.turn_id)
            .budget
            .tool_calls,
        1,
        "a refused call is not charged"
    );
}

#[tokio::test]
async fn the_sandbox_is_prepared_once_and_used_for_shell() {
    let harness = Harness::remote_shell_harness(false);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    assert_eq!(harness.sandbox.probe_count(), 1, "one prepare per turn");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["printf", "hi"], "cwd": workspace.to_string_lossy()}),
    );

    let outcome = tooling.invoke(&inv, &abort).await;
    let result = match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    // Only the sandboxed path reports a denial: the fake Linux backend refuses
    // the command with a "Permission denied" marker, which the executor
    // classifies as `denied`. A refusal at the executor or a host fallback
    // would never produce this payload.
    let payload: Value = serde_json::from_str(&result.output).expect("the shell result is JSON");
    assert_eq!(payload["denied"], json!(true), "{}", result.output);
    assert_ne!(
        harness.sandbox.selected_str(),
        "none",
        "the probe selected a backend"
    );
    assert_eq!(harness.sandbox.probe_count(), 1, "one prepare per turn");
    assert_eq!(
        shell_audit_count(&harness, "Executed"),
        1,
        "the command reached the executor"
    );
}

#[tokio::test]
async fn a_local_agent_turn_uses_the_host_backend() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["printf", "host"], "cwd": workspace.to_string_lossy()}),
    );

    let outcome = tooling.invoke(&inv, &abort).await;
    let result = match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    let payload: Value = serde_json::from_str(&result.output).expect("the shell result is JSON");
    assert_eq!(payload["exit_code"], json!(0), "{}", result.output);
    harness.fixture.log.flush();
    let text = std::fs::read_to_string(harness.fixture.log.path()).unwrap_or_default();
    assert!(
        text.lines()
            .any(|line| line.contains("shell.audit kind=Executed")
                && line.contains("backend=host")
                && line.contains("isolation=none")),
        "the host audit line is missing: {text}"
    );
}

/// Every structured record in the fixture's `records/`, oldest segment first.
fn records(dir: &std::path::Path) -> Vec<serde_json::Value> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut files: Vec<_> = entries
        .map(|entry| entry.expect("a readable entry").path())
        .collect();
    files.sort();
    files
        .iter()
        .flat_map(|path| {
            std::fs::read_to_string(path)
                .expect("a readable segment")
                .lines()
                .map(|line| serde_json::from_str(line).expect("one JSON record"))
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Counts daemon-log lines recording one shell audit kind.
fn shell_audit_count(harness: &Harness, kind: &str) -> usize {
    harness.fixture.log.flush();
    let text = std::fs::read_to_string(harness.fixture.log.path()).unwrap_or_default();
    text.lines()
        .filter(|line| line.contains("shell.audit kind=") && line.contains(kind))
        .count()
}

#[tokio::test]
async fn an_unavailable_sandbox_never_falls_back_to_the_host() {
    let harness = Harness::remote_shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["touch", "marker"], "cwd": workspace.to_string_lossy()}),
    );

    let outcome = tooling.invoke(&inv, &abort).await;
    let ToolGateOutcome::Executed(result) = outcome else {
        panic!("expected a rendered refusal, got {outcome:?}");
    };
    assert!(result.is_error);
    let value: serde_json::Value = serde_json::from_str(&result.output).unwrap();
    assert_eq!(value["error"]["code"], "sandbox_unavailable");
    assert_eq!(value["error"]["details"]["class"], "not_probed");
    assert!(
        !workspace.join("marker").exists(),
        "the host must not run the command"
    );
    harness.fixture.log.flush();
    let log =
        std::fs::read_to_string(harness.fixture.log.path()).expect("the daemon log is readable");
    assert!(
        log.contains("turn.sandbox_unavailable reason=prepare_failed"),
        "{log}"
    );
    let record = records(harness.fixture.log.records_dir())
        .into_iter()
        .find(|record| {
            record["category"] == "turn.sandbox_unavailable"
                && record["fields"].get("detail").is_some()
        })
        .expect("a structured refusal record");
    assert_eq!(record["fields"]["reason"], "not_probed");
    assert!(
        record["fields"]["detail"]
            .as_str()
            .is_some_and(|detail| !detail.is_empty()),
        "{record}"
    );
}

#[tokio::test]
async fn a_todo_write_returns_the_success_shape_and_audits() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "todo_write",
        json!({"todos": [{"content": "one", "status": "in_progress"}]}),
    );

    let result = match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(!result.is_error, "{}", result.output);
    let payload: Value = serde_json::from_str(&result.output).expect("todo result is JSON");
    assert_eq!(payload["version"], 1);
    assert_eq!(payload["item_count"], 1);
    let items: Vec<TodoItem> =
        serde_json::from_value(payload["todos"].clone()).expect("todos decode");
    assert_eq!(payload["fingerprint"], todo_fingerprint(&items));
    assert_eq!(items[0].content, "one");

    harness.fixture.log.flush();
    let log = std::fs::read_to_string(harness.fixture.log.path()).expect("the daemon log");
    assert!(log.contains("todo.write session_id="), "{log}");
    assert!(log.contains("version=1"), "{log}");
    assert!(
        log.contains(&format!(
            "fingerprint={}",
            payload["fingerprint"].as_str().unwrap()
        )),
        "{log}"
    );
}

#[tokio::test]
async fn todo_write_needs_no_approval_under_ask() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    assert_eq!(
        harness.fixture.build.context.approval_policy(),
        ApprovalPolicy::Ask
    );
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "todo_write",
        json!({"todos": [{"content": "one", "status": "pending"}]}),
    );

    assert!(
        matches!(
            tooling.invoke(&inv, &abort).await,
            ToolGateOutcome::Executed(_)
        ),
        "the write runs without approval"
    );
    assert_eq!(
        harness.approval_requests.load(Ordering::SeqCst),
        0,
        "no approval was requested"
    );
}

#[tokio::test]
async fn a_rejected_todo_write_is_an_error_tool_result() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "todo_write",
        json!({"todos": [
            {"content": "one", "status": "in_progress"},
            {"content": "two", "status": "in_progress"}
        ]}),
    );

    let result = match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(result.is_error);
    let rejected: Value = serde_json::from_str(&result.output).expect("rejection is JSON");
    assert_eq!(rejected["reason"], "multiple_in_progress");
    assert_eq!(todo_event_count(&harness), 0, "nothing was appended");
}

/// Counts `todo.updated` events in the fixture session.
fn todo_event_count(harness: &Harness) -> usize {
    harness
        .fixture
        .store
        .read_from(harness.fixture.session_id, 0, usize::MAX)
        .expect("the fixture log is readable")
        .iter()
        .filter(|event| {
            matches!(
                &event.event,
                SessionEvent::Custom { kind, .. } if kind == "todo.updated"
            )
        })
        .count()
}

#[tokio::test]
async fn an_ask_proxy_turn_installs_and_clears_its_network_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Ask)
        .with_on_denied(NetworkOnDenied::Ask);
    let session = harness.fixture.build.context.session_id();
    // Without a registered approver the turn's route is `Unavailable`, so the
    // proxy stays without an approver. Register one to exercise the turn-level
    // install and clear contract.
    harness.approvals.router().register_approver(session, 1);
    let tooling = harness.build().await.unwrap();
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(handle.has_approver());
    drop(tooling);
    assert!(!handle.has_approver());
}

fn conversation_key() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("test-channel"),
        bot_id: BotId::new("test-bot"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("peer-1"),
        thread_id: None,
    }
}

#[tokio::test]
async fn a_never_profile_does_not_install_the_network_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Never)
        .with_on_denied(NetworkOnDenied::Ask);
    let session = harness.fixture.build.context.session_id();
    harness.approvals.router().register_approver(session, 1);
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(!handle.has_approver());
}

#[tokio::test]
async fn an_always_profile_installs_the_network_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Always)
        .with_on_denied(NetworkOnDenied::Ask);
    let session = harness.fixture.build.context.session_id();
    harness.approvals.router().register_approver(session, 1);
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(handle.has_approver());
}

#[tokio::test]
async fn never_on_a_channel_route_installs_no_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Never)
        .with_on_denied(NetworkOnDenied::Ask)
        .with_approval_key(conversation_key());
    let session = harness.fixture.build.context.session_id();
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(!handle.has_approver());
}

#[tokio::test]
async fn a_turn_without_a_proxy_handle_installs_nothing() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Ask);
    let session = harness.fixture.build.context.session_id();
    harness.approvals.router().register_approver(session, 1);
    let _tooling = harness.build().await.expect("tooling builds");
    assert!(harness.sandbox_proxy.get(session).is_none());
}

#[tokio::test]
async fn an_unavailable_route_at_turn_start_installs_no_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Ask)
        .with_on_denied(NetworkOnDenied::Ask);
    let session = harness.fixture.build.context.session_id();
    // No approver is registered, so `group::approval_route` freezes
    // `Unavailable` for this turn.
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(!handle.has_approver());
}

#[tokio::test]
async fn an_ask_profile_on_a_channel_route_installs_the_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Ask)
        .with_on_denied(NetworkOnDenied::Ask)
        .with_approval_key(conversation_key());
    let session = harness.fixture.build.context.session_id();
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(handle.has_approver());
}

#[tokio::test]
async fn an_unattended_cron_turn_installs_no_network_approver() {
    let harness = Harness::remote_with_approval_policy(ApprovalPolicy::Ask)
        .with_on_denied(NetworkOnDenied::Ask)
        .with_cron_origin(true);
    let session = harness.fixture.build.context.session_id();
    let _tooling = harness.build().await.expect("tooling builds");
    let handle = harness
        .sandbox_proxy
        .get(session)
        .expect("the proxy was ensured");
    assert!(!handle.has_approver());
}

#[test]
fn the_shell_tool_schema_has_no_network_grant_parameters() {
    let spec = builtin_tool_specs()
        .into_iter()
        .find(|spec| spec.id.as_str() == "shell.exec")
        .expect("the shell tool is built in");
    let properties = spec
        .schema
        .get("properties")
        .and_then(Value::as_object)
        .expect("the shell schema carries an object properties map");
    for forbidden in ["approved", "allow_network", "hosts", "network_targets"] {
        assert!(
            !properties.contains_key(forbidden),
            "the shell schema must not expose {forbidden}"
        );
    }
}

/// Two sessions with different snapshots must build their tooling from their
/// own config: the daemon derives one sandbox service per snapshot and passes
/// the same value to `ToolingDeps`. The end-to-end turn proof lives in the
/// session-sandbox acceptance test; this pins the build inputs.
#[tokio::test]
async fn each_build_uses_the_sandbox_snapshot_it_is_given() {
    let proxy_config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy {
            allow: vec!["api.example".into(), "cdn.example".into()],
            on_denied: NetworkOnDenied::Ask,
            ..NetworkPolicy::default()
        }),
        ..SandboxConfig::default()
    };
    let direct =
        Harness::remote_shell_harness(false).with_sandbox_snapshot(SandboxConfig::default());
    let proxy = Harness::remote_with_approval_policy(ApprovalPolicy::Ask)
        .with_sandbox_snapshot(proxy_config.clone());

    let direct_session = direct.fixture.build.context.session_id();
    let proxy_session = proxy.fixture.build.context.session_id();
    proxy.approvals.router().register_approver(proxy_session, 1);

    let direct_tooling = direct.build().await.expect("the direct tooling builds");
    assert_eq!(direct.sandbox.probe_count(), 1);
    assert!(
        direct.sandbox_proxy.get(direct_session).is_none(),
        "a direct-egress turn never reaches the proxy"
    );

    let proxy_tooling = proxy.build().await.expect("the proxy tooling builds");
    assert_eq!(proxy.sandbox.probe_count(), 1);
    let handle = proxy
        .sandbox_proxy
        .get(proxy_session)
        .expect("the proxy-egress turn ensures its proxy");
    assert!(handle.has_approver(), "an ask policy installs the approver");

    drop(proxy_tooling);
    drop(direct_tooling);
}

/// The executed result of a hand-built cron call.
async fn cron_result(harness: &Harness, args: Value) -> rsia_extension::ToolResult {
    let tooling = harness.build().await.expect("the tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = cron_invocation(&tooling, ctx, args);
    match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    }
}

fn cron_args() -> Value {
    json!({
        "title": "later",
        "prompt": "ping",
        "rule": { "after_seconds": 3600 },
    })
}

fn forbidden_body(result: &rsia_extension::ToolResult) -> Value {
    assert!(result.is_error, "{}", result.output);
    serde_json::from_str(&result.output).expect("the refusal is JSON")
}

#[tokio::test]
async fn a_cron_origin_turn_refuses_a_cron_call_at_dispatch() {
    // No cron service is installed: the origin refusal must win, which pins
    // the order of the two refusals as well as the branch itself.
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ])
    .with_cron_origin(true);
    let result = cron_result(&harness, cron_args()).await;
    assert_eq!(
        forbidden_body(&result),
        json!({
            "code": "forbidden",
            "message": "cron tools are unavailable in a cron-originated turn",
            "field": null,
        })
    );
}

#[tokio::test]
async fn a_client_turn_without_a_cron_service_reports_unavailable() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    let result = cron_result(&harness, cron_args()).await;
    assert_eq!(
        forbidden_body(&result),
        json!({
            "code": "forbidden",
            "message": "cron is not available in this process",
            "field": null,
        })
    );
}

#[tokio::test]
async fn the_user_shell_never_carries_the_posture() {
    use rsia_core::turn::Clock;
    use rsia_protocol::{SandboxMode, Timestamp};
    use rsia_storage::registry::Registry;
    use std::sync::atomic::AtomicI64;
    use support::method_fixture::Fixture;

    struct FixedClock(AtomicI64);
    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(self.0.load(Ordering::SeqCst))
        }
    }

    let clock = Arc::new(FixedClock(AtomicI64::new(1_793_232_000_000)));
    let mut fixture =
        Fixture::new_with_write_authorizations(vec![], Arc::clone(&clock) as Arc<dyn Clock>);
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the workspace resolves");
    fixture
        .runtime
        .write_authorizations
        .grant_workspace(&workspace, Some(600), "local_operator")
        .expect("the workspace grant stores");

    let conn = fixture.conn_for(fixture.session).with_local_operator();
    fixture
        .attach_session_to(fixture.session, &conn, 1)
        .await
        .expect("the connection attaches to the session");

    let router = rsia_daemon::Router::from_catalog(fixture.shared(true));
    let view = router
        .dispatch(
            "shell.user_exec",
            json!({
                "session_id": fixture.session.to_string(),
                "command": "echo p276"
            }),
            &conn,
        )
        .await
        .expect("shell.user_exec starts");
    let run_id = view["run_id"].as_str().expect("a run_id");

    let notice = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "shell.user_finished" {
                return notice;
            }
        }
    })
    .await
    .expect("shell.user_finished arrives");
    let payload = &notice.params["payload"];
    assert_eq!(payload["run_id"], json!(run_id));
    assert_eq!(payload["backend"], json!("host"));
    assert_eq!(payload["isolation"], json!("none"));
    assert_eq!(
        payload["sandbox"],
        json!(SandboxMode::WorkspaceWrite.as_str())
    );

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.runtime.log.path()).expect("the daemon log");
    let executed = log
        .lines()
        .find(|line| {
            line.contains("shell.audit kind=Executed") && line.contains("origin=user_shell")
        })
        .unwrap_or_else(|| panic!("a user_shell Executed audit line; log:\n{log}"));
    assert!(executed.contains("backend=host"), "{executed}");
    assert!(executed.contains("isolation=none"), "{executed}");
    assert!(
        !executed.contains("isolation=workspace_bounded"),
        "{executed}"
    );
    assert!(
        !executed.contains("authorization=workspace_write"),
        "{executed}"
    );
    assert!(!executed.contains("approval=contained"), "{executed}");
}
