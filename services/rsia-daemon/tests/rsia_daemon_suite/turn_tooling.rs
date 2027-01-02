#![allow(dead_code, unused_imports)]
//! Per-turn tooling construction (spec 44.1 §3.2).
//!
//! Every test builds the real `TurnBuild` the fixture produces and constructs a
//! `TurnTooling` over a real in-memory index, approval hub, and sandbox
//! service, so the assertions cover the frozen set the model actually sees.

use crate::support;
use rsia_protocol::RootMode;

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
    ApprovalGrant, ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, Responder,
    RouteError, ToolGateOutcome, ToolInvocation, approval_key,
};
use rsia_core::tools::shell::spill;
use rsia_core::tools::{
    META_DESCRIBE_ID, META_SEARCH_ID, TASK_COMPLETE_ID, builtin_tool_specs, meta_tool_specs,
};
use rsia_core::turn::{AbortCell, Meter};
use rsia_daemon::approval::ApprovalHub;
use rsia_daemon::turn::{DaemonShellSessions, ToolingDeps, ToolingError, build_turn_tooling};
use rsia_daemon::{McpHost, MemoryStore, TodoWriteStore, WorkspaceLeases};
use rsia_extension::{Capability, ModuleId, ToolCall, ToolError, ToolId, ToolSource, ToolSpec};
use rsia_protocol::security::ReadScope;
use rsia_protocol::{
    ApprovalDecidedPayload, ApprovalDecision, ApprovalPolicy, ApprovalRequestedPayload, BotId,
    ChannelId, ConversationKey, ErrorCode, PeerId, SessionEvent, TargetKind, Timestamp, ToolCallId,
};
use serde_json::{Value, json};
use support::method_fixture::native_platform;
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
    add_dirs: Vec<rsia_core::permissions::OneShotRoot>,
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
        std::fs::create_dir_all(&permission_data).expect("the data root");
        // A real data root carries its deployment document; the policy store
        // integrity check fails closed without it (spec 315.4 §3.1).
        std::fs::write(permission_data.join("config.toml"), "schema = 1\n").expect("config.toml");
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
            approval_requests,
            todo,
            leases,
            write_locks: Arc::new(WriteLocks::new()),
            permissions,
            capabilities,
            memory,
            mcp,
            mcp_specs: Vec::new(),
            add_dirs: Vec::new(),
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

    /// A harness whose turn starts with `add_dirs`.
    fn with_add_dirs(mut self, add_dirs: Vec<rsia_core::permissions::OneShotRoot>) -> Self {
        self.add_dirs = add_dirs;
        self
    }

    /// A harness whose frozen skill snapshot is `skills`.
    fn with_skills(mut self, skills: rsia_extension::SkillSnapshot) -> Self {
        let mut frozen = (*self.fixture.build.frozen).clone();
        frozen.skills = skills;
        self.fixture.build.frozen = std::sync::Arc::new(frozen);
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

    /// Replace the sandbox service with the real platform backend (Seatbelt / Bubblewrap)
    /// and establish the initial workspace-only probe before turn tooling builds.
    async fn with_real_sandbox(mut self) -> Self {
        let data_root = self.fixture.temp.root().join("sandbox");
        std::fs::create_dir_all(data_root.join("run")).expect("sandbox run dir");
        let config = SandboxConfig {
            probe_timeout_ms: 30_000,
            ..SandboxConfig::default()
        };
        let service = Arc::new(SandboxService::new(
            config,
            SandboxPaths {
                data_root: data_root.clone(),
                socket: data_root.join("run/rsia.sock"),
            },
            native_platform(),
            Arc::new(rsia_core::sandbox::NoopAudit),
            rsia_core::sandbox::HostTools::default(),
        ));
        let initial_session = service
            .prepare(
                &self.generation.roots,
                rsia_protocol::SandboxMode::WorkspaceWrite,
            )
            .await
            .expect("prepare initial real sandbox session");
        assert!(
            initial_session.sandbox.is_some(),
            "real sandbox probe must select an OS backend; attempts: {:?}",
            initial_session.report.attempts
        );
        #[cfg(target_os = "macos")]
        assert_eq!(
            initial_session.report.selected,
            rsia_core::sandbox::SandboxBackend::Seatbelt
        );
        #[cfg(target_os = "linux")]
        assert_eq!(
            initial_session.report.selected,
            rsia_core::sandbox::SandboxBackend::Bubblewrap
        );
        self.sandbox = service;
        self
    }

    /// Configure `[permissions] workspace_write = "auto"` (WriteApproval::Bounded).
    fn with_auto_workspace_write(self, data_root: std::path::PathBuf) -> Self {
        self.with_permissions_table(data_root, "workspace_write = \"auto\"")
    }

    /// Configure `[permissions] external = "deny"` on the harness's own data root.
    fn with_external_deny(self) -> Self {
        let data_root = self.fixture.temp.root().join("permission-data");
        self.with_permissions_table(data_root, "external = \"deny\"")
    }

    /// Publish one `[permissions]` default for the turn's PermissionService.
    fn with_permissions_table(mut self, data_root: std::path::PathBuf, line: &str) -> Self {
        let paths = rsia_storage::resolve_with(
            &rsia_storage::Overrides {
                root: Some(data_root.clone()),
                socket: None,
            },
            &rsia_storage::PlatformEnv::default(),
        )
        .expect("data paths");
        std::fs::create_dir_all(&paths.root).expect("data root");
        std::fs::write(
            paths.root.join("config.toml"),
            format!(
                "[permissions]\n{line}\n\n\
                 [agents.agent-a]\nname = \"Pa\"\nworkspace_mode = \"follow\"\n"
            ),
        )
        .expect("write config.toml");
        let builder: Arc<dyn rsia_daemon::ProviderFactory> =
            Arc::new(rsia_provider::ProviderBuilder {
                transport: Arc::new(
                    rsia_provider::reqwest_transport::ReqwestTransport::new()
                        .expect("reqwest transport"),
                ),
                diagnostics: Arc::new(rsia_provider::diagnostics::NoDiagnostics),
                limits_observer: None,
            });
        let config = Arc::new(rsia_daemon::ConfigService::open(
            rsia_daemon::ConfigServiceDeps {
                paths,
                store: Arc::clone(&self.fixture.index) as Arc<dyn rsia_daemon::PublicationStore>,
                registry: None,
                builder,
                clock: Arc::new(rsia_core::turn::SystemClock),
                log: Arc::clone(&self.fixture.log),
                env: Arc::new(std::collections::BTreeMap::new()),
                writer: Arc::new(rsia_storage::paths::PlatformFs),
            },
        ));
        config.reconcile_startup().expect("reconcile config");
        self.permissions = Arc::new(rsia_daemon::PermissionService::new_with_home(
            data_root.clone(),
            data_root.join("workspaces"),
            config,
            data_root.join("home"),
        ));
        self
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
                add_dirs: &self.add_dirs,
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
async fn the_turn_tooling_freezes_sixteen_parent_tools_in_id_order() {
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
            "permission.request",
            "shell.exec",
            "shell.session",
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
        "permission_request",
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
async fn a_full_disk_turn_reads_an_external_file_and_logs_one_external_read() {
    let outside = tempfile::tempdir().expect("the external tempdir");
    let target = outside.path().join("external.txt");
    std::fs::write(&target, b"outside").expect("the external file is writable");
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ])
    .with_sandbox_snapshot(SandboxConfig {
        read_scope: ReadScope::FullDisk,
        ..SandboxConfig::default()
    });
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": target.to_string_lossy()}),
    );
    match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            assert!(!result.is_error, "{}", result.output);
            assert!(result.output.contains("outside"), "{}", result.output);
            assert!(!result.output.contains("remediation"), "{}", result.output);
        }
        other => panic!("expected Executed, got {other:?}"),
    }

    harness.fixture.log.flush();
    let log = std::fs::read_to_string(harness.fixture.log.path()).expect("the daemon log");
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("sandbox.audit kind=external_read"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    let canonical = std::fs::canonicalize(&target).expect("the canonical external path");
    assert!(
        lines[0].contains(&format!(
            "sandbox.audit kind=external_read turn={} session={} read_scope=full_disk path={}",
            ctx.turn_id(),
            ctx.session_id(),
            canonical.display()
        )),
        "{}",
        lines[0]
    );
}

#[tokio::test]
async fn a_full_disk_external_read_under_deny_returns_the_needs_rule_remediation() {
    let outside = tempfile::tempdir().expect("the external tempdir");
    let target = outside.path().join("external.txt");
    std::fs::write(&target, b"outside").expect("the external file is writable");
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ])
    .with_external_deny()
    .with_sandbox_snapshot(SandboxConfig {
        read_scope: ReadScope::FullDisk,
        ..SandboxConfig::default()
    });
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": target.to_string_lossy()}),
    );
    match tooling.invoke(&inv, &abort).await {
        ToolGateOutcome::Failed(failure) => {
            assert_eq!(failure.code, ErrorCode::Forbidden);
            assert_eq!(failure.message, "forbidden");
            assert_eq!(failure.details, json!({"capability": "fs_read"}));
            assert_eq!(
                failure.remediation,
                Some("Ask the user to authorize this path, then retry this exact call once.")
            );
        }
        other => panic!("expected Failed, got {other:?}"),
    }
}

#[tokio::test]
async fn a_scoped_turn_still_requires_approval_for_an_external_read() {
    let outside = tempfile::tempdir().expect("the external tempdir");
    let target = outside.path().join("external.txt");
    std::fs::write(&target, b"outside").expect("the external file is writable");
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
        "fs_read",
        json!({"path": target.to_string_lossy()}),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    assert!(
        matches!(
            outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::ApprovalDenied
        ),
        "got {outcome:?}"
    );
    harness.fixture.log.flush();
    let log = std::fs::read_to_string(harness.fixture.log.path()).expect("the daemon log");
    assert!(
        !log.contains("sandbox.audit kind=external_read"),
        "a refused read must not audit an external read: {log}"
    );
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
    // would never produce this fixed copy.
    assert!(
        result
            .output
            .contains(rsia_core::tools::shell::SANDBOX_DENIAL_NOTICE),
        "{}",
        result.output
    );
    assert!(
        !result
            .output
            .contains(rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE),
        "{}",
        result.output
    );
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
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("host"), "{}", result.output);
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
async fn the_user_shell_never_carries_process_containment() {
    use rsia_protocol::SandboxMode;
    use support::method_fixture::Fixture;

    let mut fixture = Fixture::new(vec![]);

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
    assert!(executed.contains("authorization=-"), "{executed}");
    assert!(!executed.contains("approval=contained"), "{executed}");
}

fn write_skill_fixture(dir: &std::path::Path, name: &str) {
    std::fs::create_dir_all(dir.join("scripts")).expect("skill scripts dir");
    std::fs::create_dir_all(dir.join("references")).expect("skill references dir");
    std::fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: test skill {name}\n---\nbody\n"),
    )
    .expect("SKILL.md");
    std::fs::write(
        dir.join("scripts/run.sh"),
        format!("#!/bin/sh\necho {name}\n"),
    )
    .expect("script");
    std::fs::write(dir.join("references/notes.md"), b"reference notes\n").expect("reference");
}

#[tokio::test]
async fn turn_selected_skill_read_needs_no_prior_skill_manage_call() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let data_root = harness.permissions.data_root().to_path_buf();
    let ws_id = harness.fixture.build.context.workspace_id();
    let central_skills = data_root
        .join("workspaces")
        .join(ws_id.as_str())
        .join("skills");
    let global_skills = data_root.join("skills");
    let home_safe_skills = harness.fixture.temp.root().join("safe-home/.agents/skills");

    write_skill_fixture(&central_skills.join("central-demo"), "central-demo");
    write_skill_fixture(&global_skills.join("global-demo"), "global-demo");
    write_skill_fixture(&home_safe_skills.join("external-demo"), "external-demo");
    std::os::unix::fs::symlink(
        home_safe_skills.join("external-demo"),
        global_skills.join("external-demo"),
    )
    .expect("symlink external skill");

    let snapshot = scan_skills(&SkillRoots {
        workspace: Some(central_skills),
        global: Some(global_skills),
        project_root: None,
        include_global: true,
    });
    assert_eq!(snapshot.entries.len(), 3, "entries: {:?}", snapshot.entries);
    let harness = harness.with_skills(snapshot);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    // Check mounts via fs_read on global-demo and external-demo first
    for skill_dir in [
        home_safe_skills.join("external-demo"),
        data_root.join("skills/global-demo"),
        data_root
            .join("workspaces")
            .join(ws_id.as_str())
            .join("skills/central-demo"),
    ] {
        let read_skill = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({ "path": skill_dir.join("SKILL.md").to_string_lossy() }),
        );
        let read_skill_outcome = tooling.invoke(&read_skill, &abort).await;
        assert!(
            matches!(read_skill_outcome, ToolGateOutcome::Executed(_)),
            "fs_read on {}/SKILL.md must succeed, got {read_skill_outcome:?}",
            skill_dir.display()
        );

        let list_inv = invocation(
            &tooling,
            ctx,
            "fs_list",
            json!({ "path": skill_dir.to_string_lossy() }),
        );
        let list_outcome = tooling.invoke(&list_inv, &abort).await;
        assert!(
            matches!(list_outcome, ToolGateOutcome::Executed(_)),
            "fs_list on {} must succeed, got {list_outcome:?}",
            skill_dir.display()
        );

        for rel in ["SKILL.md", "scripts/run.sh", "references/notes.md"] {
            let file = skill_dir.join(rel);
            let read_inv = invocation(
                &tooling,
                ctx,
                "fs_read",
                json!({ "path": file.to_string_lossy() }),
            );
            let read_outcome = tooling.invoke(&read_inv, &abort).await;
            assert!(
                matches!(read_outcome, ToolGateOutcome::Executed(_)),
                "fs_read on {} must succeed, got {read_outcome:?}",
                file.display()
            );
        }
    }

    assert_eq!(
        harness.approval_requests.load(Ordering::SeqCst),
        0,
        "reading selected skills must not trigger approval.requested under ApprovalPolicy::Ask"
    );
}

#[tokio::test]
async fn turn_skill_write_and_other_data_reads_still_refuse() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let data_root = harness.permissions.data_root().to_path_buf();
    let ws_id = harness.fixture.build.context.workspace_id();
    let global_skills = data_root.join("skills");
    let project_skills = harness
        .fixture
        .temp
        .root()
        .join("other-project/.agents/skills");
    let ssh_dir = harness.fixture.temp.root().join("home/.ssh");
    let secrets_dir = data_root.join("secrets");
    let other_ws_skills = data_root.join("workspaces/other-ws/skills");

    let allowed_skill = global_skills.join("allowed-skill");
    let project_skill = project_skills.join("project-skill");
    let other_skill = other_ws_skills.join("other-skill");
    let secret_skill = secrets_dir.join("secret-skill");
    let ssh_skill = ssh_dir.join("ssh-skill");

    write_skill_fixture(&allowed_skill, "allowed-skill");
    write_skill_fixture(&project_skill, "project-skill");
    write_skill_fixture(&other_skill, "other-skill");
    write_skill_fixture(&secret_skill, "secret-skill");
    write_skill_fixture(&ssh_skill, "ssh-skill");

    std::os::unix::fs::symlink(&secret_skill, global_skills.join("linked-secret"))
        .expect("symlink to secrets");
    std::os::unix::fs::symlink(&ssh_skill, global_skills.join("linked-ssh"))
        .expect("symlink to ssh");

    let snapshot = scan_skills(&SkillRoots {
        workspace: None,
        global: Some(global_skills),
        project_root: Some(project_skills),
        include_global: true,
    });
    let harness = harness.with_skills(snapshot);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let write_inv = invocation(
        &tooling,
        ctx,
        "fs_write",
        json!({
            "path": allowed_skill.join("SKILL.md").to_string_lossy(),
            "content": "mutated"
        }),
    );
    let write_outcome = tooling.invoke(&write_inv, &abort).await;
    assert!(
        matches!(write_outcome, ToolGateOutcome::Failed(_)),
        "fs_write to RO skill must be refused, got {write_outcome:?}"
    );

    let edit_inv = invocation(
        &tooling,
        ctx,
        "fs_edit",
        json!({
            "path": allowed_skill.join("SKILL.md").to_string_lossy(),
            "old": "body",
            "new": "mutated"
        }),
    );
    let edit_outcome = tooling.invoke(&edit_inv, &abort).await;
    assert!(
        matches!(edit_outcome, ToolGateOutcome::Failed(_)),
        "fs_edit to RO skill must be refused, got {edit_outcome:?}"
    );

    let shell_inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": format!("touch {}", allowed_skill.join("pwned").to_string_lossy())
        }),
    );
    let shell_outcome = tooling.invoke(&shell_inv, &abort).await;
    assert!(
        matches!(shell_outcome, ToolGateOutcome::Failed(_)),
        "shell_exec writing to RO skill must be refused, got {shell_outcome:?}"
    );

    let central_other = data_root
        .join("workspaces")
        .join(ws_id.as_str())
        .join("other-data.txt");
    std::fs::create_dir_all(central_other.parent().unwrap()).unwrap();
    std::fs::write(&central_other, b"secret").unwrap();

    for forbidden in [
        secret_skill.join("SKILL.md"),
        other_skill.join("SKILL.md"),
        project_skill.join("SKILL.md"),
        ssh_skill.join("SKILL.md"),
        central_other,
    ] {
        let read_inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({ "path": forbidden.to_string_lossy() }),
        );
        let outcome = tooling.invoke(&read_inv, &abort).await;
        assert!(
            matches!(outcome, ToolGateOutcome::Failed(_)),
            "fs_read on {} must be refused, got {outcome:?}",
            forbidden.display()
        );
    }
}

#[tokio::test]
async fn turn_skill_read_roots_are_deduplicated_and_frozen() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};
    use rsia_core::permissions::OneShotRoot;

    let first = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let first_data = first.permissions.data_root().to_path_buf();
    let covered_skill = first
        .fixture
        .temp
        .root()
        .join("ext-skills/covered-by-add-dir");
    let fresh_skill = first_data.join("skills/fresh-skill");
    write_skill_fixture(&covered_skill, "covered-by-add-dir");
    write_skill_fixture(&fresh_skill, "fresh-skill");

    let snapshot = scan_skills(&SkillRoots {
        workspace: None,
        global: Some(first_data.join("skills")),
        project_root: None,
        include_global: true,
    });
    let mut snapshot = snapshot;
    let ext_snapshot = scan_skills(&SkillRoots {
        workspace: Some(first.fixture.temp.root().join("ext-skills")),
        global: None,
        project_root: None,
        include_global: false,
    });
    snapshot.entries.extend(ext_snapshot.entries);
    let first = first.with_skills(snapshot).with_add_dirs(vec![OneShotRoot {
        path: covered_skill.clone(),
        mode: RootMode::Rw,
    }]);
    let first_tooling = first.build().await.expect("first tooling builds");
    let ctx = first.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    for (name, skill_dir) in [
        ("covered_skill", &covered_skill),
        ("fresh_skill", &fresh_skill),
    ] {
        let read_inv = invocation(
            &first_tooling,
            ctx,
            "fs_read",
            json!({ "path": skill_dir.join("SKILL.md").to_string_lossy() }),
        );
        let outcome = first_tooling.invoke(&read_inv, &abort).await;
        assert!(
            matches!(outcome, ToolGateOutcome::Executed(_)),
            "{name} fs_read for {} failed: {outcome:?}",
            skill_dir.join("SKILL.md").display()
        );
    }
    let write_covered = invocation(
        &first_tooling,
        ctx,
        "fs_write",
        json!({
            "path": covered_skill.join("SKILL.md").to_string_lossy(),
            "content": "updated"
        }),
    );
    assert!(matches!(
        first_tooling.invoke(&write_covered, &abort).await,
        ToolGateOutcome::Executed(_)
    ));

    let write_fresh = invocation(
        &first_tooling,
        ctx,
        "fs_write",
        json!({
            "path": fresh_skill.join("SKILL.md").to_string_lossy(),
            "content": "blocked"
        }),
    );
    assert!(matches!(
        first_tooling.invoke(&write_fresh, &abort).await,
        ToolGateOutcome::Failed(_)
    ));

    let second = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let second_tooling = second.build().await.expect("second tooling builds");
    let second_ctx = second.fixture.build.context.as_ref();
    let cross_inv = invocation(
        &second_tooling,
        second_ctx,
        "fs_read",
        json!({ "path": fresh_skill.join("SKILL.md").to_string_lossy() }),
    );
    let cross_outcome = second_tooling.invoke(&cross_inv, &abort).await;
    assert!(
        matches!(cross_outcome, ToolGateOutcome::Failed(_)),
        "second turn must not inherit first turn skill mounts, got {cross_outcome:?}"
    );
}

#[tokio::test]
async fn turn_one_shot_root_keeps_its_canonical_target_after_alias_swap() {
    use rsia_core::permissions::OneShotRoot;

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let base = std::fs::canonicalize(harness.fixture.temp.root()).expect("canonical fixture base");
    let allowed = base.join("one-shot-a");
    let other = base.join("one-shot-b");
    std::fs::create_dir(&allowed).expect("first root");
    std::fs::create_dir(&other).expect("second root");
    std::fs::write(allowed.join("note.txt"), "ONE-SHOT-A\n").expect("first root marker");
    std::fs::write(other.join("note.txt"), "ONE-SHOT-B\n").expect("second root marker");
    let alias = base.join("one-shot-alias");
    std::os::unix::fs::symlink(&allowed, &alias).expect("initial root alias");

    let harness = harness.with_add_dirs(vec![OneShotRoot {
        path: alias.clone(),
        mode: RootMode::Rw,
    }]);
    let tooling = harness.build().await.expect("turn tooling builds");
    std::fs::remove_file(&alias).expect("replace test alias");
    std::os::unix::fs::symlink(&other, &alias).expect("retarget test alias");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let authorized = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({ "path": allowed.join("note.txt").to_string_lossy() }),
    );
    let outcome = tooling.invoke(&authorized, &abort).await;
    assert!(
        matches!(&outcome, ToolGateOutcome::Executed(result) if !result.is_error
            && result.output.contains("ONE-SHOT-A")),
        "the originally authorized canonical root must survive alias changes: {outcome:?}"
    );

    let redirected = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({ "path": other.join("note.txt").to_string_lossy() }),
    );
    let outcome = tooling.invoke(&redirected, &abort).await;
    assert!(
        matches!(outcome, ToolGateOutcome::Failed(_)),
        "retargeting the input alias must not authorize a new root: {outcome:?}"
    );
}

#[tokio::test]
async fn rehydrated_snapshot_has_no_disclosed_or_mounted_dir() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let data_root = harness.permissions.data_root().to_path_buf();
    let skill_dir = data_root.join("skills/rehydrated-skill");
    write_skill_fixture(&skill_dir, "rehydrated-skill");

    let scanned = scan_skills(&SkillRoots {
        workspace: None,
        global: Some(data_root.join("skills")),
        project_root: None,
        include_global: true,
    });
    assert!(scanned.entries[0].canonical_dir.is_some());

    let encoded = serde_json::to_string(&scanned).expect("serialize snapshot");
    let rehydrated: rsia_extension::SkillSnapshot =
        serde_json::from_str(&encoded).expect("deserialize snapshot");
    assert!(rehydrated.entries[0].canonical_dir.is_none());

    let harness = harness.with_skills(rehydrated);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let skill_read_inv = invocation(
        &tooling,
        ctx,
        "skill_manage",
        json!({ "action": "read", "name": "rehydrated-skill" }),
    );
    match tooling.invoke(&skill_read_inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            let body: Value = serde_json::from_str(&result.output).expect("json body");
            assert!(
                body.get("dir").is_none_or(Value::is_null),
                "rehydrated skill_read must not disclose dir: {body}"
            );
        }
        other => panic!("expected Executed for skill_manage, got {other:?}"),
    }

    let fs_inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({ "path": skill_dir.join("SKILL.md").to_string_lossy() }),
    );
    let outcome = tooling.invoke(&fs_inv, &abort).await;
    assert!(
        matches!(outcome, ToolGateOutcome::Failed(_)),
        "rehydrated snapshot must not mount skill dir, got {outcome:?}"
    );
}

#[tokio::test]
async fn skills_list_and_skill_tool_do_not_change_protocol_shape() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let data_root = harness.permissions.data_root().to_path_buf();
    let skill_dir = data_root.join("skills/proto-skill");
    write_skill_fixture(&skill_dir, "proto-skill");

    let snapshot = scan_skills(&SkillRoots {
        workspace: None,
        global: Some(data_root.join("skills")),
        project_root: None,
        include_global: true,
    });
    let harness = harness.with_skills(snapshot);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    let skill_read_inv = invocation(
        &tooling,
        ctx,
        "skill_manage",
        json!({ "action": "read", "name": "proto-skill" }),
    );
    match tooling.invoke(&skill_read_inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            let body: Value = serde_json::from_str(&result.output).expect("json body");
            let expected_dir = std::fs::canonicalize(&skill_dir)
                .expect("proto-skill fixture directory must canonicalize");
            assert_eq!(
                body.get("dir").and_then(Value::as_str),
                Some(expected_dir.to_string_lossy().as_ref())
            );
        }
        other => panic!("expected Executed for skill_manage read, got {other:?}"),
    }

    let skill_list_inv = invocation(&tooling, ctx, "skill_manage", json!({ "action": "list" }));
    match tooling.invoke(&skill_list_inv, &abort).await {
        ToolGateOutcome::Executed(result) => {
            let body: Value = serde_json::from_str(&result.output).expect("list json body");
            let entries = body
                .get("skills")
                .and_then(Value::as_array)
                .expect("list response contains skills array");
            let entry = entries
                .iter()
                .find(|item| item.get("name").and_then(Value::as_str) == Some("proto-skill"))
                .expect("proto-skill present in list response");
            assert!(
                entry.get("dir").is_none(),
                "skill_manage list must not disclose dir: {entry}"
            );
        }
        other => panic!("expected Executed for skill_manage list, got {other:?}"),
    }
}

#[tokio::test]
async fn turn_selected_central_skill_with_external_workspace_roots_succeeds() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let data_root = harness.permissions.data_root().to_path_buf();
    let ws_id = harness.fixture.build.context.workspace_id();
    let central_skill = data_root
        .join("workspaces")
        .join(ws_id.as_str())
        .join("skills/central-ext");
    let global_skill = data_root.join("skills/global-ext");
    write_skill_fixture(&central_skill, "central-ext");
    write_skill_fixture(&global_skill, "global-ext");

    let snapshot = scan_skills(&SkillRoots {
        workspace: Some(
            data_root
                .join("workspaces")
                .join(ws_id.as_str())
                .join("skills"),
        ),
        global: Some(data_root.join("skills")),
        project_root: None,
        include_global: true,
    });
    let harness = harness.with_skills(snapshot);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();

    for skill_dir in [&central_skill, &global_skill] {
        let read_inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({ "path": skill_dir.join("SKILL.md").to_string_lossy() }),
        );
        assert!(
            matches!(
                tooling.invoke(&read_inv, &abort).await,
                ToolGateOutcome::Executed(_)
            ),
            "fs_read on selected skill {} with external workspace root must succeed",
            skill_dir.display()
        );

        let write_inv = invocation(
            &tooling,
            ctx,
            "fs_write",
            json!({
                "path": skill_dir.join("SKILL.md").to_string_lossy(),
                "content": "blocked"
            }),
        );
        assert!(
            matches!(
                tooling.invoke(&write_inv, &abort).await,
                ToolGateOutcome::Failed(_)
            ),
            "fs_write on RO skill {} must remain refused",
            skill_dir.display()
        );
    }
}

#[tokio::test]
async fn subagent_turn_build_does_not_inherit_parent_skill_mounts() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};
    use rsia_core::domain::WorkspaceMode;
    use rsia_daemon::turn_context::{TurnContextClock, TurnContextService, TurnStartOptions};
    use rsia_protocol::{AgentId, ClientId, PromptRole, TurnId};
    use rsia_storage::paths::{Overrides, resolve};
    use rsia_storage::registry::{
        CreateSession, CreateSubagentSession, RegisterWorkspace, Registry, RegistryService,
    };
    use rsia_storage::{SqliteIndex, SqliteTurnContextStore};

    #[derive(Debug, Clone, Copy)]
    struct SubagentClock;

    impl TurnContextClock for SubagentClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1_760_000_000_000)
        }

        fn runtime(
            &self,
        ) -> Result<
            rsia_core::context::turn_context::RuntimeFacts,
            rsia_core::context::turn_context::TurnContextError,
        > {
            Ok(rsia_core::context::turn_context::RuntimeFacts {
                date: "2026-11-01".to_string(),
                timezone: "UTC".to_string(),
                platform: "macos/aarch64".to_string(),
                version: "0.1.0".to_string(),
                roots: Vec::new(),
            })
        }
    }

    let abort = AbortCell::new();

    // 1. Build a REAL parent tooling from parent's valid own frozen skill snapshot
    //    and prove parent-own skill read executes through the real gate.
    let parent_harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let parent_data = parent_harness.permissions.data_root().to_path_buf();
    let parent_skill = parent_data.join("skills/parent-only-skill");
    write_skill_fixture(&parent_skill, "parent-only-skill");
    let parent_snapshot = scan_skills(&SkillRoots {
        workspace: None,
        global: Some(parent_data.join("skills")),
        project_root: None,
        include_global: true,
    });
    let parent_harness = parent_harness.with_skills(parent_snapshot);
    let parent_tooling = parent_harness.build().await.expect("parent tooling builds");
    let parent_ctx = parent_harness.fixture.build.context.as_ref();
    let parent_read_inv = invocation(
        &parent_tooling,
        parent_ctx,
        "fs_read",
        json!({ "path": parent_skill.join("SKILL.md").to_string_lossy() }),
    );
    assert!(
        matches!(
            parent_tooling.invoke(&parent_read_inv, &abort).await,
            ToolGateOutcome::Executed(_)
        ),
        "parent turn must be able to read its own selected skill"
    );

    // 2. Construct the child through the ACTUAL subagent TurnBuild / request
    //    construction seam (`TurnContextService::start_with_options` with
    //    `PromptRole::Subagent`, matching `subagent::job::run_job`), then build
    //    child tooling with empty inherited `add_dirs` (`&[]`).
    let child_harness = Harness::from_default_input(ApprovalPolicy::Ask, false);
    let child_data = child_harness.permissions.data_root().to_path_buf();
    let child_skill = child_data.join("skills/child-own-skill");
    write_skill_fixture(&child_skill, "child-own-skill");

    let paths = resolve(&Overrides {
        root: Some(child_data.clone()),
        ..Overrides::default()
    })
    .expect("child paths");
    std::fs::create_dir_all(&paths.root).expect("child data root");
    std::fs::write(
        paths.root.join("config.toml"),
        r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
max_security_profile = "danger-full-access"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#,
    )
    .expect("child config.toml");
    let index = Arc::new(SqliteIndex::open(&paths.db).expect("child index"));
    let registry = Arc::new(RegistryService::open(paths.clone()).expect("child registry"));
    let agent = AgentId::parse("agent-a").expect("agent id");
    let mut config = rsia_testkit::agent_config(agent.clone(), "Scout");
    config.workspace_mode = WorkspaceMode::Follow;
    rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), config).expect("seed agent");
    let ws = registry
        .register_workspace(RegisterWorkspace {
            path: child_harness.workspace(),
            name: None,
        })
        .expect("register workspace");
    let parent_session = registry
        .create_session(CreateSession {
            agent_id: agent.clone(),
            workspace_id: Some(ws.id),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            security_profile: None,
        })
        .expect("parent session");
    let parent_row = registry
        .get_session(parent_session.session_id)
        .expect("parent row");
    let child_session = registry
        .create_subagent_session(CreateSubagentSession {
            parent_session_id: parent_session.session_id,
            agent_id: parent_row.agent_id,
            workspace_id: parent_row.workspace_id,
            workspace_generation: parent_row.workspace_generation,
            cwd: None,
            client_id: ClientId::new(),
            preset_id: parent_row.preset_id,
        })
        .expect("child subagent session");

    let store = Arc::new(SqliteTurnContextStore::new(
        paths.clone(),
        Arc::clone(&index),
    ));
    let service = TurnContextService::with_clock(
        paths,
        Arc::clone(&index),
        registry,
        store,
        Arc::new(SubagentClock),
    );
    let parts = service
        .start_with_options(
            child_session.session_id,
            TurnId::new(),
            TurnStartOptions {
                role: PromptRole::Subagent,
                allowed_tool_ids: Some(vec![ToolId::new("fs.read").expect("fs.read tool id")]),
                ..TurnStartOptions::default()
            },
        )
        .expect("child subagent context");
    assert_eq!(parts.build.prompt_role(), PromptRole::Subagent);

    let fixture = &child_harness.fixture;
    let meter: Arc<dyn Meter> = fixture.meter.clone();
    let goal_store = Arc::new(rsia_daemon::GoalStore::new(
        Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>,
        Arc::clone(&fixture.writer),
        Arc::clone(&fixture.clock),
        None,
    ));
    let deployment = child_harness.deployment.clone();
    let shell_sessions = Arc::new(DaemonShellSessions::detached());
    let child_tooling = build_turn_tooling(
        &parts.build,
        &child_harness.binding,
        &child_harness.generation,
        ToolingDeps {
            index: &fixture.index,
            writer: &fixture.writer,
            todo_store: &child_harness.todo,
            goal_store: &goal_store,
            shell_sessions: &shell_sessions,
            goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
            memory: &child_harness.memory,
            sandbox: &child_harness.sandbox,
            sandbox_proxy: &child_harness.sandbox_proxy,
            deployment: &deployment,
            leases: &child_harness.leases,
            lease_holder: parts.build.context.session_id(),
            approval_root: parent_session.session_id,
            host_processes: None,
            approval_anchor: None,
            parent_tool_policy_hash: parts.build.context.tool_policy_hash().clone(),
            write_locks: &child_harness.write_locks,
            allowed_tool_ids: Some(vec![ToolId::new("fs.read").expect("fs.read tool id")]),
            approvals: &child_harness.approvals,
            meter,
            clock: Arc::clone(&fixture.clock),
            log: &fixture.log,
            capabilities: &child_harness.capabilities,
            task: None,
            mcp: &child_harness.mcp,
            cron: None,
            mcp_specs: &child_harness.mcp_specs,
            // The production job seam's empty external-root policy is tested
            // in subagent::job::tests; this fixture proves own-skill selection.
            add_dirs: &[],
            permissions: &child_harness.permissions,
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
    .expect("child subagent tooling builds");
    let child_ctx = parts.build.context.as_ref();

    let own_inv = invocation(
        &child_tooling,
        child_ctx,
        "fs_read",
        json!({ "path": child_skill.join("SKILL.md").to_string_lossy() }),
    );
    assert!(
        matches!(
            child_tooling.invoke(&own_inv, &abort).await,
            ToolGateOutcome::Executed(_)
        ),
        "subagent must be able to read its own selected skill"
    );

    let parent_inv = invocation(
        &child_tooling,
        child_ctx,
        "fs_read",
        json!({ "path": parent_skill.join("SKILL.md").to_string_lossy() }),
    );
    let outcome = child_tooling.invoke(&parent_inv, &abort).await;
    assert!(
        matches!(outcome, ToolGateOutcome::Failed(_)),
        "subagent must not inherit parent skill mounts, got {outcome:?}"
    );
}

fn fixture_log_diagnostic(fixture: &TurnFixture) -> String {
    let logs_dir = fixture.temp.root().join("logs");
    let mut out = String::new();
    for file in ["daemon.log", "errors.log"] {
        if let Ok(text) = std::fs::read_to_string(logs_dir.join(file)) {
            for line in text.lines().filter(|line| {
                line.contains("PolicyChanged")
                    || line.contains("policy_changed")
                    || line.contains("shell.audit")
            }) {
                out.push('\n');
                out.push_str(line);
            }
        }
    }
    if let Ok(entries) = std::fs::read_dir(fixture.log.records_dir()) {
        let mut paths: Vec<_> = entries
            .filter_map(|entry| entry.ok().map(|e| e.path()))
            .collect();
        paths.sort();
        for path in paths {
            if let Ok(text) = std::fs::read_to_string(&path) {
                for line in text.lines().filter(|line| {
                    line.contains("policy_changed") || line.contains("PolicyChanged")
                }) {
                    out.push('\n');
                    out.push_str(line);
                }
            }
        }
    }
    out
}

fn assert_read_only_write_refusal(outcome: &ToolGateOutcome) {
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("expected a gate refusal, got {outcome:?}");
    };
    assert_eq!(failure.code, rsia_protocol::ErrorCode::CommandBlocked);
    assert!(
        failure.details["rule_ids"].as_array().is_some_and(|ids| {
            ids.iter()
                .any(|id| id.as_str() == Some("shell.path.read_only_write"))
        }),
        "expected a read-only-root write refusal, got {failure:?}"
    );
}

#[tokio::test]
async fn turn_selected_skill_process_script_gate_enforces_read_only_without_approval() {
    use rsia_core::context::skills::{SkillRoots, scan_skills};

    let base = {
        let mut input = default_input();
        input.tools.sort_by(|left, right| left.id.cmp(&right.id));
        input.approval_policy = ApprovalPolicy::Ask;
        input.sandbox_mode = rsia_protocol::SandboxMode::WorkspaceWrite;
        input.local_operator = false;
        Harness::from_input_with(
            vec![
                Capability::FsRead,
                Capability::FsWrite,
                Capability::CodeExecute,
            ],
            input,
            false,
        )
    };
    let data_root = base.permissions.data_root().to_path_buf();
    let harness = base
        .with_real_sandbox()
        .await
        .with_auto_workspace_write(data_root.clone());
    let ws_id = harness.fixture.build.context.workspace_id();
    let workspace = harness.fixture.temp.root().join("workspace");
    let global_skills = data_root.join("skills");
    let selected_skill = global_skills.join("demo");
    write_skill_fixture(&selected_skill, "demo");
    let canonical_skill = std::fs::canonicalize(&selected_skill).expect("canonical skill dir");
    std::fs::write(
        canonical_skill.join("references/resource.txt"),
        "SKILL-RESOURCE-PAYLOAD\n",
    )
    .expect("skill resource");
    std::fs::write(
        canonical_skill.join("scripts/run.py"),
        "import pathlib, sys\n\
         data = (pathlib.Path(__file__).resolve().parent.parent / 'references/resource.txt').read_text()\n\
         pathlib.Path(sys.argv[1]).write_text(data)\n",
    )
    .expect("skill python script");
    let secrets_dir = data_root.join("secrets");
    std::fs::create_dir_all(&secrets_dir).expect("secrets dir");
    std::fs::write(secrets_dir.join("token"), "TOP-SECRET-TOKEN\n").expect("sibling token");

    let snapshot = scan_skills(&SkillRoots {
        workspace: Some(
            data_root
                .join("workspaces")
                .join(ws_id.as_str())
                .join("skills"),
        ),
        global: Some(global_skills),
        project_root: None,
        include_global: true,
    });
    let harness = harness.with_skills(snapshot);
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let expected_backend = if cfg!(target_os = "macos") {
        "seatbelt"
    } else if cfg!(target_os = "linux") {
        "bubblewrap"
    } else {
        panic!("real sandbox backend expectation is defined for macOS and Linux only");
    };
    assert_eq!(
        harness.sandbox.selected_str(),
        expected_backend,
        "real sandbox must select the platform's native backend"
    );

    // 1. Python script (Interpreter) inside Process file boundary runs without approval.requested.
    let real_python = std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|dir| dir.join("python3"))
                .find(|p| {
                    p.is_file()
                        && !(cfg!(target_os = "macos")
                            && p == std::path::Path::new("/usr/bin/python3"))
                })
                .map(|p| std::fs::canonicalize(&p).unwrap_or(p))
        })
        .expect("real python3 on PATH");
    let shim_dir = workspace.join("pybin");
    std::fs::create_dir_all(&shim_dir).expect("pybin dir");
    let python = shim_dir.join("python3");
    let _ = std::fs::remove_file(&python);
    std::os::unix::fs::symlink(&real_python, &python).expect("symlink python3");
    let python = python.display().to_string();
    let out_file = workspace.join("from-skill.txt");
    let run_inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": format!(
                "{python} {} {}",
                canonical_skill.join("scripts/run.py").to_string_lossy(),
                out_file.to_string_lossy()
            ),
            "cwd": canonical_skill.to_string_lossy()
        }),
    );
    let run_outcome = tooling.invoke(&run_inv, &abort).await;
    let ToolGateOutcome::Executed(run_result) = run_outcome else {
        panic!("skill python script must execute without approval, got {run_outcome:?}");
    };
    if run_result.is_error {
        harness.fixture.log.flush();
    }
    assert!(
        !run_result.is_error,
        "skill python script error: {}{}",
        run_result.output,
        fixture_log_diagnostic(&harness.fixture)
    );
    assert_eq!(
        std::fs::read_to_string(&out_file).expect("skill python script wrote workspace output"),
        "SKILL-RESOURCE-PAYLOAD\n",
        "skill python script must read ../references/resource.txt and write workspace"
    );
    assert_eq!(
        harness.approval_requests.load(Ordering::SeqCst),
        0,
        "Interpreter script inside Process file boundary must not trigger approval.requested"
    );

    // 2. Explicit write to SKILL.md inside RO skill dir is refused at the gate without execution.
    let write_md = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": format!(
                "cp -- {} {}",
                out_file.to_string_lossy(),
                canonical_skill.join("SKILL.md").to_string_lossy()
            ),
            "cwd": workspace.to_string_lossy()
        }),
    );
    let write_md_outcome = tooling.invoke(&write_md, &abort).await;
    assert_read_only_write_refusal(&write_md_outcome);

    // 3. Creating new-file inside RO skill dir is refused at the gate without execution.
    let create_new = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": format!("touch {}", canonical_skill.join("new-file.txt").to_string_lossy()),
            "cwd": workspace.to_string_lossy()
        }),
    );
    let create_new_outcome = tooling.invoke(&create_new, &abort).await;
    assert_read_only_write_refusal(&create_new_outcome);

    // 4. Relative write when cwd = canonical_skill is also refused at the gate.
    let rel_write = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "command": format!("cp -- {} SKILL.md", out_file.to_string_lossy()),
            "cwd": canonical_skill.to_string_lossy()
        }),
    );
    let rel_write_outcome = tooling.invoke(&rel_write, &abort).await;
    assert_read_only_write_refusal(&rel_write_outcome);

    assert_eq!(
        harness.approval_requests.load(Ordering::SeqCst),
        0,
        "gate refusals must not trigger approval.requested"
    );
}

fn visible_spill_path(output: &str) -> Option<String> {
    if output.trim_start().starts_with('{')
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(output)
    {
        return value
            .get("output_spill")
            .and_then(|spill| spill.get("path"))
            .and_then(|path| path.as_str())
            .map(str::to_owned);
    }
    let start = output.find(spill::SPILL_STATUS_PREFIX)? + spill::SPILL_STATUS_PREFIX.len();
    let rest = &output[start..];
    let end = rest.find(spill::SPILL_STATUS_SUFFIX)?;
    Some(rest[..end].to_owned())
}

fn canonical_data_root(harness: &Harness) -> std::path::PathBuf {
    std::fs::create_dir_all(harness.permissions.data_root()).expect("the data root is creatable");
    std::fs::canonicalize(harness.permissions.data_root()).expect("canonical data root")
}

fn prepared_turn_spill(harness: &Harness, turn: rsia_protocol::TurnId) -> std::path::PathBuf {
    spill::turn_spill_dir(&canonical_data_root(harness), turn)
}

fn write_spill_note(dir: &std::path::Path) -> std::path::PathBuf {
    let file = dir.join("note.log");
    std::fs::write(&file, b"spill-body").expect("the spill note is writable");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
            .expect("the spill note is owner-only");
    }
    file
}

fn daemon_log_text(harness: &Harness) -> String {
    harness.fixture.log.flush();
    std::fs::read_to_string(harness.fixture.log.path()).unwrap_or_default()
}

fn spawn_answer(
    broker: std::sync::Arc<rsia_core::tools::policy::ApprovalBroker>,
    session_id: rsia_protocol::SessionId,
    agent_id: rsia_protocol::AgentId,
    decision: ApprovalDecision,
    grant: ApprovalGrant,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Some(view) = broker.pending_views(session_id).first() {
                let approval_id = view.approval_id;
                broker
                    .respond_grant(
                        Responder {
                            session_id,
                            agent_id,
                        },
                        approval_id,
                        decision,
                        grant,
                    )
                    .expect("the test answer is accepted");
                return;
            }
            tokio::task::yield_now().await;
        }
    })
}

#[tokio::test]
async fn a_turn_prepares_a_private_spill_dir_and_an_external_read_asks() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    std::fs::create_dir_all(harness.permissions.data_root())
        .expect("the permission data root is creatable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let turn_dir = prepared_turn_spill(&harness, ctx.turn_id());
    assert!(turn_dir.is_dir(), "{}", turn_dir.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = std::fs::metadata(&turn_dir)
            .expect("turn dir metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o700);
    }
    let note = write_spill_note(&turn_dir);

    let read_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({"path": note.to_string_lossy()}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            read_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::ApprovalDenied
        ),
        "got {read_outcome:?}"
    );

    let write_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_write",
            json!({"path": note.to_string_lossy(), "content": "mutated"}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            write_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::PathEscaped
        ),
        "got {write_outcome:?}"
    );
    let edit_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_edit",
            json!({"path": note.to_string_lossy(), "old": "spill-body", "new": "mutated"}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            edit_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::PathEscaped
        ),
        "got {edit_outcome:?}"
    );

    let state_file = canonical_data_root(&harness).join("state").join("x");
    std::fs::create_dir_all(state_file.parent().expect("state parent")).expect("state dir");
    std::fs::write(&state_file, b"state").expect("state file");
    let state_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({"path": state_file.to_string_lossy()}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            state_outcome,
            ToolGateOutcome::Failed(ref failure)
                if failure.code == ErrorCode::Forbidden || failure.code == ErrorCode::PathEscaped
        ),
        "got {state_outcome:?}"
    );

    let log = daemon_log_text(&harness);
    assert!(
        log.contains("approval.audit event=request"),
        "the external read must ask: {log}"
    );
    assert!(
        !log.contains("sandbox.audit kind=external_read"),
        "a refused read must not audit an external read: {log}"
    );
}

#[tokio::test]
async fn a_full_disk_turn_reads_a_spill_file_and_audits_the_external_read() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ])
    .with_sandbox_snapshot(SandboxConfig {
        read_scope: ReadScope::FullDisk,
        ..SandboxConfig::default()
    });
    std::fs::create_dir_all(harness.permissions.data_root())
        .expect("the permission data root is creatable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let turn_dir = prepared_turn_spill(&harness, ctx.turn_id());
    let note = write_spill_note(&turn_dir);

    let read_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_read",
            json!({"path": note.to_string_lossy()}),
        );
        tooling.invoke(&inv, &abort).await
    };
    match read_outcome {
        ToolGateOutcome::Executed(result) => {
            assert!(!result.is_error, "{}", result.output);
            assert!(result.output.contains("spill-body"), "{}", result.output);
        }
        other => panic!("expected Executed, got {other:?}"),
    }

    let write_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_write",
            json!({"path": note.to_string_lossy(), "content": "mutated"}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            write_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::PathEscaped
        ),
        "got {write_outcome:?}"
    );
    let edit_outcome = {
        let inv = invocation(
            &tooling,
            ctx,
            "fs_edit",
            json!({"path": note.to_string_lossy(), "old": "spill-body", "new": "mutated"}),
        );
        tooling.invoke(&inv, &abort).await
    };
    assert!(
        matches!(
            edit_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::PathEscaped
        ),
        "got {edit_outcome:?}"
    );
    assert_eq!(
        std::fs::read(&note).expect("the spill note is unchanged"),
        b"spill-body"
    );

    let log = daemon_log_text(&harness);
    let lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("sandbox.audit kind=external_read"))
        .collect();
    assert_eq!(lines.len(), 1, "{log}");
    let canonical = std::fs::canonicalize(&note).expect("canonical spill path");
    assert!(
        lines[0].contains(&format!(
            "sandbox.audit kind=external_read turn={} session={} read_scope=full_disk path={}",
            ctx.turn_id(),
            ctx.session_id(),
            canonical.display()
        )),
        "{}",
        lines[0]
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_shot_approval_lets_the_model_read_the_spill_path_once() {
    let harness = Harness::new(vec![
        Capability::FsRead,
        Capability::FsWrite,
        Capability::CodeExecute,
    ]);
    std::fs::create_dir_all(harness.permissions.data_root())
        .expect("the permission data root is creatable");
    let ctx = harness.fixture.build.context.as_ref();
    // Freeze the turn's route with a live approver so the external read asks
    // instead of failing closed as `no_approver`.
    harness
        .approvals
        .router()
        .register_approver(ctx.session_id(), 1);
    let tooling = harness.build().await.expect("tooling builds");
    let abort = AbortCell::new();
    let turn_dir = prepared_turn_spill(&harness, ctx.turn_id());
    let note = write_spill_note(&turn_dir);

    let first_inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": note.to_string_lossy()}),
    );
    let answer = spawn_answer(
        std::sync::Arc::clone(harness.approvals.broker()),
        ctx.session_id(),
        ctx.agent_id(),
        ApprovalDecision::Allow,
        ApprovalGrant {
            remember: false,
            session: false,
            one_shot: vec![rsia_core::permissions::OneShotRoot {
                path: turn_dir.clone(),
                mode: RootMode::Ro,
            }],
            scope: rsia_protocol::ApprovalGrantScope::Session,
        },
    );
    let first_outcome = tooling.invoke(&first_inv, &abort).await;
    answer.await.expect("the answer task finishes");
    match first_outcome {
        ToolGateOutcome::Executed(result) => {
            assert!(!result.is_error, "{}", result.output);
            assert!(result.output.contains("spill-body"), "{}", result.output);
        }
        other => panic!("expected Executed, got {other:?}"),
    }
    drop(first_inv);

    let second_inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": note.to_string_lossy()}),
    );
    let deny = spawn_answer(
        std::sync::Arc::clone(harness.approvals.broker()),
        ctx.session_id(),
        ctx.agent_id(),
        ApprovalDecision::Deny,
        ApprovalGrant::default(),
    );
    let second_outcome = tooling.invoke(&second_inv, &abort).await;
    deny.await.expect("the answer task finishes");
    assert!(
        matches!(
            second_outcome,
            ToolGateOutcome::Failed(ref failure) if failure.code == ErrorCode::ApprovalDenied
        ),
        "a one-shot grant does not persist: got {second_outcome:?}"
    );
    let log = daemon_log_text(&harness);
    assert_eq!(
        log.matches("approval.audit event=request").count(),
        2,
        "the second read asks again instead of reusing the one-shot grant: {log}"
    );
}

#[tokio::test]
async fn a_shell_call_spills_over_limit_output_and_logs_the_audit_columns() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let big = (1..=2000)
        .map(|index| format!("line {index} {}\n", "x".repeat(40)))
        .collect::<String>();
    std::fs::write(workspace.join("big.txt"), &big).expect("the big fixture is writable");
    std::fs::create_dir_all(harness.permissions.data_root())
        .expect("the permission data root is creatable");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["cat", "big.txt"], "cwd": workspace.to_string_lossy()}),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    let result = match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(!result.is_error, "{}", result.output);

    let turn_dir = prepared_turn_spill(&harness, tooling.turn_id);
    let entries: Vec<_> = std::fs::read_dir(&turn_dir)
        .expect("read the turn spill dir")
        .map(|entry| entry.expect("entry").path())
        .collect();
    assert_eq!(entries.len(), 1, "{entries:?}");
    let path = entries[0].to_string_lossy().into_owned();
    let contents = std::fs::read_to_string(&entries[0]).expect("read the spill");
    assert!(contents.len() > 64 * 1024, "{}", contents.len());
    assert!(contents.contains("line 1 "));
    assert!(contents.contains("line 2000 "));
    assert_eq!(visible_spill_path(&result.output), Some(path.clone()));

    let log = daemon_log_text(&harness);
    let spill_lines: Vec<_> = log
        .lines()
        .filter(|line| line.contains("shell.audit kind=OutputSpill"))
        .collect();
    assert_eq!(spill_lines.len(), 1, "{log}");
    assert!(
        spill_lines[0].contains(&format!(
            "spill_path={path} spill_bytes={} spill_failure=-",
            contents.len()
        )),
        "{}",
        spill_lines[0]
    );
    let executed = log
        .lines()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an Executed line: {log}"));
    assert!(
        executed.ends_with("spill_path=- spill_bytes=- spill_failure=-"),
        "{executed}"
    );
}

#[tokio::test]
async fn the_turn_spill_dir_is_removed_when_the_turn_tooling_drops() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    std::fs::write(workspace.join("big.txt"), "line\n".repeat(20_000))
        .expect("the big fixture is writable");
    std::fs::create_dir_all(harness.permissions.data_root())
        .expect("the permission data root is creatable");
    let tooling = harness.build().await.expect("tooling builds");
    let turn_dir = prepared_turn_spill(&harness, tooling.turn_id);
    assert!(turn_dir.is_dir(), "{}", turn_dir.display());
    std::fs::write(turn_dir.join("marker.log"), b"x").expect("write into the turn dir");
    let base = spill::spill_base(&canonical_data_root(&harness));
    drop(tooling);
    assert!(
        !turn_dir.exists(),
        "the turn dir is removed with the tooling"
    );
    assert!(base.is_dir());
    assert!(
        std::fs::read_dir(&base)
            .expect("read the spill base")
            .next()
            .is_none(),
        "the base is empty after the turn"
    );
}

// --- D group: the daemon's admission of shell.exec (spec 52.8 §3 rule 1) ---

use rsia_core::tools::policy::{OverlapAdmission, OverlapReason};
use rsia_runtime::ToolAdmission;

#[tokio::test]
async fn d02_a_safe_shell_call_is_admitted_with_allow() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["ls"], "cwd": workspace.to_string_lossy()}),
    );
    match tooling.admit(&inv, &abort) {
        ToolAdmission::Concurrent(pre) => assert_eq!(pre.overlap, OverlapAdmission::Allow),
        other => panic!("a safe shell call must take a pool slot, got {other:?}"),
    }
}

#[tokio::test]
async fn d03_a_low_write_shell_call_is_serial_not_safe() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["touch", "out.txt"], "cwd": workspace.to_string_lossy()}),
    );
    match tooling.admit(&inv, &abort) {
        ToolAdmission::Serial(pre) => assert_eq!(
            pre.overlap,
            OverlapAdmission::Barrier(OverlapReason::NotSafe)
        ),
        other => panic!("a bounded write must be a serial barrier, got {other:?}"),
    }
}

#[tokio::test]
async fn d04_wait_for_previous_is_serial_dependency() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "argv": ["ls"],
            "cwd": workspace.to_string_lossy(),
            "wait_for_previous": true
        }),
    );
    match tooling.admit(&inv, &abort) {
        ToolAdmission::Serial(pre) => assert_eq!(
            pre.overlap,
            OverlapAdmission::Barrier(OverlapReason::Dependency)
        ),
        other => panic!("a dependent call must be a serial barrier, got {other:?}"),
    }
}

#[tokio::test]
async fn d05_an_escalated_shell_call_never_takes_a_pool_slot() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({
            "argv": ["ls"],
            "cwd": workspace.to_string_lossy(),
            "escalate": {"root": workspace.to_string_lossy(), "access": "read"}
        }),
    );
    let admission = tooling.admit(&inv, &abort);
    assert!(
        !matches!(admission, ToolAdmission::Concurrent(_)),
        "an escalated call never takes a pool slot: {admission:?}"
    );
    // The host backend's sandbox promise is `Unavailable`, so the hook has no
    // plan and the fact is `FactsMissing`; the C2 order is pinned at the core
    // level by H-04 and A-03.
    if let ToolAdmission::Serial(pre) = admission {
        assert!(
            matches!(
                pre.overlap,
                OverlapAdmission::Barrier(OverlapReason::Session | OverlapReason::FactsMissing)
            ),
            "the escalated call is a barrier: {:?}",
            pre.overlap
        );
    }
}

#[tokio::test]
async fn d05b_explicit_session_parameters_never_take_a_pool_slot() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    for args in [
        json!({"argv": ["ls"], "cwd": workspace.to_string_lossy(), "yield_ms": 0}),
        json!({"argv": ["ls"], "cwd": workspace.to_string_lossy(), "pty": true}),
    ] {
        let inv = invocation(&tooling, ctx, "shell_exec", args.clone());
        let admission = tooling.admit(&inv, &abort);
        assert!(
            !matches!(admission, ToolAdmission::Concurrent(_)),
            "an explicit session call never takes a pool slot ({args}): {admission:?}"
        );
    }
}

#[tokio::test]
async fn d06_the_fs_read_whitelist_is_unaffected_by_the_overlap_default() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    std::fs::write(workspace.join("inside.txt"), "inside\n").expect("the workspace file");
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "fs_read",
        json!({"path": workspace.join("inside.txt").to_string_lossy()}),
    );
    assert!(
        matches!(tooling.admit(&inv, &abort), ToolAdmission::Concurrent(_)),
        "fs.read still takes a pool slot when it needs no approval"
    );
    let write = invocation(
        &tooling,
        ctx,
        "fs_write",
        json!({"path": workspace.join("out.txt").to_string_lossy(), "content": "x"}),
    );
    assert!(
        matches!(tooling.admit(&write, &abort), ToolAdmission::Barrier),
        "fs.write stays an exclusive barrier"
    );
}

#[tokio::test]
async fn d07_a_refused_shell_call_keeps_its_refusal() {
    let harness = Harness::shell_harness(true);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["rm", "-rf", "/"], "cwd": workspace.to_string_lossy()}),
    );
    match tooling.admit(&inv, &abort) {
        ToolAdmission::Refused(failure) => assert_eq!(
            failure.code,
            rsia_protocol::ErrorCode::CommandBlocked,
            "the shell precondition refusal is carried as it stands"
        ),
        other => panic!("a denied shell call must keep its refusal, got {other:?}"),
    }
}

// --- 343: the daemon binary inside a writable root ---

/// The canonical path of this test binary, used to place the real
/// `current_exe()` inside a writable root (spec 343).
fn canonical_exe() -> std::path::PathBuf {
    std::fs::canonicalize(std::env::current_exe().expect("current exe")).expect("canonical exe")
}

#[tokio::test]
async fn a_daemon_binary_inside_the_workspace_root_is_allowed_and_disclosed() {
    let mut harness = Harness::shell_harness(false);
    let exe = canonical_exe();
    let exe_dir = exe.parent().expect("exe parent").to_path_buf();
    harness.generation.roots = vec![WorkspaceRoot {
        path: exe_dir.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let tooling = harness.build().await.expect("tooling builds");
    let ctx = harness.fixture.build.context.as_ref();
    let abort = AbortCell::new();
    let inv = invocation(
        &tooling,
        ctx,
        "shell_exec",
        json!({"argv": ["printf", "hi"], "cwd": exe_dir.to_string_lossy()}),
    );
    let outcome = tooling.invoke(&inv, &abort).await;
    let result = match outcome {
        ToolGateOutcome::Executed(result) => result,
        other => panic!("expected Executed, got {other:?}"),
    };
    assert!(!result.is_error, "{}", result.output);
    assert!(result.output.contains("hi"), "{}", result.output);

    let log = daemon_log_text(&harness);
    let executed = log
        .lines()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an Executed line: {log}"));
    assert!(executed.contains("started=true"), "{executed}");
    assert!(
        executed.ends_with("policy_binary_allowance=1"),
        "{executed}"
    );
    let disclosure: Vec<_> = log
        .lines()
        .filter(|line| line.contains("policy.binary_in_writable_root"))
        .collect();
    assert_eq!(disclosure.len(), 1, "{log}");
    assert!(
        disclosure[0].contains(&format!(
            "policy.binary_in_writable_root binary={}",
            exe.display()
        )),
        "{}",
        disclosure[0]
    );
}

#[tokio::test]
async fn a_turn_whose_workspace_excludes_the_binary_keeps_its_audit_line_unchanged() {
    let harness = Harness::shell_harness(false);
    let workspace = harness.workspace();
    let tooling = harness.build().await.expect("tooling builds");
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
    assert!(!result.is_error, "{}", result.output);
    let log = daemon_log_text(&harness);
    let executed = log
        .lines()
        .find(|line| line.contains("shell.audit kind=Executed"))
        .unwrap_or_else(|| panic!("an Executed line: {log}"));
    assert!(!executed.contains("policy_binary_allowance"), "{executed}");
    assert!(!log.contains("policy.binary_in_writable_root"), "{log}");
}

#[tokio::test]
async fn two_turns_in_one_process_disclose_only_the_workspace_with_the_binary() {
    let mut harness = Harness::shell_harness(false);
    let workspace = harness.workspace();
    let exe_dir = canonical_exe().parent().expect("exe parent").to_path_buf();

    harness.generation.roots = vec![WorkspaceRoot {
        path: exe_dir.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    {
        let tooling = harness.build().await.expect("tooling builds");
        let ctx = harness.fixture.build.context.as_ref();
        let abort = AbortCell::new();
        let inv = invocation(
            &tooling,
            ctx,
            "shell_exec",
            json!({"argv": ["printf", "inside"], "cwd": exe_dir.to_string_lossy()}),
        );
        match tooling.invoke(&inv, &abort).await {
            ToolGateOutcome::Executed(result) => assert!(!result.is_error, "{}", result.output),
            other => panic!("expected Executed, got {other:?}"),
        }
    }

    harness.generation.roots = vec![WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    {
        let tooling = harness.build().await.expect("tooling builds");
        let ctx = harness.fixture.build.context.as_ref();
        let abort = AbortCell::new();
        let inv = invocation(
            &tooling,
            ctx,
            "shell_exec",
            json!({"argv": ["printf", "outside"], "cwd": workspace.to_string_lossy()}),
        );
        match tooling.invoke(&inv, &abort).await {
            ToolGateOutcome::Executed(result) => assert!(!result.is_error, "{}", result.output),
            other => panic!("expected Executed, got {other:?}"),
        }
    }

    let log = daemon_log_text(&harness);
    let executed: Vec<_> = log
        .lines()
        .filter(|line| line.contains("shell.audit kind=Executed"))
        .collect();
    assert_eq!(executed.len(), 2, "{log}");
    assert!(
        executed[0].ends_with("policy_binary_allowance=1"),
        "{}",
        executed[0]
    );
    assert!(
        !executed[1].contains("policy_binary_allowance"),
        "{}",
        executed[1]
    );
    assert_eq!(
        log.lines()
            .filter(|line| line.contains("policy.binary_in_writable_root"))
            .count(),
        1,
        "{log}"
    );
}
