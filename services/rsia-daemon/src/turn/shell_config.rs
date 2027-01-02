//! Shell tool construction for one turn (host or process backend).
//!
//! A local operator turn is the trusted local agent: it runs as the daemon's
//! own user and needs no sandbox, proxy, or session. A channel or remote turn
//! keeps the process sandbox and never reaches the host backend. The split is
//! made here so `tooling.rs` stays a bundle assembler rather than a second
//! policy surface.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rsia_core::config::SecurityProfile;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::sandbox::{HandleProtected, NetworkOnDenied, SandboxAuditSink, diagnose};
use rsia_core::tools::policy::ApprovalRoute;
use rsia_core::tools::shell::session::{
    HandoffParents, SessionManager, ShellSessionPolicyHook, ShellSessionPreExecution,
    ShellSessionProvider,
};
use rsia_core::tools::shell::{
    CommandExecutor, ExecutionBackend, ExecutorAudit, HostExecutor, PolicyPathSet,
    SIGTERM_GRACE_MS, SandboxCapabilities, SandboxPromise, SandboxRebinder, ShellOrigin,
    ShellPolicyHook, ShellPreExecution, ShellToolConfig, ShellToolProvider, StickyShells,
    UnavailableRebinder, WorkspaceBoundExecution,
};
use rsia_protocol::{ApprovalPolicy, SandboxMode};

use crate::sandbox_proxy::{DaemonNetworkApprover, NetworkApproverGuard, NetworkTurnFacts};

use super::sandbox_policy::{command_policy, sandbox_capabilities};
use super::sandbox_prep::{SandboxPrep, prepare_sandbox, unavailable};
use super::sandbox_rebind::DaemonSandboxRebinder;
use super::tooling::{APPROVAL_TIMEOUT_MS, ToolingDeps};
use super::tooling_hooks::DaemonSandboxAudit;

/// The inputs one turn's shell construction reads.
pub(super) struct ShellSetup<'a> {
    pub(super) deps: &'a ToolingDeps<'a>,
    pub(super) context: &'a rsia_core::context::turn_context::TurnContext,
    pub(super) roots: &'a [WorkspaceRoot],
    pub(super) cwd: &'a Path,
    pub(super) mode: SandboxMode,
    pub(super) execution: ExecutionBackend,
    pub(super) workspace_bound: Option<WorkspaceBoundExecution>,
    pub(super) policy_paths: PolicyPathSet,
    /// The writable snapshot the shell mounts, resolved once by the turn
    /// (spec 343 §3.3.2).
    pub(super) writable: EffectiveWritableRoots,
    pub(super) spill_dir: Option<PathBuf>,
    /// Whether `shell.session` is in this turn's visible tool set
    /// (spec 52.4 §3 rule 7).
    pub(super) session_visible: bool,
}

/// The shell pieces one turn keeps alive.
pub(super) struct BuiltShell {
    pub(super) provider: Arc<ShellToolProvider>,
    pub(super) hook: ShellPolicyHook,
    pub(super) precondition: ShellPreExecution,
    pub(super) workspace_bound: Option<Arc<WorkspaceBoundExecution>>,
    /// The turn's process session manager (spec 52.1 §3 rule 13).
    pub(super) sessions: Arc<SessionManager>,
    /// The turn's sticky shell slot when the operator enabled sticky reuse
    /// (spec 52.6 §2.1, D1).
    pub(super) sticky: Option<Arc<StickyShells>>,
    /// The `shell.session` provider over `sessions`.
    pub(super) session_provider: Arc<ShellSessionProvider>,
    /// The `shell.session` policy hook.
    pub(super) session_hook: ShellSessionPolicyHook,
    /// The `shell.session` precondition hook.
    pub(super) session_precondition: ShellSessionPreExecution,
    /// The turn's network approval seam; dropping it clears the proxy's.
    pub(super) network_approver: Option<NetworkApproverGuard>,
}

/// Builds the shell provider for `setup`'s backend.
pub(super) async fn build(setup: ShellSetup<'_>) -> BuiltShell {
    let ShellSetup {
        deps,
        context,
        roots,
        cwd,
        mode,
        execution,
        workspace_bound,
        policy_paths,
        writable,
        spill_dir,
        session_visible,
    } = setup;
    // The turn-level binary allowance is a property of the protected set:
    // `build_turn_tooling` adds the daemon binary when it lies inside a
    // writable root (spec 343 §3.3.2). The daemon binary is the only extra
    // protected file a turn adds today.
    let policy_binary_allowance = !policy_paths.extra_protected_files().is_empty();
    let audit = Arc::new(DaemonSandboxAudit {
        log: Arc::clone(deps.log),
        turn_id: Some(context.turn_id()),
        session_id: context.session_id(),
        run_id: None,
        policy_binary_allowance,
    });
    let sandbox_audit: Arc<dyn SandboxAuditSink> = Arc::clone(&audit) as Arc<dyn SandboxAuditSink>;
    // The route is frozen before the proxy is prepared because the approval
    // seam a pending host needs is installed together with the proxy.
    let route = super::tooling::group::approval_route(deps, context.session_id());
    let network_egress_notified = Arc::new(AtomicBool::new(false));
    let executor_audit = ExecutorAudit {
        turn_id: Some(context.turn_id()),
        session_id: context.session_id(),
        profile: SecurityProfile::parse(context.permission_preset()),
        network_egress_notified: Arc::clone(&network_egress_notified),
        proxy_denied_notified: Arc::new(AtomicBool::new(false)),
    };
    let origin = ShellOrigin::Agent;
    let home = deps
        .permissions
        .home()
        .unwrap_or_else(|| deps.permissions.data_root());
    let policy_integrity: Option<Arc<dyn rsia_core::tools::shell::PolicyIntegrity>> =
        Some(super::policy_integrity::DaemonPolicyIntegrity::shared(
            deps.permissions.data_root(),
            home,
            deps.log,
        ));
    let protected_seed = if execution == ExecutionBackend::Process {
        workspace_bound.as_ref().map(|posture| HandleProtected {
            protected_fingerprint: posture.protected.protected_fingerprint(),
            // Replaced below with the fingerprint of the snapshot the selected
            // backend actually froze; the seed only carries the posture identity.
            roots_fingerprint: String::new(),
            workspace_generation: posture.workspace_generation,
        })
    } else {
        None
    };
    let (session, executor, handle, writable) = if execution == ExecutionBackend::Host {
        let executor: Arc<dyn CommandExecutor> = Arc::new(HostExecutor::new(
            SIGTERM_GRACE_MS,
            deps.host_processes.map(Arc::clone),
        ));
        (None, executor, None, writable)
    } else {
        prepare_sandbox(SandboxPrep {
            service: deps.sandbox,
            roots,
            mode,
            writable,
            audit: sandbox_audit,
            log: Arc::clone(deps.log),
            context: executor_audit.clone(),
            registry: deps.sandbox_proxy,
            approval_root: deps.approval_root,
            deployment: deps.deployment,
            protected: protected_seed,
        })
        .await
    };
    let protected = workspace_bound.as_ref().map(|posture| HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint.clone(),
        workspace_generation: posture.workspace_generation,
    });
    // A proxy turn that asks on a denied host keeps one approver for the whole
    // turn; the guard clears it when this tooling is dropped, so a later turn
    // never sees a stale one (spec 45.5 §3.4).
    // `never` means "do not ask": installing an approver would turn a network
    // denial into a prompt the profile forbids. An `Unavailable` route has no
    // one who can answer at turn start, so installing one would only mint a
    // request nobody can serve (spec 240.2 §3.1).
    let network_approver = match (
        deps.sandbox
            .config()
            .policy
            .as_ref()
            .map(|policy| policy.on_denied),
        handle.as_ref(),
    ) {
        (Some(NetworkOnDenied::Ask), Some(handle))
            if context.approval_policy() != ApprovalPolicy::Never
                && route != ApprovalRoute::Unavailable =>
        {
            Some(handle.install_approver(Arc::new(DaemonNetworkApprover::new(
                Arc::clone(deps.approvals.broker()),
                Arc::clone(&deps.clock),
                Arc::clone(deps.log),
                Arc::clone(deps.writer),
                Arc::clone(&deps.meter),
                NetworkTurnFacts {
                    session_id: context.session_id(),
                    root_session: deps.approval_root,
                    agent_id: context.agent_id(),
                    turn_id: context.turn_id(),
                    route: route.clone(),
                    approval_timeout_ms: if deps.approval_timeout_ms == 0 {
                        APPROVAL_TIMEOUT_MS
                    } else {
                        deps.approval_timeout_ms
                    },
                    wall_limit_ms: context.budget_limits().wall_time_ms,
                },
            ))))
        }
        _ => None,
    };
    let proxy: Option<Arc<dyn rsia_core::sandbox::proxy::SessionProxy>> = handle
        .as_ref()
        .map(|handle| Arc::clone(handle) as Arc<dyn rsia_core::sandbox::proxy::SessionProxy>);

    let report = session.as_ref().map(|session| session.report.as_ref());
    let capabilities = if execution == ExecutionBackend::Host {
        SandboxCapabilities::host()
    } else {
        sandbox_capabilities(mode, report)
    };
    let promise = capabilities.summary();
    // `writable` is the snapshot the selected backend actually froze, so the
    // command policy and the protected handle read the same fingerprint.
    // A promise of `Unavailable` must mean execution fails closed. A
    // non-default `require_full_for` can permit a partial backend, so replace
    // that executor here instead of letting it run behind a silent hook.
    let executor = match (promise == SandboxPromise::Unavailable, session.as_ref()) {
        (true, Some(session)) => unavailable(
            Arc::clone(deps.log),
            context.session_id(),
            Some(context.turn_id()),
            diagnose(Some(session.report.as_ref()), deps.sandbox.config(), mode),
        ),
        _ => executor,
    };
    let session = if promise == SandboxPromise::Unavailable {
        None
    } else {
        session
    };
    let rebind: Arc<dyn SandboxRebinder> = if execution == ExecutionBackend::Host {
        Arc::new(UnavailableRebinder)
    } else {
        Arc::new(DaemonSandboxRebinder {
            service: Arc::clone(deps.sandbox),
            session,
            mode,
            audit: Arc::clone(&audit),
            context: executor_audit,
            log: Arc::clone(deps.log),
            proxy,
            protected,
        })
    };
    // One view of the daemon-held registry per turn (spec 52.1 D2; spec 52.7
    // §3 rule 10): resident sessions outlive this view.
    let redaction = super::shell_sessions::session_redaction_policy();
    let sessions = deps.shell_sessions.scope(context.session_id());
    // One sticky shell slot per turn when the operator enabled sticky reuse
    // (spec 52.6 §2.1, D1). The switch is operator-scoped: the local-operator
    // and `shell.session` visibility conditions do not apply to it.
    let sticky = deps
        .deployment
        .sticky_shell()
        .then(|| Arc::new(StickyShells::new(deps.host_processes.map(Arc::clone))));
    let workspace_bound = workspace_bound.filter(|_| {
        execution == ExecutionBackend::Process
            && mode == SandboxMode::WorkspaceWrite
            && capabilities.files
            && promise != SandboxPromise::Unavailable
            && writable.private_temp.is_some()
    });
    // The default foreground budget only applies to a local operator turn
    // whose `shell.session` the model can see and whose operator left it on
    // (spec 52.4 §3 rules 6 and 7). This builder always gives the turn a
    // session manager, so the manager condition holds here.
    let foreground_budget_ms = if context.local_operator() && session_visible {
        deps.deployment.foreground_budget()
    } else {
        None
    };
    let policy = command_policy(
        roots,
        mode,
        capabilities,
        deps.permissions.defaults().workspace_write,
        execution,
        origin,
        policy_paths,
        writable,
        workspace_bound,
    );
    let current_policy = Arc::new(policy.clone());
    let config = ShellToolConfig {
        session_policy: Some(Arc::clone(&current_policy)),
        sessions: Some(Arc::clone(&sessions)),
        foreground_budget_ms,
        policy,
        cwd: cwd.to_path_buf(),
        executor,
        audit,
        redaction,
        roots: roots.to_vec(),
        rebind,
        git_author: super::tooling::git::agent_git_author(deps.deployment, context.agent_id()),
        client_env: deps.client_env.clone(),
        origin,
        remember_git_session: deps.deployment.remember_git_session(),
        execution,
        policy_integrity,
        spill_dir,
        sticky: sticky.clone(),
    };
    let session_provider = Arc::new(
        ShellSessionProvider::new(Arc::clone(&sessions))
            .with_policy(current_policy)
            .with_parents(Arc::new(DaemonHandoffParents {
                index: Arc::clone(deps.index),
            }))
            .with_audit(Arc::clone(&config.audit), config.origin, config.execution),
    );
    BuiltShell {
        hook: ShellPolicyHook::from_config(&config),
        precondition: ShellPreExecution::from_config(&config),
        workspace_bound: config.policy.workspace_bound.clone(),
        provider: Arc::new(ShellToolProvider::new(config)),
        session_provider,
        session_hook: ShellSessionPolicyHook::with_sessions(Arc::clone(&sessions)),
        session_precondition: ShellSessionPreExecution::with_sessions(Arc::clone(&sessions)),
        sessions,
        sticky,
        network_approver,
    }
}

/// The parent Session lookup the daemon's `shell.session handoff` uses (spec
/// 52.9 §3 rule 2).
///
/// It reads the `sessions` row, so a caller counts as a registered subagent
/// only when the row says `origin = 'subagent'` with a `parent_session_id`
/// and the parent row is still active.
struct DaemonHandoffParents {
    index: Arc<rsia_storage::SqliteIndex>,
}

impl HandoffParents for DaemonHandoffParents {
    fn handoff_parent(&self, caller: rsia_protocol::SessionId) -> Option<rsia_protocol::SessionId> {
        match self.index.handoff_parent(caller) {
            Ok(parent) => parent,
            Err(error) => {
                // A lookup failure refuses the handoff; it never guesses a
                // parent.
                tracing::warn!(%error, "session handoff parent lookup failed");
                None
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::sync::Arc;

    use super::{ShellSetup, build};
    use crate::approval::ApprovalHub;
    use crate::goal::GoalStore;
    use crate::log::DaemonLog;
    use crate::mcp::McpHost;
    use crate::memory::MemoryStore;
    use crate::permissions::PermissionService;
    use crate::sandbox_proxy::SandboxProxyRegistry;
    use crate::session_events::SessionEventWriter;
    use crate::todo::TodoWriteStore;
    use crate::turn::tooling::ToolingDeps;
    use rsia_core::config::{DeploymentConfig, PromptUpdate, ReasoningFormat};
    use rsia_core::context::budget::ContextBudget;
    use rsia_core::context::model_limits::{
        CatalogStatus, ModelCalibration, ModelCalibrationCell, ModelLimits,
    };
    use rsia_core::context::prefix::PrefixTracker;
    use rsia_core::context::turn_context::{
        ProviderConfigDigest, RuntimeFacts, TurnContext, TurnContextInput, build_turn_context,
    };
    use rsia_core::domain::{SessionBinding, WorkspaceRoot};
    use rsia_core::permissions::EffectiveRoots;
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_core::sandbox::{
        NoopAudit, Platform, PlatformInfo, SandboxBackend, SandboxConfig, SandboxPaths,
        SandboxService,
    };
    use rsia_core::tools::policy::{ApprovalNotice, ApprovalRouter, ApprovalSender};
    use rsia_core::tools::shell::{
        ExecutionBackend, PolicyPathSet, RULESET_CURRENT, ShellOrigin, ShellRequest, audit,
    };
    use rsia_core::turn::Meter;
    use rsia_extension::{
        CallCtx, CancelToken, InstructionSnapshot, Limits, MemorySnapshot, SkillSnapshot, ToolCall,
        ToolId,
    };
    use rsia_protocol::{
        AgentId, ApprovalPolicy, BlobRef, Budget, PresetId, PromptMode, PromptRole, RootMode,
        SandboxMode, SessionId, Timestamp, ToolCallId, TurnContextId, TurnId, WorkspaceId,
        WorkspaceTrust,
    };

    struct NoopSender;

    impl ApprovalSender for NoopSender {
        fn send_requested(
            &self,
            _notice: ApprovalNotice,
            _route: &rsia_core::tools::policy::ApprovalRoute,
            _payload: &rsia_protocol::methods::approval::ApprovalRequestedPayload,
        ) -> Result<(), rsia_core::tools::policy::RouteError> {
            Ok(())
        }

        fn send_decided(
            &self,
            _notice: ApprovalNotice,
            _route: &rsia_core::tools::policy::ApprovalRoute,
            _payload: &rsia_protocol::methods::approval::ApprovalDecidedPayload,
        ) {
        }
    }

    struct TestClock;

    impl rsia_core::turn::Clock for TestClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1_793_232_000_000)
        }
    }

    fn context_with(cwd: &str, local_operator: bool) -> Arc<TurnContext> {
        let digest =
            BlobRef::parse("0000000000000000000000000000000000000000000000000000000000000000")
                .expect("digest");
        let input = TurnContextInput {
            id: TurnContextId::new(),
            session_id: SessionId::new(),
            turn_id: TurnId::new(),
            session: SessionBinding {
                agent_id: AgentId::parse("agent-a").expect("agent"),
                workspace_id: WorkspaceId::parse("workspace-a").expect("workspace"),
                workspace_generation: 0,
                preset_id: PresetId::new(),
                preset_generation: 0,
                preset_prompt_hash: digest.clone(),
                security_profile: None,
            },
            cwd: cwd.to_owned(),
            provider: "openai".into(),
            model: "gpt-test".into(),
            reasoning_effort: None,
            model_limits: ModelLimits::from_config(128_000, 4_096),
            effective_capabilities: rsia_core::config::EffectiveCapabilities::default(),
            model_calibration: Arc::new(
                ModelCalibrationCell::detached(ModelCalibration::default()),
            ),
            catalog_status: CatalogStatus::NotConfigured,
            prefix_tracker: Arc::new(PrefixTracker::detached()),
            prefix_route: "test|model".into(),
            wire_format: ReasoningFormat::OpenRouter,
            sandbox_mode: SandboxMode::WorkspaceWrite,
            workspace_trust: WorkspaceTrust::Untrusted,
            local_operator,
            sandbox_facts: None,
            approval_policy: ApprovalPolicy::Ask,
            permission_preset: "workspace_write".into(),
            config_generation: 1,
            prompt_update: PromptUpdate::InPlace,
            prompt_mode: PromptMode::Composed,
            prompt_role: PromptRole::Parent,
            tools: Vec::new(),
            provider_config_digest: ProviderConfigDigest {
                compat: digest.clone(),
                reasoning: digest.clone(),
                timeouts: digest.clone(),
                retry: digest,
            },
            instructions: Arc::new(InstructionSnapshot::default()),
            skills: Arc::new(SkillSnapshot::default()),
            memory: Arc::new(MemorySnapshot::default()),
            user: None,
            memory_scope: None,
            group_backlog: Vec::new(),
            group_paths: None,
            group_scope: None,
            runtime: RuntimeFacts::capture().expect("runtime"),
            context_budget: ContextBudget::default(),
            budget_limits: Budget::default(),
            plan_mode: false,
            route: None,
            created_at: Timestamp::from_millis(0),
        };
        build_turn_context(input).expect("context builds").context
    }

    /// Everything the `shell_config::build` tests read back.
    struct Harness {
        shell: super::BuiltShell,
        ctx: Arc<TurnContext>,
        ws: std::path::PathBuf,
        data_root: std::path::PathBuf,
        log: Arc<DaemonLog>,
        permissions: Arc<PermissionService>,
        roots: Vec<WorkspaceRoot>,
    }

    /// Builds one turn's shell pieces over a temporary workspace with the
    /// process backend.
    async fn harness(temp: &tempfile::TempDir) -> Harness {
        harness_with(temp, ExecutionBackend::Process).await
    }

    /// Builds one turn's shell pieces over a temporary workspace.
    async fn harness_with(temp: &tempfile::TempDir, execution: ExecutionBackend) -> Harness {
        harness_options(temp, execution, "schema = \"1\"", true, false).await
    }

    /// Builds one turn's shell pieces with the given deployment document,
    /// `shell.session` visibility, and turn source (spec 52.4 §3 rule 7).
    async fn harness_options(
        temp: &tempfile::TempDir,
        execution: ExecutionBackend,
        deployment_toml: &str,
        session_visible: bool,
        local_operator: bool,
    ) -> Harness {
        harness_with_protected(
            temp,
            execution,
            deployment_toml,
            session_visible,
            local_operator,
            None,
        )
        .await
    }

    /// [`harness_options`] with an optional extra protected file on the turn's
    /// policy path set (spec 343 §3.3.2).
    async fn harness_with_protected(
        temp: &tempfile::TempDir,
        execution: ExecutionBackend,
        deployment_toml: &str,
        session_visible: bool,
        local_operator: bool,
        extra_protected: Option<PathBuf>,
    ) -> Harness {
        let ws = temp.path().join("ws");
        std::fs::create_dir_all(&ws).expect("ws");
        let data_root = temp.path().join("data");
        std::fs::create_dir_all(&data_root).expect("data");
        // A real data root always carries its deployment document; the policy
        // store integrity check fails closed without it (spec 315.4 §3.1).
        std::fs::write(data_root.join("config.toml"), deployment_toml).expect("config.toml");
        let config = SandboxConfig::default();
        let service = Arc::new(SandboxService::for_test(
            config.clone(),
            SandboxPaths {
                data_root: data_root.clone(),
                socket: temp.path().join("s.sock"),
            },
            PlatformInfo {
                platform: Platform::Linux,
                kernel: None,
                os: "linux".into(),
                container: None,
            },
        ));
        let roots = vec![WorkspaceRoot {
            path: ws.clone(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let ctx = context_with(ws.to_str().expect("utf8"), local_operator);
        let log = Arc::new(DaemonLog::open(&temp.path().join("logs")).expect("log"));
        let index = Arc::new(rsia_storage::SqliteIndex::open_in_memory().expect("index"));
        let events = Arc::new(rsia_storage::JsonlEventStore::open(
            temp.path().join("sessions"),
        ));
        let writer = Arc::new(SessionEventWriter::with_announcer(
            Arc::clone(&events) as Arc<dyn rsia_core::EventStore>,
            Arc::new(TestClock),
            None,
        ));
        let todo = Arc::new(TodoWriteStore::new(
            Arc::clone(&events) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&writer),
        ));
        let goal = Arc::new(GoalStore::new(
            Arc::clone(&events) as Arc<dyn rsia_core::EventStore>,
            Arc::clone(&writer),
            Arc::new(TestClock),
            None,
        ));
        let memory = Arc::new(MemoryStore::new(temp.path().join("workspaces")));
        let deployment: DeploymentConfig = toml::from_str(deployment_toml).expect("deployment");
        let leases = Arc::new(crate::workspace_lease::WorkspaceLeases::new(
            Arc::clone(&index),
            Arc::new(TestClock),
        ));
        let approvals = Arc::new(ApprovalHub::new(
            Arc::new(ApprovalRouter::new()),
            Arc::new(NoopSender) as Arc<dyn ApprovalSender>,
        ));
        let meter: Arc<dyn Meter> = Arc::new(rsia_core::turn::TurnMeter::default());
        let mcp = McpHost::inactive(Arc::clone(&log));
        let permissions = Arc::new(PermissionService::for_test(
            data_root.clone(),
            data_root.join("workspaces"),
        ));
        let proxy = Arc::new(SandboxProxyRegistry::new(
            Arc::new(NoopAudit),
            Arc::clone(&permissions),
        ));
        let capabilities: Vec<rsia_core::Capability> = Vec::new();
        let excluded: Vec<rsia_extension::ToolId> = Vec::new();
        let excluded_prefixes: Vec<String> = Vec::new();
        let mcp_specs: Vec<rsia_extension::tool::ToolSpec> = Vec::new();
        let add_dirs: Vec<rsia_core::permissions::OneShotRoot> = Vec::new();
        let write_locks = Arc::new(rsia_core::tools::fs::WriteLocks::default());
        let shell_sessions = Arc::new(crate::turn::DaemonShellSessions::detached());
        let deps = ToolingDeps {
            index: &index,
            writer: &writer,
            todo_store: &todo,
            goal_store: &goal,
            goal_turn: rsia_core::tools::goal::GoalToolFacts::default(),
            memory: &memory,
            sandbox: &service,
            sandbox_proxy: &proxy,
            deployment: &deployment,
            leases: &leases,
            lease_holder: ctx.session_id(),
            approval_root: ctx.session_id(),
            host_processes: None,
            shell_sessions: &shell_sessions,
            approval_anchor: None,
            parent_tool_policy_hash: ctx.tool_policy_hash().clone(),
            write_locks: &write_locks,
            allowed_tool_ids: None,
            cron_origin: false,
            excluded_tool_ids: &excluded,
            excluded_tool_prefixes: &excluded_prefixes,
            approvals: &approvals,
            meter,
            clock: Arc::new(TestClock),
            log: &log,
            capabilities: &capabilities[..],
            task: None,
            mcp: &mcp,
            cron: None,
            mcp_specs: &mcp_specs,
            add_dirs: &add_dirs,
            permissions: &permissions,
            approval_denied: None,
            approval_timeout_ms: 0,
            group_scope: None,
            group_audit: None,
            approval_key: None,
            client_env: None,
        };
        let policy_paths = PolicyPathSet::from_environment(&data_root, &data_root);
        let policy_paths = match extra_protected {
            Some(path) => policy_paths.with_extra_protected_file(path),
            None => policy_paths,
        };
        let shell = build(ShellSetup {
            deps: &deps,
            context: &ctx,
            roots: &roots,
            cwd: &ws,
            mode: SandboxMode::WorkspaceWrite,
            execution,
            workspace_bound: None,
            policy_paths,
            writable: EffectiveWritableRoots::resolve(
                &roots,
                SandboxMode::WorkspaceWrite,
                &[],
                &[],
                None,
            ),
            spill_dir: None,
            session_visible,
        })
        .await;
        Harness {
            shell,
            ctx,
            ws,
            data_root,
            log,
            permissions,
            roots,
        }
    }

    #[tokio::test]
    async fn turn_setup_uses_the_same_snapshot_for_policy_and_initial_executor() {
        let temp = tempfile::tempdir().expect("tempdir");
        let Harness {
            shell,
            ctx,
            ws,
            data_root,
            log,
            permissions,
            roots,
        } = harness(&temp).await;
        // The policy and the initial executor must read the snapshot the
        // selected backend actually froze, including its private temp.
        let baseline =
            EffectiveWritableRoots::resolve(&roots, SandboxMode::WorkspaceWrite, &[], &[], None);
        let expected = baseline
            .clone()
            .for_backend(SandboxBackend::Bubblewrap, &data_root);
        assert_ne!(expected.fingerprint, baseline.fingerprint);
        assert!(expected.private_temp.is_some());

        // Observe the frozen policy through a real shell invocation's emitted
        // audit fingerprint, without any production test accessor. `touch` is a
        // harmless LowWrite command that runs the writable-roots path.
        let call_id = ToolCallId::new();
        let call = ToolCall::new(
            call_id,
            ToolId::new("shell.exec").expect("tool id"),
            serde_json::json!({ "argv": ["touch", "ok.txt"] }),
        );
        let limits = Limits::new(5_000, 64 * 1024);
        let cancel = CancelToken::new();
        let call_ctx = CallCtx::new(Some(ctx.turn_id()), Some(call_id), &limits, &cancel);
        let effective_roots = EffectiveRoots::default();
        let _ = shell
            .provider
            .invoke_with_roots(call, &call_ctx, &effective_roots)
            .await;
        log.flush();
        let log_text = std::fs::read_to_string(log.path()).expect("read daemon log");
        let emitted_fp = log_text
            .lines()
            .find(|line| line.contains("shell.audit "))
            .and_then(|line| {
                line.split_whitespace()
                    .find_map(|part| part.strip_prefix("fingerprint="))
            })
            .expect("shell.audit fingerprint in daemon log");

        let expected_policy = crate::turn::sandbox_policy::command_policy(
            &roots,
            SandboxMode::WorkspaceWrite,
            rsia_core::tools::shell::SandboxCapabilities::unavailable(),
            permissions.defaults().workspace_write,
            ExecutionBackend::Process,
            ShellOrigin::Agent,
            PolicyPathSet::from_environment(&data_root, &data_root),
            expected.clone(),
            None,
        );
        let request = ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["touch".to_owned(), "ok.txt".to_owned()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        };
        let call_fp = audit::fingerprint(
            &request,
            &ws,
            RULESET_CURRENT,
            &expected_policy
                .for_call(Some(&call_id))
                .writable_fingerprint(),
        );
        assert_eq!(emitted_fp, call_fp);
        assert_eq!(expected_policy.writable.fingerprint, expected.fingerprint);
        assert_eq!(expected_policy.writable.private_temp, expected.private_temp);
        let _ = shell.hook;
    }

    /// Runs one harmless `shell.exec` in `harness` and returns its `Executed`
    /// audit line.
    async fn executed_audit_line(harness: &Harness) -> String {
        let call_id = ToolCallId::new();
        let call = ToolCall::new(
            call_id,
            ToolId::new("shell.exec").expect("tool id"),
            serde_json::json!({ "argv": ["touch", "ok.txt"] }),
        );
        let limits = Limits::new(5_000, 64 * 1024);
        let cancel = CancelToken::new();
        let call_ctx = CallCtx::new(Some(harness.ctx.turn_id()), Some(call_id), &limits, &cancel);
        let effective_roots = EffectiveRoots::default();
        let _ = harness
            .shell
            .provider
            .invoke_with_roots(call, &call_ctx, &effective_roots)
            .await;
        harness.log.flush();
        let log_text = std::fs::read_to_string(harness.log.path()).expect("read daemon log");
        log_text
            .lines()
            .find(|line| line.contains("shell.audit kind=Executed"))
            .unwrap_or_else(|| panic!("an executed audit line: {log_text}"))
            .to_owned()
    }

    #[tokio::test]
    async fn the_turn_audit_reports_the_binary_allowance_when_the_protected_set_carries_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let extra = temp.path().join("extra-binary");
        std::fs::write(&extra, b"binary").expect("extra binary");
        let canonical = std::fs::canonicalize(&extra).expect("canonical extra binary");
        let harness = harness_with_protected(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"",
            true,
            false,
            Some(canonical),
        )
        .await;
        let executed = executed_audit_line(&harness).await;
        assert!(
            executed.ends_with("spill_failure=- policy_binary_allowance=1"),
            "{executed}"
        );

        let plain = tempfile::tempdir().expect("tempdir");
        let harness = harness_with(&plain, ExecutionBackend::Host).await;
        let executed = executed_audit_line(&harness).await;
        assert!(!executed.contains("policy_binary_allowance"), "{executed}");
    }

    #[tokio::test]
    async fn shell_config_build_creates_one_manager_and_shares_it() {
        let temp = tempfile::tempdir().expect("tempdir");
        let Harness { shell, ctx, .. } = harness_with(&temp, ExecutionBackend::Host).await;
        // The manager reads the operator's `[shell]` limits: an absent table
        // is the default ceiling of 8.
        let (summaries, active, limit) = shell.sessions.list();
        assert!(summaries.is_empty());
        assert_eq!(active, 0);
        assert_eq!(limit, 8);

        // `shell.exec` hands a command off and `shell.session` lists it: both
        // read the one manager the turn built.
        let call_id = ToolCallId::new();
        let call = ToolCall::new(
            call_id,
            ToolId::new("shell.exec").expect("tool id"),
            serde_json::json!({ "command": "sleep 5", "yield_ms": 0 }),
        );
        let limits = Limits::new(5_000, 64 * 1024);
        let cancel = CancelToken::new();
        let call_ctx = CallCtx::new(Some(ctx.turn_id()), Some(call_id), &limits, &cancel);
        let effective_roots = EffectiveRoots::default();
        let handed_off = shell
            .provider
            .invoke_with_roots(call, &call_ctx, &effective_roots)
            .await
            .expect("the handoff returns");
        assert!(!handed_off.is_error, "{}", handed_off.output);
        assert_eq!(shell.sessions.list().1, 1);

        let list_call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.session").expect("tool id"),
            serde_json::json!({ "action": "list" }),
        );
        let listed = shell
            .session_provider
            .run(list_call, &call_ctx)
            .await
            .expect("list returns");
        assert!(
            listed.output.contains("Sessions: 1/8 active"),
            "{}",
            listed.output
        );

        // `shell.session read` passes the posture guard, so the provider
        // holds this turn's command policy (spec 52.14 §3 rule 1).
        let session_id = shell.sessions.list().0[0].id.clone();
        let read_call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell.session").expect("tool id"),
            serde_json::json!({ "action": "read", "session_id": session_id }),
        );
        let read = shell
            .session_provider
            .run(read_call, &call_ctx)
            .await
            .expect("read returns");
        assert!(!read.is_error, "{}", read.output);
        assert!(
            read.output.contains(&session_id),
            "the read is a session text: {}",
            read.output
        );
        shell
            .sessions
            .shutdown_all(rsia_core::tools::shell::TerminationReason::Killed)
            .await;
        assert_eq!(shell.sessions.list().1, 0, "the turn end leaves nothing");
    }

    #[tokio::test]
    async fn the_foreground_budget_needs_a_local_turn_and_a_visible_session_tool() {
        let temp = tempfile::tempdir().expect("tempdir");
        let local =
            harness_options(&temp, ExecutionBackend::Host, "schema = \"1\"", true, true).await;
        assert_eq!(local.shell.provider.foreground_budget_ms(), Some(15_000));

        let temp = tempfile::tempdir().expect("tempdir");
        let custom = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nforeground_budget_ms = 2500",
            true,
            true,
        )
        .await;
        assert_eq!(custom.shell.provider.foreground_budget_ms(), Some(2_500));

        let temp = tempfile::tempdir().expect("tempdir");
        let off = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nforeground_budget_ms = 0",
            true,
            true,
        )
        .await;
        assert_eq!(off.shell.provider.foreground_budget_ms(), None);

        let temp = tempfile::tempdir().expect("tempdir");
        let hidden =
            harness_options(&temp, ExecutionBackend::Host, "schema = \"1\"", false, true).await;
        assert_eq!(hidden.shell.provider.foreground_budget_ms(), None);

        let temp = tempfile::tempdir().expect("tempdir");
        let remote =
            harness_options(&temp, ExecutionBackend::Host, "schema = \"1\"", true, false).await;
        assert_eq!(remote.shell.provider.foreground_budget_ms(), None);
    }

    #[test]
    fn the_parent_lookup_requires_a_subagent_row_and_an_active_parent() {
        use rsia_core::tools::shell::session::HandoffParents;

        let index = Arc::new(rsia_storage::SqliteIndex::open_in_memory().expect("index"));
        let parent = SessionId::new();
        let child = SessionId::new();
        let archived = SessionId::new();
        let archived_child = SessionId::new();
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO sessions (id, status, origin, parent_session_id) \
                 VALUES (?1, 'active', 'registry', NULL)",
                rusqlite::params![parent.to_string()],
            )
            .expect("parent row");
            conn.execute(
                "INSERT INTO sessions (id, status, origin, parent_session_id) \
                 VALUES (?1, 'archived', 'registry', NULL)",
                rusqlite::params![archived.to_string()],
            )
            .expect("archived row");
            conn.execute(
                "INSERT INTO sessions (id, status, origin, parent_session_id) \
                 VALUES (?1, 'active', 'subagent', ?2)",
                rusqlite::params![child.to_string(), parent.to_string()],
            )
            .expect("child row");
            conn.execute(
                "INSERT INTO sessions (id, status, origin, parent_session_id) \
                 VALUES (?1, 'active', 'subagent', ?2)",
                rusqlite::params![archived_child.to_string(), archived.to_string()],
            )
            .expect("archived child row");
        });
        let lookup = super::DaemonHandoffParents {
            index: Arc::clone(&index),
        };
        assert_eq!(lookup.handoff_parent(child), Some(parent));
        assert_eq!(lookup.handoff_parent(parent), None);
        assert_eq!(lookup.handoff_parent(archived), None);
        assert_eq!(lookup.handoff_parent(archived_child), None);
        assert_eq!(lookup.handoff_parent(SessionId::new()), None);
    }

    #[tokio::test]
    async fn the_sticky_switch_is_operator_scoped_and_defaults_off() {
        let temp = tempfile::tempdir().expect("tempdir");
        let off =
            harness_options(&temp, ExecutionBackend::Host, "schema = \"1\"", true, true).await;
        assert!(off.shell.sticky.is_none(), "an absent field is off");

        let temp = tempfile::tempdir().expect("tempdir");
        let on = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nsticky_shell = true",
            true,
            true,
        )
        .await;
        assert!(on.shell.sticky.is_some(), "an explicit true turns it on");

        let temp = tempfile::tempdir().expect("tempdir");
        let disabled = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nsticky_shell = false",
            true,
            true,
        )
        .await;
        assert!(
            disabled.shell.sticky.is_none(),
            "an explicit false turns it off"
        );

        let temp = tempfile::tempdir().expect("tempdir");
        let hidden = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nsticky_shell = true",
            false,
            true,
        )
        .await;
        assert!(
            hidden.shell.sticky.is_some(),
            "the switch does not depend on the shell.session tool being visible"
        );

        let temp = tempfile::tempdir().expect("tempdir");
        let remote = harness_options(
            &temp,
            ExecutionBackend::Host,
            "schema = \"1\"\n[shell]\nsticky_shell = true",
            true,
            false,
        )
        .await;
        assert!(
            remote.shell.sticky.is_some(),
            "the switch does not depend on the turn being local"
        );
    }
}
