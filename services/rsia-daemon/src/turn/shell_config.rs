//! Shell tool construction for one turn (host or process backend).
//!
//! A local operator turn is the trusted local agent: it runs as the daemon's
//! own user and needs no sandbox, proxy, or session. A channel or remote turn
//! keeps the process sandbox and never reaches the host backend. The split is
//! made here so `tooling.rs` stays a bundle assembler rather than a second
//! policy surface.

use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rsia_core::config::SecurityProfile;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::writable::{EffectiveWritableRoots, PrivateTempRoot};
use rsia_core::sandbox::{
    HandleProtected, NetworkOnDenied, SandboxAuditSink, SandboxBackend, diagnose,
};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::ApprovalRoute;
use rsia_core::tools::shell::{
    CommandExecutor, ExecutionBackend, ExecutorAudit, HostExecutor, PolicyPathSet,
    SIGTERM_GRACE_MS, SandboxCapabilities, SandboxPromise, SandboxRebinder, ShellOrigin,
    ShellPolicyHook, ShellPreExecution, ShellToolConfig, ShellToolProvider, UnavailableRebinder,
    WorkspaceBoundExecution,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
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
}

/// The shell pieces one turn keeps alive.
pub(super) struct BuiltShell {
    pub(super) provider: Arc<ShellToolProvider>,
    pub(super) hook: ShellPolicyHook,
    pub(super) precondition: ShellPreExecution,
    pub(super) workspace_bound: Option<Arc<WorkspaceBoundExecution>>,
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
    } = setup;
    let audit = Arc::new(DaemonSandboxAudit {
        log: Arc::clone(deps.log),
        turn_id: Some(context.turn_id()),
        session_id: context.session_id(),
        run_id: None,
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
    let policy_integrity: Option<Arc<dyn rsia_core::tools::shell::PolicyIntegrity>> = Some(
        super::policy_integrity::DaemonPolicyIntegrity::shared(deps.permissions.data_root(), home),
    );
    let protected = if execution == ExecutionBackend::Process {
        workspace_bound.as_ref().map(|posture| {
            let bwrap_private_temp =
                PrivateTempRoot::for_backend(SandboxBackend::Bubblewrap, deps.sandbox.data_root());
            let writable = EffectiveWritableRoots::resolve(
                roots,
                mode,
                &deps.sandbox.config().extra_write_paths,
                &[],
                bwrap_private_temp,
            );
            HandleProtected {
                protected_fingerprint: posture.protected.protected_fingerprint(),
                roots_fingerprint: writable.fingerprint,
                workspace_generation: posture.workspace_generation,
            }
        })
    } else {
        None
    };
    let (session, executor, handle) = if execution == ExecutionBackend::Host {
        let executor: Arc<dyn CommandExecutor> = Arc::new(HostExecutor::new(
            SIGTERM_GRACE_MS,
            deps.host_processes.map(Arc::clone),
        ));
        (None, executor, None)
    } else {
        prepare_sandbox(SandboxPrep {
            service: deps.sandbox,
            roots,
            mode,
            audit: sandbox_audit,
            log: Arc::clone(deps.log),
            context: executor_audit.clone(),
            registry: deps.sandbox_proxy,
            deployment: deps.deployment,
            protected: protected.clone(),
        })
        .await
    };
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
    let private_temp =
        if execution == ExecutionBackend::Process && mode == SandboxMode::WorkspaceWrite {
            report.and_then(|report| {
                PrivateTempRoot::for_backend(report.selected, deps.sandbox.data_root())
            })
        } else {
            None
        };
    let writable = EffectiveWritableRoots::resolve(
        roots,
        mode,
        &deps.sandbox.config().extra_write_paths,
        &[],
        private_temp,
    );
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
    let workspace_bound = workspace_bound.filter(|_| {
        execution == ExecutionBackend::Process
            && mode == SandboxMode::WorkspaceWrite
            && capabilities.files
            && promise != SandboxPromise::Unavailable
            && writable.private_temp.is_some()
    });
    let config = ShellToolConfig {
        policy: command_policy(
            roots,
            mode,
            capabilities,
            deps.permissions.defaults().workspace_write,
            execution,
            origin,
            policy_paths,
            writable,
            workspace_bound,
        ),
        cwd: cwd.to_path_buf(),
        executor,
        audit,
        redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        roots: roots.to_vec(),
        rebind,
        git_author: super::tooling::git::agent_git_author(deps.deployment, context.agent_id()),
        client_env: deps.client_env.clone(),
        origin,
        execution,
        policy_integrity,
    };
    BuiltShell {
        hook: ShellPolicyHook::from_config(&config),
        precondition: ShellPreExecution::from_config(&config),
        workspace_bound: config.policy.workspace_bound.clone(),
        provider: Arc::new(ShellToolProvider::new(config)),
        network_approver,
    }
}
