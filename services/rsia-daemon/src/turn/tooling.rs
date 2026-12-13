//! The per-turn tooling bundle (spec 44.1 §3.2).
//!
//! Construction freezes the seven builtin specs for one turn, builds the fs and
//! shell providers over the pinned workspace roots, prepares the sandbox once,
//! and assembles the policy gate. The turn keeps the registration alive, so a
//! concurrent registry change cannot alter what this turn resolves.
//!
//! A model tool call then runs `resolve` -> `validate` -> [`TurnTooling::invoke`],
//! which hands it to the policy gate with the turn's dispatch budget.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use rsia_core::config::DeploymentConfig;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::permissions::OneShotRoot;
use rsia_core::sandbox::proxy::SessionProxy;
use rsia_core::sandbox::{NetworkOnDenied, SandboxAuditSink, SandboxService};
use rsia_core::tools::fs::{
    FsRoots, FsToolConfig, FsToolProvider, WriteLocks, write::FsWritePolicyHook,
};
use rsia_core::tools::output::default_policy;
use rsia_core::tools::policy::ApprovalDenyReason;
use rsia_core::tools::policy::GroupToolScope;
use rsia_core::tools::policy::{
    ApprovalRoute, DEFAULT_APPROVAL_TIMEOUT_MS, GateDeps, PathDenySet, RootsGuard, ToolGate,
    ToolGateOutcome, ToolInvocation, ToolPolicy, WorkspaceRoots,
};
use rsia_core::tools::shell::{
    ExecutorAudit, SandboxPromise, ShellPolicyHook, ShellPreExecution, ShellToolConfig,
    ShellToolProvider,
};
use rsia_core::tools::task::TASK_DELEGATE_ID;
use rsia_core::tools::{
    BuiltinToolProvider, META_DESCRIBE_ID, META_DESCRIBE_NAME, META_SEARCH_ID, META_SEARCH_NAME,
    ToolRegistry, ToolView, TurnToolSet, tool_token_budget, validate_call_args,
};
use rsia_core::turn::{
    AbortCell, Clock, Meter, SessionMeter, remaining_wall_ms, session_limit_active,
};
use rsia_extension::tool::output::{RedactionMode, SourceKind};
use rsia_extension::{
    Capability, ClientEnv, Limits, SeamFuture, ToolCall, ToolError, ToolId, ToolSource, ToolSpec,
};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, ConversationKey, ErrorCode, ErrorObject, SessionId, TurnId,
    WorkspaceId,
};
use rsia_runtime::TurnToolExecutor;
use rsia_storage::{SqliteIndex, SqliteReadRecordStore};
use thiserror::Error;

use crate::approval::ApprovalHub;
use crate::file_change::DaemonFileChangeSink;
use crate::log::DaemonLog;
use crate::mcp::{McpHost, McpToolProvider};
use crate::memory::MemoryStore;
use crate::permissions::{PermissionService, TurnPermissionEvaluator};
use crate::sandbox_proxy::{
    DaemonNetworkApprover, NetworkApproverGuard, NetworkTurnFacts, SandboxProxyRegistry,
};
use crate::session_events::SessionEventWriter;
use crate::subagent::TaskToolContext;
use crate::todo::TodoWriteStore;
use crate::turn::dispatch::BuiltinDispatch;
use crate::turn::sandbox_policy::{command_policy, sandbox_capabilities};
use crate::turn::sandbox_prep::{SandboxPrep, prepare_sandbox, unavailable};
use crate::turn::sandbox_rebind::DaemonSandboxRebinder;
use crate::turn::tooling_hooks::{
    DaemonPolicyClock, DaemonPolicyObserver, DaemonPreExecution, DaemonSandboxAudit,
    GroupAuditFacts, TurnDispatchBudget,
};

mod git;
mod git_discovery;
mod git_fetch;
mod group;
mod policy;
mod ssh;
mod visible;

use self::git::agent_git_author;
use self::policy::{DaemonPolicyHook, WriteAuthorizationGate};
use self::visible::fresh_visible;
use crate::workspace_lease::{RootLease, WorkspaceLeases};
use crate::write_authorization::WriteAuthorizationService;

/// The approval timeout a client-origin turn freezes.
const APPROVAL_TIMEOUT_MS: u64 = DEFAULT_APPROVAL_TIMEOUT_MS;

/// Everything the constructor reads from the daemon.
pub struct ToolingDeps<'a> {
    /// The read index the fs tool records and lease adapter use.
    pub index: &'a Arc<SqliteIndex>,
    /// The process-wide session event writer.
    pub writer: &'a Arc<SessionEventWriter>,
    /// The session-scoped todo store every turn shares.
    pub todo_store: &'a Arc<TodoWriteStore>,
    /// The session-scoped goal store every turn shares.
    pub goal_store: &'a Arc<crate::goal::GoalStore>,
    /// The facts the goal tools use to gate status transitions.
    pub goal_turn: rsia_core::tools::goal::GoalToolFacts,
    /// The workspace memory store every `memory.write` call needs.
    pub memory: &'a Arc<MemoryStore>,
    /// The sandbox probe service the turn prepares once.
    pub sandbox: &'a Arc<SandboxService>,
    /// The per-session proxy a `proxy` egress turn reaches.
    pub sandbox_proxy: &'a Arc<SandboxProxyRegistry>,
    /// The deployment whose provider, MCP, and channel URLs feed the derived
    /// allowlist.
    pub deployment: &'a DeploymentConfig,
    /// The daemon's cross-session write lease adapter.
    pub leases: &'a Arc<WorkspaceLeases>,
    /// The session the workspace lease is acquired for.
    ///
    /// The parent passes its own id; a child job passes the delegation root.
    pub lease_holder: SessionId,
    /// The root session whose approval cache this turn's policy shares.
    pub approval_root: SessionId,
    /// A subagent-specific approval anchor, or `None` on the root path.
    pub approval_anchor: Option<u64>,
    /// The root's frozen tool policy hash approvals are keyed by.
    pub parent_tool_policy_hash: BlobRef,
    /// The process-wide per-file lock table the fs tools share.
    pub write_locks: &'a Arc<WriteLocks>,
    /// When present, only these ids may be visible to this turn.
    pub allowed_tool_ids: Option<Vec<ToolId>>,
    /// Whether this turn was started by a cron delivery.
    pub cron_origin: bool,
    /// Tool ids removed on top of the group scope's exclusion.
    pub excluded_tool_ids: &'a [ToolId],
    /// Tool-id prefixes removed on top of the group scope's exclusion.
    pub excluded_tool_prefixes: &'a [String],
    /// The process approval broker and router.
    pub approvals: &'a Arc<ApprovalHub>,
    /// The turn's usage meter.
    pub meter: Arc<dyn Meter>,
    /// The turn's time source.
    pub clock: Arc<dyn Clock>,
    /// The daemon log failures are reported to.
    pub log: &'a Arc<DaemonLog>,
    /// The capabilities the session's preset grants.
    pub capabilities: &'a [Capability],
    /// The task-tool seam for this turn, or `None` when task tools are absent.
    pub task: Option<Arc<TaskToolContext>>,
    /// The process MCP host every `mcp.*` call dispatches to.
    pub mcp: &'a Arc<McpHost>,
    /// The cron service the five model tools dispatch to, when it exists.
    pub cron: Option<Arc<crate::cron::CronService>>,
    /// The ready MCP specs captured when this turn started.
    pub mcp_specs: &'a [ToolSpec],
    /// The one-shot roots the CLI `--add-dir` flags registered for this turn.
    pub add_dirs: &'a [OneShotRoot],
    /// The process-wide permission-rule service this turn evaluates through.
    pub permissions: &'a Arc<PermissionService>,
    /// Notified when a tool call is denied because no approver is routed.
    pub approval_denied: Option<Arc<dyn crate::turn::ApprovalDeniedSink>>,
    /// The approval wait this turn freezes, in milliseconds.
    ///
    /// A channel-origin turn carries its bot's configured timeout; a client
    /// turn carries the 60-second default. Zero falls back to the default.
    pub approval_timeout_ms: u64,
    /// The frozen group scope, `None` for a client-origin turn.
    pub group_scope: Option<&'a GroupToolScope>,
    /// The audit facts a group tool call logs, `None` for a client-origin turn.
    pub group_audit: Option<&'a GroupAuditFacts>,
    /// The channel conversation a channel turn came from, group or direct.
    pub approval_key: Option<&'a ConversationKey>,
    /// The client environment snapshot the session was created with.
    pub client_env: Option<ClientEnv>,
    /// The process workspace write authorization store this turn evaluates.
    pub write_authorizations: &'a Arc<WriteAuthorizationService>,
}

/// Why a turn's tooling could not be built.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ToolingError {
    /// The frozen tool set is not the builtin set this turn would register.
    #[error("the frozen tool set does not match the builtin registry")]
    SpecMismatch,
    /// Registering the builtin provider failed.
    #[error("tool registration failed: {0}")]
    Registration(String),
    /// The turn's tool-array token budget could not be computed.
    #[error("turn tool budget is invalid: {0}")]
    Budget(String),
    /// The deployment's git remotes could not be resolved.
    #[error("git remotes are invalid: {0}")]
    GitRemotes(String),
}

impl ToolingError {
    /// The wire error a turn closed by this failure carries.
    ///
    /// Every variant is opaque on the wire: the catalog message names nothing
    /// about the daemon's internals, and the caller has already logged the
    /// variant's diagnostic where one exists.
    #[must_use]
    pub fn to_error_object(&self) -> ErrorObject {
        ErrorObject::from_code(
            ErrorCode::InternalError,
            ErrorCode::InternalError.default_message(),
        )
    }
}

/// The per-turn tooling bundle.
pub struct TurnTooling {
    /// The session this turn belongs to.
    pub session_id: SessionId,
    /// The agent the turn runs as.
    pub agent_id: AgentId,
    /// The workspace the turn is bound to.
    pub workspace_id: WorkspaceId,
    /// The pinned workspace generation.
    pub workspace_generation: u64,
    /// The bound preset revision.
    pub preset_generation: u64,
    /// The frozen working directory.
    pub cwd: PathBuf,
    /// The frozen workspace roots.
    pub roots: Vec<WorkspaceRoot>,
    /// The visible tool specs, in `(source rank, ToolId)` order.
    pub specs: Vec<ToolSpec>,
    /// Every spec this turn can resolve, including deferred MCP tools.
    registered_specs: BTreeMap<ToolId, ToolSpec>,
    /// The frozen permission policy.
    pub policy: ToolPolicy,
    /// The turn this tooling belongs to.
    pub turn_id: TurnId,
    turn_set: Arc<TurnToolSet>,
    add_dirs: Vec<OneShotRoot>,
    permissions: Arc<TurnPermissionEvaluator>,
    gate: ToolGate,
    hook: Arc<DaemonPolicyHook>,
    path_guard: Arc<RootsGuard>,
    preconditions: Arc<DaemonPreExecution>,
    meter: Arc<dyn Meter>,
    clock: Arc<dyn Clock>,
    budget_limits: rsia_protocol::Budget,
    session_budget: Option<(rsia_protocol::Budget, Arc<dyn SessionMeter>)>,
    dispatch: Arc<BuiltinDispatch>,
    observer: Arc<DaemonPolicyObserver>,
    log: Arc<DaemonLog>,
    /// Notified when a tool call is denied because no approver is routed.
    approval_denied: Option<Arc<dyn crate::turn::ApprovalDeniedSink>>,
    /// The frozen group scope, `None` for a client-origin turn.
    group_scope: Option<GroupToolScope>,
    /// The facts every group tool decision is logged with.
    group_audit: Option<GroupAuditFacts>,
    _registration: rsia_extension::Registration,
    /// The turn's network approval seam; dropping it clears the proxy's.
    _network_approver: Option<NetworkApproverGuard>,
    _mcp_registration: Option<rsia_extension::Registration>,
}

impl TurnTooling {
    /// The policy gate this turn runs every call through.
    ///
    /// The gate's cache and breaker belong to the session and are shared with
    /// every other turn of it (spec 45 rules 8 and 16).
    #[must_use]
    pub fn gate(&self) -> &ToolGate {
        &self.gate
    }

    /// Resolves a wire name to its frozen tool id.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ToolNotFound`] for a name outside the snapshot and
    /// [`ToolError::InvalidParams`] when activation would exceed the ceiling.
    pub fn resolve(&self, name: &str) -> Result<ToolId, ToolError> {
        if let Some(id) = self.meta_id(name) {
            return Ok(id);
        }
        self.turn_set.resolve_call(name)
    }

    /// The id of a synthesized meta tool this turn shows the model.
    ///
    /// A meta tool is never registered, so [`TurnToolSet::resolve_call`]
    /// cannot resolve its name. It is visible in the frozen table, though, and
    /// the dispatcher executes it, so it resolves here instead.
    fn meta_id(&self, name: &str) -> Option<ToolId> {
        let id = match name {
            META_SEARCH_NAME => META_SEARCH_ID,
            META_DESCRIBE_NAME => META_DESCRIBE_ID,
            _ => return None,
        };
        self.specs
            .iter()
            .any(|spec| spec.id.as_str() == id)
            .then(|| ToolId::new(id).expect("static meta tool id"))
    }

    /// Validates a call's arguments against its frozen spec.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ToolNotFound`] when the id is outside the snapshot
    /// and [`ToolError::InvalidParams`] when the arguments violate the schema.
    pub fn validate(&self, call: &ToolCall) -> Result<(), ToolError> {
        if call.tool_id.as_str() == META_SEARCH_ID || call.tool_id.as_str() == META_DESCRIBE_ID {
            return validate_call_args(self.spec_for(&call.tool_id), &call.args).map_err(
                |violation| ToolError::InvalidParams {
                    field: violation.field,
                    message: violation.message,
                },
            );
        }
        self.turn_set.validate(call)
    }

    /// The frozen spec for an id `resolve` returned.
    ///
    /// A deferred MCP tool is resolved from the turn's MCP snapshot even when
    /// it is not part of the visible set.
    ///
    /// # Panics
    ///
    /// Panics when `id` is in neither the visible set nor the registered MCP
    /// snapshot. Callers pass an id returned by [`TurnTooling::resolve`] or
    /// [`TurnTooling::validate`].
    #[must_use]
    pub fn spec_for(&self, id: &ToolId) -> &ToolSpec {
        self.specs
            .iter()
            .find(|spec| &spec.id == id)
            .or_else(|| self.registered_specs.get(id))
            .expect("spec_for is called with an id resolve returned")
    }

    pub(crate) fn with_session_budget(
        mut self,
        limits: rsia_protocol::Budget,
        meter: Arc<dyn SessionMeter>,
    ) -> Self {
        if session_limit_active(&limits) {
            self.session_budget = Some((limits, meter));
        }
        self
    }

    /// The turn-wide limits a tool call starts from.
    ///
    /// A zero `wall_time_ms` budget means "no turn-level limit" and becomes
    /// [`u64::MAX`], which is how [`Limits`] spells unbounded.
    #[must_use]
    pub fn turn_limits(&self) -> Limits {
        let used = self.meter.usage(self.turn_id);
        let limit = self.budget_limits.wall_time_ms;
        let remaining = if limit == 0 {
            u64::MAX
        } else {
            remaining_wall_ms(limit, used.budget.wall_time_ms)
        };
        let remaining = self
            .session_budget
            .as_ref()
            .map_or(remaining, |(limits, meter)| {
                if limits.wall_time_ms == 0 {
                    return remaining;
                }
                let total = meter.usage(self.session_id).plus_turn(&used);
                remaining.min(remaining_wall_ms(
                    limits.wall_time_ms,
                    total.budget.wall_time_ms,
                ))
            });
        Limits::new(remaining, 0)
    }

    /// Runs one validated call through the policy gate.
    ///
    /// The invocation already carries the journal anchor, so the gate and the
    /// approval broker read one value. The gate charges the strict `tool_calls`
    /// budget after approval and before dispatch.
    pub fn invoke<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        Box::pin(async move {
            let budget = TurnDispatchBudget {
                meter: Arc::clone(&self.meter),
                turn_id: self.turn_id,
                limits: self.budget_limits,
                session_budget: self
                    .session_budget
                    .as_ref()
                    .map(|(limits, meter)| (self.session_id, limits, meter.as_ref())),
            };
            let clock = DaemonPolicyClock {
                clock: Arc::clone(&self.clock),
            };
            let deps = GateDeps {
                hook: self.hook.as_ref(),
                paths: self.path_guard.as_ref(),
                preconditions: self.preconditions.as_ref(),
                dispatch: self.dispatch.as_ref(),
                clock: &clock,
                observer: self.observer.as_ref(),
                dispatch_budget: Some(&budget),
                permissions: Some(self.permissions.as_ref()),
                workspace_roots: &self.roots,
                add_dirs: &self.add_dirs,
            };
            let outcome = self.gate.invoke(invocation, &deps, abort).await;
            if let ToolGateOutcome::Failed(failure) = &outcome {
                let no_approver = failure
                    .details
                    .get("reason")
                    .and_then(|value| value.as_str())
                    == Some(ApprovalDenyReason::NoApprover.as_str());
                if failure.code == ErrorCode::ApprovalDenied && no_approver {
                    self.log.warn(&format!(
                        "approval.no_approver session={} tool={} reason=no_approver hint=declare_the_approval_capability_on_the_attached_connection",
                        self.session_id,
                        invocation.spec.id.as_str()
                    ));
                    if let Some(sink) = &self.approval_denied {
                        sink.denied(self.session_id);
                    }
                }
            }
            outcome
        })
    }
}

impl TurnToolExecutor for TurnTooling {
    fn session_id(&self) -> SessionId {
        self.session_id
    }

    fn turn_id(&self) -> TurnId {
        self.turn_id
    }

    fn resolve(&self, name: &str) -> Result<ToolId, ToolError> {
        TurnTooling::resolve(self, name)
    }

    fn validate(&self, call: &ToolCall) -> Result<(), ToolError> {
        TurnTooling::validate(self, call)
    }

    fn spec_for(&self, id: &ToolId) -> &ToolSpec {
        TurnTooling::spec_for(self, id)
    }

    fn policy(&self) -> &ToolPolicy {
        &self.policy
    }

    fn approval_root(&self) -> SessionId {
        self.policy.approval_root
    }

    fn approval_anchor(&self) -> Option<u64> {
        self.policy.approval_anchor
    }

    fn turn_limits(&self) -> Limits {
        TurnTooling::turn_limits(self)
    }

    fn invoke<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        TurnTooling::invoke(self, invocation, abort)
    }

    fn runs_concurrently(&self, tool_id: &ToolId) -> bool {
        tool_id.as_str() == TASK_DELEGATE_ID
    }

    fn audit_call(&self, call: &ToolCall, result: &str) {
        self.audit_group_call(call, result);
    }

    fn audit_unresolved(&self, name: &str, result: &str) {
        TurnTooling::audit_unresolved(self, name, result);
    }
}

/// Builds the per-turn tooling over a frozen context.
///
/// # Errors
///
/// Returns [`ToolingError::SpecMismatch`] when the frozen specs differ from the
/// builtin set or a frozen spec needs a capability the session lacks, and
/// [`ToolingError::Registration`] when the per-turn registry rejects the
/// builtin provider.
pub async fn build_turn_tooling(
    build: &rsia_core::context::turn_context::TurnBuild,
    binding: &SessionBinding,
    generation: &ResolvedWorkspace,
    deps: ToolingDeps<'_>,
) -> Result<TurnTooling, ToolingError> {
    let context = build.context.as_ref();
    let role = build.prompt_role();
    // The tool array is trimmed by the same budget turn start used, so a
    // trimmed external MCP spec can never disagree with the frozen table.
    let model_limits = build.model_limits();
    let tool_total = context
        .context_budget()
        .effective_total(
            model_limits.context_window,
            model_limits.call_input_limit(0),
        )
        .map_err(|error| ToolingError::Budget(error.to_string()))?;
    let mut view = ToolView {
        preset_id: Some(binding.preset_id),
        preset_generation: binding.preset_generation,
        capabilities: group::capabilities(&deps),
        max_count: 0,
        max_tool_tokens: tool_token_budget(tool_total),
        role,
        allowed_tool_ids: group::allowed_tool_ids(&deps),
        excluded_tool_ids: group::excluded_tool_ids(&deps),
        excluded_tool_prefixes: deps.excluded_tool_prefixes.to_vec(),
    };
    // Turn start hides the goal tools when the driver is disabled, so this
    // mirror of its selection must apply the same exclusion.
    view.excluded_tool_ids
        .extend(crate::goal::hidden_tool_ids(build.goal.enabled));

    // A fresh registry selects `builtin_tool_specs()` exactly as the turn's
    // context service did; any difference is a contract violation. The
    // comparison is order-sensitive: `select_visible` filters by
    // `view.capabilities` and sorts by `(source rank, ToolId)`. The meta tools
    // are synthesized by selection, so they are the one deliberate exception
    // to the builtin-subsequence check; every other frozen spec must be an MCP
    // tool whose capabilities this session holds.
    let expected = fresh_visible(&view)?;
    let builtin_specs = rsia_core::tools::builtin_tool_specs();
    let builtin_ids: BTreeSet<&str> = builtin_specs.iter().map(|spec| spec.id.as_str()).collect();
    let mut frozen_builtins: Vec<ToolSpec> = Vec::new();
    for spec in &build.frozen.tools {
        if builtin_ids.contains(spec.id.as_str()) {
            frozen_builtins.push(spec.clone());
        } else if spec.id.as_str() == rsia_core::tools::META_SEARCH_ID
            || spec.id.as_str() == rsia_core::tools::META_DESCRIBE_ID
        {
            continue;
        } else if let ToolSource::Mcp { .. } = spec.source {
            if !spec
                .capabilities
                .iter()
                .all(|capability| view.capabilities.contains(capability))
            {
                return Err(ToolingError::SpecMismatch);
            }
        } else {
            return Err(ToolingError::SpecMismatch);
        }
    }
    if frozen_builtins != expected {
        return Err(ToolingError::SpecMismatch);
    }

    // The per-turn registry holds the frozen specs; the turn keeps its
    // registrations alive so the host cannot drop a tool mid-turn. Meta tools
    // are synthesized by selection and are never registered (the registry
    // reserves their ids), so the builtin provider holds only the real
    // builtin specs from the frozen table.
    let host = Arc::new(rsia_extension::RegistrationHost::new(
        context.config_generation(),
    ));
    let registry = ToolRegistry::new(Arc::clone(&host));
    let registration = registry
        .register_provider(
            "builtin",
            Arc::new(BuiltinToolProvider::new(frozen_builtins)),
        )
        .map_err(|error| ToolingError::Registration(error.to_string()))?;
    let mcp_registration = if deps.mcp_specs.is_empty() {
        None
    } else {
        Some(
            registry
                .register_provider(
                    "mcp",
                    Arc::new(McpToolProvider::frozen(deps.mcp_specs.to_vec())),
                )
                .map_err(|error| ToolingError::Registration(error.to_string()))?,
        )
    };
    let turn_set = Arc::new(registry.open_turn(view));
    if turn_set.specs() != build.frozen.tools.as_slice() {
        return Err(ToolingError::SpecMismatch);
    }

    let registered_specs: BTreeMap<ToolId, ToolSpec> = deps
        .mcp_specs
        .iter()
        .map(|spec| (spec.id.clone(), spec.clone()))
        .collect();

    let cwd = group::cwd(deps.group_scope, context.cwd());
    let roots = group::roots(deps.group_scope, &generation.roots);
    let mode = context.sandbox_mode();

    let remotes = git_discovery::merged_remotes(deps.deployment, deps.client_env.as_ref(), &cwd)
        .await
        .map_err(|error| ToolingError::GitRemotes(error.to_string()))?;
    let git = git::GitTooling::build(remotes.clone(), &cwd, deps.client_env.clone(), deps.log);
    let git_fetch = git_fetch::build(&deps, &remotes, &cwd, &roots, context.session_id());

    let audit = Arc::new(DaemonSandboxAudit {
        log: Arc::clone(deps.log),
        turn_id: Some(context.turn_id()),
        session_id: context.session_id(),
        run_id: None,
    });
    let sandbox_audit: Arc<dyn SandboxAuditSink> = Arc::clone(&audit) as Arc<dyn SandboxAuditSink>;
    // The route is frozen before the proxy is prepared because the approval
    // seam a pending host needs is installed together with the proxy.
    let route = group::approval_route(&deps, context.session_id());
    let network_egress_notified = Arc::new(AtomicBool::new(false));
    let executor_audit = ExecutorAudit {
        turn_id: Some(context.turn_id()),
        session_id: context.session_id(),
        profile: rsia_core::config::SecurityProfile::parse(context.permission_preset()),
        network_egress_notified: Arc::clone(&network_egress_notified),
        proxy_denied_notified: Arc::new(AtomicBool::new(false)),
    };
    let (session, executor, handle) = prepare_sandbox(SandboxPrep {
        service: deps.sandbox,
        roots: &roots,
        mode,
        audit: sandbox_audit,
        log: deps.log,
        context: executor_audit.clone(),
        registry: deps.sandbox_proxy,
        deployment: deps.deployment,
    })
    .await;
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
    let proxy: Option<Arc<dyn SessionProxy>> = handle
        .as_ref()
        .map(|handle| Arc::clone(handle) as Arc<dyn SessionProxy>);

    let fs_config = FsToolConfig {
        roots: FsRoots::new(roots.clone()),
        cwd: cwd.clone(),
        session_id: context.session_id(),
        workspace_id: context.workspace_id(),
        store: Arc::new(SqliteReadRecordStore::new(Arc::clone(deps.index))),
        clock: Arc::new(DaemonPolicyClock {
            clock: Arc::clone(&deps.clock),
        }),
        redaction: default_policy(SourceKind::FileRead, RedactionMode::Sentinel),
        lease: Arc::new(RootLease::new(Arc::clone(deps.leases), deps.lease_holder)),
        notifier: Arc::new(DaemonFileChangeSink::new(
            Arc::clone(deps.writer),
            Arc::clone(deps.log),
        )),
        write_locks: Arc::clone(deps.write_locks),
        missing_baseline_is_stale: role == rsia_protocol::PromptRole::Subagent,
    };
    let fs_hook = FsWritePolicyHook::from_config(&fs_config);
    let authorization = WriteAuthorizationGate::new(
        Arc::clone(deps.write_authorizations),
        context.session_id(),
        context.workspace_id(),
        context.workspace_generation(),
        context.workspace_trust(),
        context.local_operator(),
        context.permission_preset().to_owned(),
        fs_config.roots.clone(),
        fs_config.cwd.clone(),
    );
    let fs = Arc::new(FsToolProvider::new(fs_config));

    let report = session.as_ref().map(|session| session.report.as_ref());
    let capabilities = sandbox_capabilities(mode, report);
    let promise = capabilities.summary();
    // A promise of `Unavailable` must mean execution fails closed. A
    // non-default `require_full_for` can permit a partial backend, so replace
    // that executor here instead of letting it run behind a silent hook.
    let executor = if promise == SandboxPromise::Unavailable {
        unavailable()
    } else {
        executor
    };
    let session = if promise == SandboxPromise::Unavailable {
        None
    } else {
        session
    };
    let rebind = Arc::new(DaemonSandboxRebinder {
        service: Arc::clone(deps.sandbox),
        session,
        mode,
        audit: Arc::clone(&audit),
        context: executor_audit,
        log: Arc::clone(deps.log),
        proxy,
    });
    let shell_config = ShellToolConfig {
        policy: command_policy(
            &roots,
            mode,
            capabilities,
            deps.permissions.defaults().workspace_write,
        ),
        cwd: cwd.clone(),
        executor,
        audit,
        redaction: default_policy(SourceKind::Terminal, RedactionMode::Sentinel),
        roots: roots.clone(),
        rebind,
        git_author: agent_git_author(deps.deployment, context.agent_id()),
        client_env: deps.client_env.clone(),
    };
    let shell_hook = ShellPolicyHook::from_config(&shell_config);
    let shell_preconditions = ShellPreExecution::from_config(&shell_config);
    let shell = Arc::new(ShellToolProvider::new(shell_config));

    let ssh = self::ssh::build(&deps, context, &generation.roots);

    let policy = turn_tool_policy(
        build,
        binding,
        &deps,
        route,
        deps.group_scope.map(|scope| scope.profile),
    );

    let gate = ToolGate::with_parts(
        Arc::clone(deps.approvals.cache()),
        Arc::clone(deps.approvals.broker()),
        Arc::clone(deps.approvals.breaker()),
    );
    // The deny set makes the data root, home credential directories, and the
    // platform system directories unreachable even when a rule names them.
    let path_guard = Arc::new(RootsGuard::with_deny_set(
        WorkspaceRoots::new(roots.clone()),
        PathDenySet::from_environment(deps.permissions.data_root(), deps.permissions.home()),
    ));
    let hook = Arc::new(DaemonPolicyHook::new(
        fs_hook,
        shell_hook,
        ssh.hook,
        git.hook,
        git_fetch.hook,
        authorization,
    ));
    let preconditions = Arc::new(DaemonPreExecution {
        shell: shell_preconditions,
        ssh: ssh.precondition,
        git_fetch: git_fetch.pre,
    });
    let skills = Arc::new(build.frozen.skills.clone());
    let dispatch = Arc::new(BuiltinDispatch::new(
        Arc::clone(&fs),
        Arc::clone(&shell),
        ssh.provider,
        Arc::clone(&git.tool),
        Arc::clone(&git_fetch.tool),
        Arc::clone(&skills),
        Arc::clone(deps.memory),
        Arc::clone(deps.todo_store),
        Arc::clone(deps.goal_store),
        deps.goal_turn,
        context,
        Arc::clone(deps.log),
        deps.task,
        Arc::clone(deps.mcp),
        Arc::clone(&turn_set),
        deps.cron_origin,
        deps.cron,
    ));
    let observer = Arc::new(DaemonPolicyObserver {
        log: Arc::clone(deps.log),
        metrics: deps.permissions.metrics(),
        writer: Arc::clone(deps.writer),
    });
    let permissions = Arc::new(TurnPermissionEvaluator::new(
        Arc::clone(deps.permissions),
        context.workspace_id(),
    ));

    Ok(TurnTooling {
        session_id: context.session_id(),
        agent_id: context.agent_id(),
        workspace_id: context.workspace_id(),
        workspace_generation: context.workspace_generation(),
        preset_generation: binding.preset_generation,
        cwd,
        roots,
        specs: build.frozen.tools.clone(),
        registered_specs,
        policy,
        turn_id: context.turn_id(),
        turn_set,
        add_dirs: deps.add_dirs.to_vec(),
        permissions,
        gate,
        hook,
        path_guard,
        preconditions,
        meter: deps.meter,
        clock: deps.clock,
        budget_limits: context.budget_limits(),
        session_budget: None,
        dispatch,
        observer,
        log: Arc::clone(deps.log),
        approval_denied: deps.approval_denied,
        group_scope: deps.group_scope.cloned(),
        group_audit: deps.group_audit.cloned(),
        _network_approver: network_approver,
        _registration: registration,
        _mcp_registration: mcp_registration,
    })
}

/// The frozen permission facts one turn's policy is built from.
///
/// The task tools are never added to `always_ask`, so neither can prompt; on an
/// `Always` policy the hook's `always_exempt` covers them instead. The approval
/// scope (root, anchor, parent hash) comes from `deps`.
#[must_use]
pub fn turn_tool_policy(
    build: &rsia_core::context::turn_context::TurnBuild,
    binding: &SessionBinding,
    deps: &ToolingDeps<'_>,
    approval_route: ApprovalRoute,
    group_profile: Option<rsia_protocol::GroupToolProfile>,
) -> ToolPolicy {
    ToolPolicy::new(
        binding.preset_id,
        binding.preset_generation,
        deps.capabilities.to_vec(),
        build.context.approval_policy(),
        Vec::new(),
        approval_route,
        if deps.approval_timeout_ms == 0 {
            APPROVAL_TIMEOUT_MS
        } else {
            deps.approval_timeout_ms
        },
        deps.approval_root,
        deps.approval_anchor,
        deps.parent_tool_policy_hash.clone(),
        group_profile,
    )
}

#[cfg(test)]
mod tests {
    use rsia_core::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};
    use rsia_core::tools::policy::Access;
    use rsia_protocol::ToolCallId;

    use super::{ErrorCode, ToolId, ToolingError, agent_git_author};
    use crate::turn::tooling_hooks::fs_path_checks;

    fn call(id: &str, args: serde_json::Value) -> rsia_extension::ToolCall {
        rsia_extension::ToolCall::new(
            ToolCallId::new(),
            ToolId::new(id).expect("a static tool id"),
            args,
        )
    }

    #[test]
    fn agent_git_author_comes_from_the_deployment() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("config.toml"),
            "[agents.scout.git_author]\nname = \"Scout\"\nemail = \"scout@rsia.invalid\"\n",
        )
        .unwrap();
        let deployment = rsia_core::config::load_deployment(dir.path()).unwrap();
        assert_eq!(
            agent_git_author(&deployment, rsia_protocol::AgentId::parse("scout").unwrap()),
            Some(rsia_extension::GitAuthor {
                name: "Scout".to_owned(),
                email: "scout@rsia.invalid".to_owned(),
            })
        );
        assert_eq!(
            agent_git_author(&deployment, rsia_protocol::AgentId::parse("other").unwrap()),
            None
        );
    }

    #[test]
    fn every_fs_tool_reaches_the_rule_layer_with_its_target_and_access() {
        let read = fs_path_checks(
            FS_READ_ID,
            &call(FS_READ_ID, serde_json::json!({ "path": "/data/a.txt" })),
        )
        .expect("fs.read declares a path check");
        assert_eq!(read.len(), 1);
        assert_eq!(read[0].path, "/data/a.txt");
        assert_eq!(read[0].access, Access::Read);

        let list = fs_path_checks(FS_LIST_ID, &call(FS_LIST_ID, serde_json::json!({})))
            .expect("fs.list declares a path check");
        assert_eq!(list[0].path, ".");
        assert_eq!(list[0].access, Access::Read);

        let edit = fs_path_checks(
            FS_EDIT_ID,
            &call(
                FS_EDIT_ID,
                serde_json::json!({ "path": "/data/a.txt", "old": "a", "new": "b" }),
            ),
        )
        .expect("fs.edit declares a path check");
        assert_eq!(edit[0].path, "/data/a.txt");
        assert_eq!(edit[0].access, Access::Write);

        // `fs.write` keeps its own hook and must not be double-checked here.
        assert!(fs_path_checks(FS_WRITE_ID, &call(FS_WRITE_ID, serde_json::json!({}))).is_none());
    }

    #[test]
    fn a_malformed_fs_call_declares_no_path_check() {
        assert_eq!(
            fs_path_checks(FS_READ_ID, &call(FS_READ_ID, serde_json::json!({}))),
            Some(Vec::new())
        );
    }

    #[test]
    fn every_tooling_error_is_an_opaque_internal_error() {
        for error in [
            ToolingError::SpecMismatch,
            ToolingError::Registration("rejected".to_owned()),
            ToolingError::GitRemotes("bad remote".to_owned()),
        ] {
            let object = error.to_error_object();
            assert_eq!(object.code_enum(), ErrorCode::InternalError);
            assert_eq!(object.message, ErrorCode::InternalError.default_message());
            let data = object.data.expect("every wire error carries its class");
            assert!(data.get("details").is_none(), "no internals reach the wire");
        }
    }
}
