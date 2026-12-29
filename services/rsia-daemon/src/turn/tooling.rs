//! The per-turn tooling bundle (spec 44.1 §3.2).
//!
//! Construction freezes the seven builtin specs for one turn, builds the fs and
//! shell providers over the pinned workspace roots, prepares the sandbox once,
//! and assembles the policy gate. The turn keeps the registration alive, so a
//! concurrent registry change cannot alter what this turn resolves.
//!
//! A model tool call then runs `resolve` -> `validate` -> [`TurnTooling::invoke`],
//! which hands it to the policy gate with the turn's dispatch budget.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

use rsia_core::config::{DeploymentConfig, SecurityProfile};
use rsia_core::context::skill_tool::SKILL_MANAGE_ID;
use rsia_core::domain::{ResolvedWorkspace, SessionBinding, WorkspaceRoot};
use rsia_core::permissions::OneShotRoot;
use rsia_core::sandbox::SandboxService;
use rsia_core::tools::fs::{FS_LIST_ID, FS_READ_ID, WriteLocks};
use rsia_core::tools::goal::GOAL_READ_ID;
use rsia_core::tools::policy::ApprovalDenyReason;
use rsia_core::tools::policy::ApprovalRequirement;
use rsia_core::tools::policy::GroupToolScope;
use rsia_core::tools::policy::{
    DEFAULT_APPROVAL_TIMEOUT_MS, GateDeps, OverlapAdmission, PathDenySet, PreApproval, RootsGuard,
    ToolGate, ToolGateOutcome, ToolInvocation, ToolPolicy, WorkspaceRoots,
};
use rsia_core::tools::shell::session::{SHELL_SESSION_ID, SessionManager};
use rsia_core::tools::shell::{
    ExecutionBackend, PolicyPathSet, SHELL_EXEC_ID, TerminationReason, WorkspaceBoundExecution,
};
use rsia_core::tools::task::TASK_DELEGATE_ID;
use rsia_core::tools::{
    BuiltinToolProvider, META_DESCRIBE_ID, META_DESCRIBE_NAME, META_SEARCH_ID, META_SEARCH_NAME,
    ToolRegistry, ToolView, TurnToolSet, tool_token_budget, validate_call_args,
};
use rsia_core::turn::{
    AbortCell, Clock, Meter, SessionMeter, remaining_wall_ms, session_limit_active,
};
use rsia_extension::{
    Capability, ClientEnv, Limits, SeamFuture, ToolCall, ToolError, ToolId, ToolSpec,
};
use rsia_protocol::{
    AgentId, BlobRef, ConversationKey, ErrorCode, ErrorObject, SessionId, TurnId, WorkspaceId,
};
use rsia_runtime::{ToolAdmission, TurnToolExecutor};
use rsia_storage::SqliteIndex;
use thiserror::Error;

use crate::approval::ApprovalHub;
use crate::log::DaemonLog;
use crate::mcp::{McpHost, McpToolProvider};
use crate::memory::MemoryStore;
use crate::permissions::{PermissionService, TurnPermissionEvaluator};
use crate::sandbox_proxy::{NetworkApproverGuard, SandboxProxyRegistry};
use crate::session_events::SessionEventWriter;
use crate::subagent::TaskToolContext;
use crate::todo::TodoWriteStore;
use crate::turn::dispatch::BuiltinDispatch;
use crate::turn::tooling_hooks::{
    DaemonPolicyClock, DaemonPolicyObserver, DaemonPreExecution, GroupAuditFacts,
    TurnDispatchBudget,
};

pub(super) mod git;
mod git_discovery;
mod git_fetch;
pub(super) mod group;
pub(crate) mod policy;
mod skill_roots;
mod ssh;
mod visible;

use self::policy::DaemonPolicyHook;
pub use self::policy::turn_tool_policy;
use self::visible::validate_frozen;
use crate::workspace_lease::WorkspaceLeases;

/// The approval timeout a client-origin turn freezes.
pub(crate) const APPROVAL_TIMEOUT_MS: u64 = DEFAULT_APPROVAL_TIMEOUT_MS;

/// The builtin tools a concurrent segment may run together (spec 44.4 §4.2).
///
/// `skill.manage` has only `read` and `list` today; a v2 write action must be
/// admitted per action instead of by tool id. External and MCP tools stay
/// exclusive barriers, as do `tool.search`, `tool.describe` and
/// `session.search`. `shell.exec` enters admission only: `admit` reads the
/// hook's overlap fact, and a call whose criteria do not hold (or whose fact
/// is missing) is a `Serial` barrier (spec 52.8 §3 rule 1).
const CONCURRENT_TOOL_IDS: [&str; 8] = [
    FS_READ_ID,
    FS_LIST_ID,
    SKILL_MANAGE_ID,
    GOAL_READ_ID,
    "cron.list",
    "cron.get",
    TASK_DELEGATE_ID,
    SHELL_EXEC_ID,
];

/// Whether one tool id may share a concurrent segment.
fn is_concurrent_safe(tool_id: &str) -> bool {
    CONCURRENT_TOOL_IDS.contains(&tool_id)
}

/// The posture one turn starts with, or `None` when any condition fails.
/// The shell builder must also require actual Process containment.
#[must_use]
pub fn workspace_bound_posture(
    context: &rsia_core::context::turn_context::TurnContext,
    protected: PolicyPathSet,
) -> Option<WorkspaceBoundExecution> {
    (context.local_operator()
        && SecurityProfile::parse(context.permission_preset())
            == Some(SecurityProfile::WorkspaceWrite))
    .then_some(WorkspaceBoundExecution {
        protected,
        workspace_generation: context.workspace_generation(),
    })
}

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
    /// The recorded host processes this turn's executor registers children in.
    pub host_processes: Option<&'a Arc<rsia_core::process::identity::IdentityRegistry>>,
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
    /// The workspace-bounded execution posture this turn runs under, if any.
    workspace_bound: Option<Arc<WorkspaceBoundExecution>>,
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
    /// The turn's process session manager (spec 52.1 §3 rule 13).
    sessions: Arc<SessionManager>,
    observer: Arc<DaemonPolicyObserver>,
    log: Arc<DaemonLog>,
    /// Notified when a tool call is denied because no approver is routed.
    approval_denied: Option<Arc<dyn crate::turn::ApprovalDeniedSink>>,
    /// The frozen group scope, `None` for a client-origin turn.
    group_scope: Option<GroupToolScope>,
    /// The facts every group tool decision is logged with.
    group_audit: Option<GroupAuditFacts>,
    /// The frozen read scope allows external reads without an approval
    /// (spec 309 §3.3); derived once from `ReadScope::is_full_disk`.
    full_disk_read: bool,
    _registration: rsia_extension::Registration,
    /// The turn's network approval seam; dropping it clears the proxy's.
    _network_approver: Option<NetworkApproverGuard>,
    _mcp_registration: Option<rsia_extension::Registration>,
    /// Owns the turn's spill directory and removes it when the tooling drops.
    _spill_dir: Option<super::spill_dir::SpillTurnDir>,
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

    /// Terminates every process session this turn started (spec 52.1 §3
    /// rule 4). Called once when the turn ends, whether it finished, was
    /// cancelled, or was stopped.
    pub async fn shutdown_sessions(&self, reason: TerminationReason) {
        self.sessions.shutdown_all(reason).await;
    }

    /// The workspace-bounded execution posture this turn was built with, if any.
    #[must_use]
    pub fn workspace_bound(&self) -> Option<&WorkspaceBoundExecution> {
        self.workspace_bound.as_deref()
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
            let budget = self.dispatch_budget();
            let clock = self.policy_clock();
            let deps = self.gate_deps(&budget, &clock);
            let outcome = self.gate.invoke(invocation, &deps, abort).await;
            self.note_outcome(invocation, &outcome);
            outcome
        })
    }

    /// Admits one call in model order (spec 44.4 §4.1, spec 52.8 §3 rule 1).
    ///
    /// Only a whitelisted builtin whose pre-approval says `NotRequired` takes
    /// a pool slot. Every other call is a barrier: one outside the whitelist
    /// is refused before any evaluation, and a whitelisted call that needs
    /// approval is handed to the serial path, which evaluates it once more.
    /// `shell.exec` is the one member whose pool slot also depends on the
    /// hook's overlap fact: when the criteria do not hold (or the fact is
    /// missing) an allowed call becomes `Serial`, which stops filling the
    /// segment and keeps the frozen pre-approval for the serial path; a
    /// refused call becomes `Refused`, which stops the segment and keeps the
    /// refusal, so the pre-approval that ran the shell precondition once is
    /// not run a second time (its `Blocked` audit line would be written
    /// twice). No other member reads `overlap`, so the `HookFacts` default
    /// cannot turn a 44.4 whitelist member into a barrier. Admission builds
    /// the same `GateDeps` execution does, so the frozen decision describes
    /// the same facts.
    pub fn admit(&self, invocation: &ToolInvocation<'_>, abort: &AbortCell) -> ToolAdmission {
        let tool_id = invocation.spec.id.as_str();
        if !is_concurrent_safe(tool_id) {
            return ToolAdmission::Barrier;
        }
        let budget = self.dispatch_budget();
        let clock = self.policy_clock();
        let deps = self.gate_deps(&budget, &clock);
        let pre = match self.gate.pre_approval(invocation, &deps, abort) {
            Ok(pre) => pre,
            Err(failure) if tool_id == SHELL_EXEC_ID => return ToolAdmission::Refused(failure),
            Err(_) => return ToolAdmission::Barrier,
        };
        if !matches!(pre.requirement, ApprovalRequirement::NotRequired { .. }) {
            return ToolAdmission::Barrier;
        }
        if tool_id == SHELL_EXEC_ID {
            return match pre.overlap {
                OverlapAdmission::Allow => ToolAdmission::Concurrent(pre),
                OverlapAdmission::Barrier(_) => ToolAdmission::Serial(pre),
            };
        }
        ToolAdmission::Concurrent(pre)
    }

    /// Runs one admitted call through the gate with its frozen pre-approval.
    ///
    /// The admission already evaluated `pre_approval`, so the continuation
    /// reuses it and never evaluates the call twice (spec 44.4 §4.1).
    pub fn invoke_admitted<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        pre: &'a PreApproval,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        Box::pin(async move {
            let budget = self.dispatch_budget();
            let clock = self.policy_clock();
            let deps = self.gate_deps(&budget, &clock);
            let outcome = self
                .gate
                .invoke_admitted(invocation, pre, &deps, abort)
                .await;
            self.note_outcome(invocation, &outcome);
            outcome
        })
    }

    /// The dispatch-budget facts one call charges (spec 59.1).
    fn dispatch_budget(&self) -> TurnDispatchBudget<'_> {
        TurnDispatchBudget {
            meter: Arc::clone(&self.meter),
            turn_id: self.turn_id,
            limits: self.budget_limits,
            session_budget: self
                .session_budget
                .as_ref()
                .map(|(limits, meter)| (self.session_id, limits, meter.as_ref())),
        }
    }

    /// The policy clock one gate call reads (spec 45).
    fn policy_clock(&self) -> DaemonPolicyClock {
        DaemonPolicyClock {
            clock: Arc::clone(&self.clock),
        }
    }

    /// The gate seams admission and execution share (spec 44.4 §4.1).
    fn gate_deps<'a>(
        &'a self,
        budget: &'a TurnDispatchBudget<'a>,
        clock: &'a DaemonPolicyClock,
    ) -> GateDeps<'a> {
        GateDeps {
            hook: self.hook.as_ref(),
            paths: self.path_guard.as_ref(),
            preconditions: self.preconditions.as_ref(),
            dispatch: self.dispatch.as_ref(),
            clock,
            observer: self.observer.as_ref(),
            dispatch_budget: Some(budget),
            permissions: Some(self.permissions.as_ref()),
            workspace_roots: &self.roots,
            add_dirs: &self.add_dirs,
            full_disk_read: self.full_disk_read,
        }
    }

    /// Logs the refusal that means no approver is routed (spec 45 §5).
    fn note_outcome(&self, invocation: &ToolInvocation<'_>, outcome: &ToolGateOutcome) {
        if let ToolGateOutcome::Failed(failure) = outcome {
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

    fn admit(&self, invocation: &ToolInvocation<'_>, abort: &AbortCell) -> ToolAdmission {
        TurnTooling::admit(self, invocation, abort)
    }

    fn invoke_admitted<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        pre: &'a PreApproval,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        TurnTooling::invoke_admitted(self, invocation, pre, abort)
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

    let frozen_builtins = validate_frozen(
        &build.frozen.tools,
        &view,
        deps.deployment.foreground_budget(),
    )?;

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
    // The default foreground budget only hands off when `shell.session` is
    // visible in this turn's tool set (spec 52.4 §3 rule 7): a session the
    // model cannot read or close would outlive the turn unhandled.
    let session_visible = turn_set
        .specs()
        .iter()
        .any(|spec| spec.id.as_str() == SHELL_SESSION_ID);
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

    let data_root = deps.permissions.data_root();
    let spill_guard =
        super::spill_dir::SpillTurnDir::prepare(data_root, context.turn_id(), Arc::clone(deps.log));
    let shell_spill_dir = spill_guard.as_ref().map(|dir| dir.path().to_path_buf());
    let home = deps.permissions.home().unwrap_or(data_root);
    let selected_skill_roots = skill_roots::select_skill_read_roots(
        &build.frozen.skills,
        context.workspace_id(),
        &roots,
        deps.add_dirs,
        data_root,
        deps.permissions.home(),
    );
    // Freeze input aliases once, before fs and the approval gate consume the
    // same turn-local roots. Later alias swaps must not change authorization.
    let mut add_dirs: Vec<OneShotRoot> = deps
        .add_dirs
        .iter()
        .map(|root| OneShotRoot {
            path: std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone()),
            mode: root.mode,
        })
        .collect();
    add_dirs.extend(selected_skill_roots.mounts);
    let fs = crate::turn::fs_config::build(crate::turn::fs_config::FsSetup {
        deps: &deps,
        context,
        roots: &roots,
        cwd: &cwd,
        role,
        one_shot: &add_dirs,
    });
    let policy_paths = PolicyPathSet::from_environment(data_root, home);
    let workspace_bound = workspace_bound_posture(context, policy_paths.clone());
    let execution = if context.local_operator() && workspace_bound.is_none() {
        ExecutionBackend::Host
    } else {
        ExecutionBackend::Process
    };

    // The route is frozen before the proxy is prepared because the approval
    // seam a pending host needs is installed together with the proxy.
    let route = group::approval_route(&deps, context.session_id());
    let shell = crate::turn::shell_config::build(crate::turn::shell_config::ShellSetup {
        deps: &deps,
        context,
        roots: &roots,
        cwd: &cwd,
        mode,
        execution,
        workspace_bound,
        policy_paths,
        spill_dir: shell_spill_dir.clone(),
        session_visible,
    })
    .await;

    let ssh = self::ssh::build(&deps, context, &generation.roots);

    let policy = turn_tool_policy(
        build,
        binding,
        &deps,
        route,
        deps.group_scope.map(|scope| scope.profile),
        execution,
    );

    let gate = ToolGate::with_parts(
        Arc::clone(deps.approvals.cache()),
        Arc::clone(deps.approvals.broker()),
        Arc::clone(deps.approvals.breaker()),
    );
    // The deny set makes the data root, home credential directories, and the
    // platform system directories unreachable even when a rule names them.
    let allowed_spill: &[PathBuf] = shell_spill_dir.as_slice();
    let deny = PathDenySet::from_environment(data_root, deps.permissions.home())
        .with_bound_workspace_roots(&roots)
        .with_allowed_data_read_dirs(&selected_skill_roots.allowed_data_read_dirs)
        .with_allowed_spill_dirs(allowed_spill);
    let path_guard = Arc::new(RootsGuard::with_deny_set(
        WorkspaceRoots::new(roots.clone()),
        deny,
    ));
    let hook = Arc::new(DaemonPolicyHook::new(
        fs.hook,
        shell.hook,
        shell.session_hook,
        ssh.hook,
        git.hook,
        git_fetch.hook,
    ));
    let preconditions = Arc::new(DaemonPreExecution {
        shell: shell.precondition,
        shell_session: shell.session_precondition,
        ssh: ssh.precondition,
        git_fetch: git_fetch.pre,
    });
    let skills = Arc::new(build.frozen.skills.clone());
    let dispatch = Arc::new(BuiltinDispatch::new(
        Arc::clone(&fs.provider),
        Arc::clone(&shell.provider),
        Arc::clone(&shell.session_provider),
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
        workspace_bound: shell.workspace_bound,
        turn_id: context.turn_id(),
        turn_set,
        add_dirs,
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
        sessions: Arc::clone(&shell.sessions),
        observer,
        log: Arc::clone(deps.log),
        approval_denied: deps.approval_denied,
        group_scope: deps.group_scope.cloned(),
        group_audit: deps.group_audit.cloned(),
        full_disk_read: deps.sandbox.config().read_scope.is_full_disk(),
        _network_approver: shell.network_approver,
        _registration: registration,
        _mcp_registration: mcp_registration,
        _spill_dir: spill_guard,
    })
}

#[cfg(test)]
mod tests {
    use rsia_core::tools::fs::{FS_EDIT_ID, FS_LIST_ID, FS_READ_ID, FS_WRITE_ID};
    use rsia_core::tools::policy::Access;
    use rsia_protocol::ToolCallId;

    use super::git::agent_git_author;
    use super::{ErrorCode, ToolId, ToolingError};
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
