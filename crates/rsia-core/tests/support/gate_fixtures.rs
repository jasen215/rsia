//! Gate-test fixtures: hook, dispatch, observer, precondition, wired deps,
//! and invocation builders (spec 45 §5).

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    EffectiveRoots, PermissionDefaults, PermissionSnapshot, SessionGrant, SessionMemoryEntry,
    SessionMemoryKey,
};
use rsia_core::tools::policy::{
    Access, ApprovalBroker, ApprovalCache, ApprovalNeed, ApprovalNotice, ApprovalReason,
    ApprovalRoute, ApprovalRouter, DenialBreaker, DispatchBudget, GateDeps, HookFacts,
    OverlapAdmission, PathCheck, PathDenySet, PermissionEvaluator, PolicyError, PolicyObserver,
    PreApproval, PreExecutionPolicy, RepeatGuardOutcome, Responder, RootsGuard, ToolDispatch,
    ToolFailure, ToolGate, ToolGateOutcome, ToolInvocation, ToolPolicy, ToolPolicyHook,
    WorkspaceRoots,
};
use rsia_core::turn::AbortCell;
use rsia_extension::{
    CallCtx, Capability, Limits, SeamFuture, ToolCall, ToolError, ToolId, ToolResult, ToolSpec,
};
use rsia_protocol::{
    ApprovalGrantScope, ApprovalId, ApprovalPolicy, PermissionRuleId, PresetId, SessionId,
    ToolCallId, TurnId,
};

use super::policy::{RecordingSender, spec, turn_context};
use super::policy_clock::ManualClock;

/// The per-tool policy hook for the gate tests: `fs.write` with
/// `force_write` and `shell.exec` with a pipe require approval, and
/// `skill.manage` is always exempt with no path checks.
pub struct FakeHook;

impl ToolPolicyHook for FakeHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        match call.tool_id.as_str() {
            "fs.write" => {
                let force_write = call
                    .args
                    .get("force_write")
                    .and_then(serde_json::Value::as_bool)
                    .unwrap_or(false);
                if force_write {
                    ApprovalNeed::Required {
                        reason: ApprovalReason::new(
                            "force_write",
                            "write a file without a prior read",
                        )
                        .unwrap(),
                        rememberable: false,
                    }
                } else {
                    ApprovalNeed::NotRequired
                }
            }
            "shell.exec" => {
                let command = call
                    .args
                    .get("command")
                    .and_then(serde_json::Value::as_str)
                    .unwrap_or("");
                if command.contains('|') {
                    ApprovalNeed::Required {
                        reason: ApprovalReason::new(
                            "shell_operators",
                            "command uses a shell operator",
                        )
                        .unwrap(),
                        rememberable: false,
                    }
                } else {
                    ApprovalNeed::NotRequired
                }
            }
            _ => ApprovalNeed::NotRequired,
        }
    }

    fn always_exempt(&self, call: &ToolCall, _ctx: &TurnContext) -> bool {
        call.tool_id.as_str() == "skill.manage"
    }

    fn path_checks(&self, call: &ToolCall, _ctx: &TurnContext) -> Vec<PathCheck> {
        let access = match call.tool_id.as_str() {
            "fs.read" | "fs.list" => Access::Read,
            "fs.write" | "fs.edit" => Access::Write,
            _ => return Vec::new(),
        };
        let path = call
            .args
            .get("path")
            .and_then(serde_json::Value::as_str)
            .unwrap_or(".");
        vec![PathCheck {
            path: path.to_string(),
            access,
            escalated: false,
        }]
    }
}

/// A [PermissionEvaluator] over a fixed snapshot and defaults.
pub struct FixedPermissions {
    snapshot: PermissionSnapshot,
    defaults: PermissionDefaults,
    grants: Vec<SessionGrant>,
    memory: Vec<SessionMemoryEntry>,
}

impl FixedPermissions {
    /// An evaluator over `snapshot` and `defaults`.
    pub fn new(snapshot: PermissionSnapshot, defaults: PermissionDefaults) -> Self {
        Self {
            snapshot,
            defaults,
            grants: Vec::new(),
            memory: Vec::new(),
        }
    }

    /// An evaluator with no rules and the given defaults.
    pub fn from_defaults(defaults: PermissionDefaults) -> Self {
        Self::new(PermissionSnapshot::default(), defaults)
    }

    /// The evaluator serves these session grants to their own root.
    #[must_use]
    pub fn with_grants(mut self, grants: Vec<SessionGrant>) -> Self {
        self.grants = grants;
        self
    }

    /// The evaluator serves these session-memory entries to their own root.
    #[must_use]
    pub fn with_memory(mut self, memory: Vec<SessionMemoryEntry>) -> Self {
        self.memory = memory;
        self
    }
}

impl PermissionEvaluator for FixedPermissions {
    fn snapshot(&self) -> std::sync::Arc<PermissionSnapshot> {
        std::sync::Arc::new(self.snapshot.clone())
    }

    fn defaults(&self) -> PermissionDefaults {
        self.defaults
    }

    fn session_grants(&self, root: SessionId) -> Vec<SessionGrant> {
        self.grants
            .iter()
            .filter(|grant| grant.key.approval_root == root)
            .cloned()
            .collect()
    }

    fn session_memory_grant(
        &self,
        root: SessionId,
        key: &SessionMemoryKey,
    ) -> Option<PermissionRuleId> {
        self.memory
            .iter()
            .find(|entry| entry.approval_root == root && &entry.key == key)
            .map(|entry| entry.rule_id)
    }
}

/// A [`ToolPolicyHook`] that wraps [`FakeHook`] and counts `hook_facts` calls.
pub struct CountingHook {
    inner: FakeHook,
    fact_calls: Arc<AtomicUsize>,
}

impl ToolPolicyHook for CountingHook {
    fn approval_need(&self, call: &ToolCall, ctx: &TurnContext) -> ApprovalNeed {
        self.inner.approval_need(call, ctx)
    }

    fn approval_context(
        &self,
        call: &ToolCall,
        ctx: &TurnContext,
    ) -> rsia_core::tools::policy::ApprovalContext {
        self.inner.approval_context(call, ctx)
    }

    fn path_checks(&self, call: &ToolCall, ctx: &TurnContext) -> Vec<PathCheck> {
        self.inner.path_checks(call, ctx)
    }

    fn always_exempt(&self, call: &ToolCall, ctx: &TurnContext) -> bool {
        self.inner.always_exempt(call, ctx)
    }

    fn hook_facts(&self, call: &ToolCall, ctx: &TurnContext, _roots: &EffectiveRoots) -> HookFacts {
        self.fact_calls.fetch_add(1, Ordering::SeqCst);
        HookFacts {
            context: self.inner.approval_context(call, ctx),
            paths: self.inner.path_checks(call, ctx),
            containment: None,
            rule_ids: Vec::new(),
            overlap: OverlapAdmission::default(),
        }
    }
}

/// A [`PermissionEvaluator`] that counts `snapshot` reads.
pub struct CountingPermissions {
    snapshot: PermissionSnapshot,
    defaults: PermissionDefaults,
    reads: Arc<AtomicUsize>,
}

impl PermissionEvaluator for CountingPermissions {
    fn snapshot(&self) -> Arc<PermissionSnapshot> {
        self.reads.fetch_add(1, Ordering::SeqCst);
        Arc::new(self.snapshot.clone())
    }

    fn defaults(&self) -> PermissionDefaults {
        self.defaults
    }
}

/// A dispatch that records call counts and returns a fixed `"ok"` result, or
/// in slow mode never resolves and reports a configured partial output.
#[derive(Default)]
pub struct FakeDispatch {
    calls: Mutex<usize>,
    roots: Mutex<Vec<EffectiveRoots>>,
    approvals: Mutex<Vec<Option<ApprovalGrantScope>>>,
    slow: bool,
    partial: String,
}

impl FakeDispatch {
    /// How many invocations the dispatch has been asked to run.
    pub fn calls(&self) -> usize {
        *self.calls.lock().unwrap()
    }

    /// The effective roots each invocation carried, in call order.
    pub fn roots(&self) -> Vec<EffectiveRoots> {
        self.roots.lock().unwrap().clone()
    }

    /// The approval scope each invocation carried, in call order.
    pub fn approvals(&self) -> Vec<Option<ApprovalGrantScope>> {
        self.approvals.lock().unwrap().clone()
    }

    /// A dispatch whose `invoke` future never resolves and whose
    /// `partial_output` returns `partial`.
    pub fn slow(partial: impl Into<String>) -> Self {
        Self {
            calls: Mutex::new(0),
            roots: Mutex::new(Vec::new()),
            approvals: Mutex::new(Vec::new()),
            slow: true,
            partial: partial.into(),
        }
    }
}

impl ToolDispatch for FakeDispatch {
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        *self.calls.lock().unwrap() += 1;
        self.roots.lock().unwrap().push(roots.clone());
        self.approvals.lock().unwrap().push(ctx.approval);
        if self.slow {
            Box::pin(std::future::pending())
        } else {
            Box::pin(async move { Ok(ToolResult::new(call.id, "ok", false)) })
        }
    }

    fn partial_output(&self, _tool_call_id: ToolCallId) -> String {
        self.partial.clone()
    }
}

/// `(approval_id, reason, key, rule_ids, targets)` for one denied callback.
type DeniedFacts = (ApprovalId, String, Option<String>, Vec<String>, Vec<String>);

/// The owned form of [`RepeatGuardOutcome`] that the observer records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecordedRepeatGuardOutcome {
    /// The guard refused without prompting.
    FastFail {
        /// The digest of the repeat key.
        key_digest: String,
        /// The count the guard saw.
        count: u32,
    },
    /// The call could not be keyed.
    Unkeyed,
}

/// One recorded `approval_repeat_guard` callback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepeatGuardFacts {
    /// The turn the call belonged to.
    pub turn_id: TurnId,
    /// The tool id the call ran under.
    pub tool_id: String,
    /// What the guard did.
    pub outcome: RecordedRepeatGuardOutcome,
}

/// An observer that counts every `late_result_dropped` notification.
#[derive(Default)]
pub struct RecordingObserver {
    late_drops: Mutex<usize>,
    requested_rules: Mutex<Vec<Option<PermissionRuleId>>>,
    requested: Mutex<Vec<(ApprovalId, Vec<String>)>>,
    allowed: Mutex<Vec<(String, String, Vec<String>)>>,
    denied: Mutex<Vec<DeniedFacts>>,
    repeat_guard: Mutex<Vec<RepeatGuardFacts>>,
}

impl RecordingObserver {
    /// How many late results have been dropped.
    pub fn late_drops(&self) -> usize {
        *self.late_drops.lock().unwrap()
    }

    /// The rule id carried by every `approval_requested` line, in order.
    pub fn requested_rules(&self) -> Vec<Option<PermissionRuleId>> {
        self.requested_rules.lock().unwrap().clone()
    }

    /// Every `approval_allowed` line as `(reason, grant, rule_ids)`.
    pub fn allowed_lines(&self) -> Vec<(String, String, Vec<String>)> {
        self.allowed.lock().unwrap().clone()
    }

    /// Every request as `(approval_id, targets)`.
    pub fn requested_facts(&self) -> Vec<(ApprovalId, Vec<String>)> {
        self.requested.lock().unwrap().clone()
    }

    /// Every denied callback as
    /// `(approval_id, reason, key, rule_ids, targets)`.
    pub fn denied_facts(&self) -> Vec<DeniedFacts> {
        self.denied.lock().unwrap().clone()
    }

    /// Every repeat-guard callback in order.
    pub fn repeat_guard_facts(&self) -> Vec<RepeatGuardFacts> {
        self.repeat_guard.lock().unwrap().clone()
    }
}

impl PolicyObserver for RecordingObserver {
    fn late_result_dropped(&self, _tool_id: &ToolId, _tool_call_id: ToolCallId) {
        *self.late_drops.lock().unwrap() += 1;
    }

    fn approval_requested(
        &self,
        _session_id: rsia_protocol::SessionId,
        facts: &rsia_core::tools::policy::ApprovalRequestFacts<'_>,
    ) {
        self.requested_rules.lock().unwrap().push(facts.rule_id);
        self.requested
            .lock()
            .unwrap()
            .push((facts.approval_id, facts.targets.to_vec()));
    }

    fn approval_allowed(
        &self,
        _session_id: rsia_protocol::SessionId,
        facts: &rsia_core::tools::policy::ApprovalAllowedFacts<'_>,
    ) {
        self.allowed.lock().unwrap().push((
            facts.reason.to_owned(),
            facts.grant.to_owned(),
            facts.rule_ids.to_vec(),
        ));
    }

    fn approval_denied(
        &self,
        _session_id: rsia_protocol::SessionId,
        facts: &rsia_core::tools::policy::ApprovalDeniedFacts<'_>,
    ) {
        self.denied.lock().unwrap().push((
            facts.approval_id,
            facts.reason.to_owned(),
            facts.key.map(str::to_owned),
            facts.rule_ids.to_vec(),
            facts.targets.to_vec(),
        ));
    }

    fn approval_repeat_guard(
        &self,
        _session_id: rsia_protocol::SessionId,
        facts: &rsia_core::tools::policy::ApprovalRepeatGuardFacts<'_>,
    ) {
        let outcome = match facts.outcome {
            RepeatGuardOutcome::FastFail { key_digest, count } => {
                RecordedRepeatGuardOutcome::FastFail {
                    key_digest: key_digest.to_owned(),
                    count,
                }
            }
            RepeatGuardOutcome::Unkeyed => RecordedRepeatGuardOutcome::Unkeyed,
        };
        self.repeat_guard.lock().unwrap().push(RepeatGuardFacts {
            turn_id: facts.turn_id,
            tool_id: facts.tool_id.to_owned(),
            outcome,
        });
    }
}

/// A precondition that always returns a fixed result.
pub struct FixedPrecondition {
    result: Result<(), PolicyError>,
}

impl FixedPrecondition {
    fn new(result: Result<(), PolicyError>) -> Self {
        Self { result }
    }
}

impl PreExecutionPolicy for FixedPrecondition {
    fn check(
        &self,
        _call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        self.result.clone()
    }
}

/// A fully wired gate with its broker, sender, dispatch, clock, observer, hook,
/// paths, and preconditions.
pub struct FakeDeps {
    pub gate: ToolGate,
    pub broker: Arc<ApprovalBroker>,
    pub sender: Arc<RecordingSender>,
    pub dispatch: FakeDispatch,
    pub clock: ManualClock,
    pub observer: RecordingObserver,
    dispatch_budget: Option<Box<dyn DispatchBudget>>,
    hook: Box<dyn ToolPolicyHook>,
    paths: RootsGuard,
    preconditions: FixedPrecondition,
    permissions: Option<Box<dyn PermissionEvaluator>>,
    workspace_roots: Vec<WorkspaceRoot>,
    snapshot_reads: Option<Arc<AtomicUsize>>,
    hook_fact_calls: Option<Arc<AtomicUsize>>,
    full_disk_read: bool,
}

/// Polls one gate future once with a no-op waker, so a call that must not
/// await a prompt or a deadline fails the test instead of hanging it.
fn drive(mut future: SeamFuture<'_, ToolGateOutcome>, what: &str) -> ToolGateOutcome {
    match super::poll_once(&mut future) {
        Poll::Ready(outcome) => outcome,
        Poll::Pending => panic!("{what} did not complete synchronously"),
    }
}

impl FakeDeps {
    /// How many times the gate read a rule snapshot this fixture records.
    #[must_use]
    pub fn snapshot_reads(&self) -> usize {
        self.snapshot_reads
            .as_ref()
            .map_or(0, |reads| reads.load(Ordering::SeqCst))
    }

    /// How many times the gate called the hook's fact entry point.
    #[must_use]
    pub fn hook_fact_calls(&self) -> usize {
        self.hook_fact_calls
            .as_ref()
            .map_or(0, |calls| calls.load(Ordering::SeqCst))
    }

    /// Charges every dispatch through `budget` before invoking the tool.
    #[must_use]
    pub fn with_budget(mut self, budget: Box<dyn DispatchBudget>) -> Self {
        self.dispatch_budget = Some(budget);
        self
    }

    /// Adds the rule layer the gate consults.
    #[must_use]
    pub fn with_permissions(mut self, permissions: Box<dyn PermissionEvaluator>) -> Self {
        self.permissions = Some(permissions);
        self
    }

    /// Sets the frozen full-disk read flag on the gate facts.
    #[must_use]
    pub fn with_full_disk_read(mut self, value: bool) -> Self {
        self.full_disk_read = value;
        self
    }

    /// Replaces the default [`FakeHook`] with a tool-specific hook.
    #[must_use]
    pub fn with_hook(mut self, hook: Box<dyn ToolPolicyHook>) -> Self {
        self.hook = hook;
        self
    }

    /// Installs a hardline deny set on the guard.
    #[must_use]
    pub fn with_deny_set(mut self, deny: PathDenySet) -> Self {
        self.paths =
            RootsGuard::with_deny_set(WorkspaceRoots::new(self.workspace_roots.clone()), deny);
        self
    }

    /// Runs pre-approval against these dependencies.
    ///
    /// # Errors
    ///
    /// Returns the first refusal.
    pub fn pre_approval(
        &self,
        inv: &ToolInvocation<'_>,
        abort: &AbortCell,
    ) -> Result<PreApproval, ToolFailure> {
        let deps = self.deps();
        self.gate.pre_approval(inv, &deps, abort)
    }

    fn deps(&self) -> GateDeps<'_> {
        GateDeps {
            hook: self.hook.as_ref(),
            paths: &self.paths,
            preconditions: &self.preconditions,
            dispatch: &self.dispatch,
            clock: &self.clock,
            observer: &self.observer,
            dispatch_budget: self.dispatch_budget.as_deref(),
            permissions: self.permissions.as_deref(),
            workspace_roots: &self.workspace_roots,
            add_dirs: &[],
            full_disk_read: self.full_disk_read,
        }
    }

    /// Drives the gated invocation to readiness with a no-op waker.
    pub fn invoke(&self, inv: ToolInvocation<'static>, abort: &AbortCell) -> ToolGateOutcome {
        let deps = self.deps();
        drive(self.gate.invoke(&inv, &deps, abort), "gated invocation")
    }

    /// Drives the frozen pre-approval continuation to readiness with a
    /// no-op waker.
    pub fn invoke_admitted(
        &self,
        inv: &ToolInvocation<'_>,
        pre: &PreApproval,
        abort: &AbortCell,
    ) -> ToolGateOutcome {
        let deps = self.deps();
        drive(
            self.gate.invoke_admitted(inv, pre, &deps, abort),
            "frozen continuation",
        )
    }

    /// Returns the boxed gated-invocation future for manual clock stepping.
    pub fn call<'a>(
        &'a self,
        inv: ToolInvocation<'static>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        Box::pin(async move {
            let deps = GateDeps {
                hook: self.hook.as_ref(),
                paths: &self.paths,
                preconditions: &self.preconditions,
                dispatch: &self.dispatch,
                clock: &self.clock,
                observer: &self.observer,
                dispatch_budget: self.dispatch_budget.as_deref(),
                permissions: self.permissions.as_deref(),
                workspace_roots: &self.workspace_roots,
                add_dirs: &[],
                full_disk_read: self.full_disk_read,
            };
            self.gate.invoke(&inv, &deps, abort).await
        })
    }
}

/// A `FakeDeps` with empty roots and the allow-all precondition.
pub fn fake_deps() -> FakeDeps {
    fake_deps_with_paths(Vec::new())
}

/// A `FakeDeps` whose dispatch never resolves and reports `partial` output.
pub fn fake_slow_deps(partial: impl Into<String>) -> FakeDeps {
    let mut deps = fake_deps();
    deps.dispatch = FakeDispatch::slow(partial);
    deps
}

/// A `FakeDeps` whose precondition returns `result`.
pub fn fake_deps_with_precondition(result: Result<(), PolicyError>) -> FakeDeps {
    let mut deps = fake_deps();
    deps.preconditions = FixedPrecondition::new(result);
    deps
}

/// A `FakeDeps` over the given workspace roots.
pub fn fake_deps_with_paths(roots: Vec<WorkspaceRoot>) -> FakeDeps {
    let router = Arc::new(ApprovalRouter::new());
    let sender = Arc::new(RecordingSender::new());
    let broker = Arc::new(ApprovalBroker::new(router.clone(), sender.clone()));
    let ctx = turn_context();
    router.register_approver(ctx.session_id(), 1);
    sender.wire(
        Arc::downgrade(&broker),
        Responder {
            session_id: ctx.session_id(),
            agent_id: ctx.agent_id(),
        },
    );
    let gate = ToolGate::with_parts(
        Arc::new(ApprovalCache::new()),
        broker.clone(),
        Arc::new(DenialBreaker::new()),
    );
    FakeDeps {
        gate,
        broker,
        sender,
        dispatch: FakeDispatch::default(),
        clock: ManualClock::new(),
        observer: RecordingObserver::default(),
        dispatch_budget: None,
        hook: Box::new(FakeHook),
        paths: RootsGuard::new(WorkspaceRoots::new(roots.clone())),
        preconditions: FixedPrecondition::new(Ok(())),
        permissions: None,
        workspace_roots: roots,
        snapshot_reads: None,
        hook_fact_calls: None,
        full_disk_read: false,
    }
}

/// A `FakeDeps` over the given policy hook.
pub fn fake_deps_with_hook(hook: Box<dyn ToolPolicyHook>) -> FakeDeps {
    let mut deps = fake_deps();
    deps.hook = hook;
    deps
}

/// A `FakeDeps` whose hook and rule layer count their calls.
///
/// The rule layer is present so a snapshot read is observable, and the hook
/// counts `hook_facts` directly.
pub fn fake_deps_with_hook_calls() -> FakeDeps {
    let mut deps = fake_deps();
    let hook_fact_calls = Arc::new(AtomicUsize::new(0));
    deps.hook = Box::new(CountingHook {
        inner: FakeHook,
        fact_calls: Arc::clone(&hook_fact_calls),
    });
    deps.hook_fact_calls = Some(hook_fact_calls);
    let snapshot_reads = Arc::new(AtomicUsize::new(0));
    deps.permissions = Some(Box::new(CountingPermissions {
        snapshot: PermissionSnapshot::default(),
        defaults: PermissionDefaults::default(),
        reads: Arc::clone(&snapshot_reads),
    }));
    deps.snapshot_reads = Some(snapshot_reads);
    deps
}

/// A policy granting `capabilities` under `approval_policy`.
fn policy_with_caps_and_policy(
    ctx: &TurnContext,
    capabilities: Vec<Capability>,
    approval_policy: ApprovalPolicy,
) -> ToolPolicy {
    ToolPolicy::new(
        PresetId::new(),
        1,
        capabilities,
        approval_policy,
        vec![],
        ApprovalRoute::Connection,
        60_000,
        ctx.session_id(),
        None,
        ctx.tool_policy_hash().clone(),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    )
}

/// A `ToolInvocation` with policy capabilities `[FsRead]`, empty args, and an
/// unbounded turn budget.
pub fn invocation(
    id: &str,
    spec_caps: Vec<Capability>,
    approval_policy: ApprovalPolicy,
) -> ToolInvocation<'static> {
    invocation_with_caps(
        id,
        spec_caps,
        vec![Capability::FsRead],
        approval_policy,
        serde_json::json!({}),
    )
}

/// A `ToolInvocation` over an explicit `tool_spec`, granting `policy_caps`
/// under `approval_policy` with an unbounded turn budget and empty args.
pub fn invocation_with_spec(
    tool_spec: ToolSpec,
    policy_caps: Vec<Capability>,
    approval_policy: ApprovalPolicy,
) -> ToolInvocation<'static> {
    let ctx_arc: &'static mut Arc<TurnContext> = Box::leak(Box::new(turn_context()));
    let ctx: &'static TurnContext = ctx_arc;
    let tool_spec: &'static ToolSpec = Box::leak(Box::new(tool_spec));
    let tool_policy: &'static ToolPolicy = Box::leak(Box::new(policy_with_caps_and_policy(
        ctx,
        policy_caps,
        approval_policy,
    )));
    ToolInvocation {
        call: ToolCall::new(
            ToolCallId::new(),
            tool_spec.id.clone(),
            serde_json::json!({}),
        ),
        spec: tool_spec,
        policy: tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx,
        notice: notice_for(ctx),
    }
}

/// A `ToolInvocation` with policy capabilities `[FsRead]` and the given args.
pub fn invocation_with_args(
    id: &str,
    spec_caps: Vec<Capability>,
    approval_policy: ApprovalPolicy,
    args: serde_json::Value,
) -> ToolInvocation<'static> {
    invocation_with_caps(
        id,
        spec_caps,
        vec![Capability::FsRead],
        approval_policy,
        args,
    )
}

/// A `ToolInvocation` with explicit spec capabilities, policy capabilities,
/// approval policy, and args.
pub fn invocation_with_caps(
    id: &str,
    spec_caps: Vec<Capability>,
    policy_caps: Vec<Capability>,
    approval_policy: ApprovalPolicy,
    args: serde_json::Value,
) -> ToolInvocation<'static> {
    let ctx_arc: &'static mut Arc<TurnContext> = Box::leak(Box::new(turn_context()));
    let ctx: &'static TurnContext = ctx_arc;
    let tool_spec: &'static ToolSpec = Box::leak(Box::new(spec(id, 0, spec_caps)));
    let tool_policy: &'static ToolPolicy = Box::leak(Box::new(policy_with_caps_and_policy(
        ctx,
        policy_caps,
        approval_policy,
    )));
    ToolInvocation {
        call: ToolCall::new(ToolCallId::new(), ToolId::new(id).unwrap(), args),
        spec: tool_spec,
        policy: tool_policy,
        turn_limits: Limits::new(u64::MAX, 0),
        request_limits: None,
        ctx,
        notice: notice_for(ctx),
    }
}

/// A `ToolInvocation` with explicit spec capabilities, policy capabilities,
/// approval policy, always-ask set, and args.
pub fn invocation_with_caps_and_always_ask(
    id: &str,
    spec_caps: Vec<Capability>,
    policy_caps: Vec<Capability>,
    approval_policy: ApprovalPolicy,
    always_ask: Vec<String>,
    args: serde_json::Value,
) -> ToolInvocation<'static> {
    let mut invocation =
        invocation_with_caps(id, spec_caps, policy_caps.clone(), approval_policy, args);
    let ctx: &'static TurnContext = invocation.ctx;
    let mut policy = policy_with_caps_and_policy(ctx, policy_caps, approval_policy);
    policy.always_ask = rsia_core::tools::policy::normalize_always_ask(always_ask);
    invocation.policy = Box::leak(Box::new(policy));
    invocation
}

/// The fixed approval notice used by the gate-test invocation builders.
fn notice_for(ctx: &TurnContext) -> ApprovalNotice {
    ApprovalNotice {
        session_id: ctx.session_id(),
        seq: 1,
        created_at: rsia_protocol::Timestamp::from_millis(1),
    }
}
