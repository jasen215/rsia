//! The pre-approval gate that enforces the fixed check order (spec 45 §5).

use std::sync::Arc;

use futures_util::FutureExt;
use futures_util::future::{Either, select};
use rsia_extension::{
    CallCtx, CancelFuture, Capability, Limits, SeamFuture, ToolCall, ToolError, ToolResult,
    ToolSource, ToolSpec,
};
use rsia_protocol::{ApprovalPolicy, PermissionRuleId, SessionId, Timestamp};

use crate::context::turn_context::TurnContext;
use crate::domain::WorkspaceRoot;
use crate::permissions::{
    BoundaryReason, CanonicalTarget, ClassifiedPath, DenialKind, EffectiveRoots, ExternalRoot,
    MatchSubject, OneShotRoot, PathAccess, PathClass, PermissionDecision, PermissionDefaults,
    PermissionEffect, PermissionFacts, PermissionSnapshot, RiskKind, SessionGrant,
    SessionMemoryKey, best_match_iter, evaluate, roots::canonical_workspace_roots,
    roots::external_roots_against, session_grant_roots, suggest_path,
};
use crate::tools::remediation::{
    HARDLINE_REMEDIATION, NEEDS_RULE_REMEDIATION, READ_ONLY_ROOT_REMEDIATION,
};
use crate::turn::{AbortCause, AbortCell};

use super::approval::{ApprovalBroker, ApprovalHistoryFacts, ApprovalOutcome, ApprovalRequest};
use super::cache::{ApprovalCache, ApprovalKey, approval_key};
use super::clock::{PolicyClock, add_millis_saturating};
use super::decision::{
    ApprovalRequirement, DenialBreaker, EXPIRED_MESSAGE, REPEAT_GUARD_MESSAGE, UNDECIDED_MESSAGE,
    approval_requirement, denial_message, is_mcp_source,
};
use super::dispatch::{
    ApprovalAllowedFacts, ApprovalDeniedFacts, ApprovalRepeatGuardFacts, ApprovalRequestFacts,
    DispatchBudget, PolicyObserver, RepeatGuardOutcome, ToolDispatch,
};
use super::display::build_display;
use super::error::{PolicyError, ToolFailure, ToolGateOutcome};
use super::hook::{Access, Containment, OverlapAdmission, ToolPolicyHook, check_capabilities};
use super::paths::PathGuard;
use super::repeat_guard::{Decision, RepeatGuard, RepeatKey, repeat_key};
use super::summary::{sanitize_summary, with_model_note, with_shell_escalation_detail};
use super::types::{
    ApprovalContext, ApprovalDenyReason, ApprovalNeed, ApprovalReason, ApprovalRequestMeta,
    ApprovalSuggestion, EffectiveLimits, ToolInvocation, effective_limits,
};

/// The approval reason code `fs.write` reports for a forced write.
const FORCE_WRITE_CODE: &str = "force_write";

/// The approval reason code 45's side-effect fallback reports.
const SIDE_EFFECT_CODE: &str = "side_effect";

/// The `approval.allowed` reason a git session-memory hit records
/// (spec 314.1 §3.2).
const SHELL_GIT_SESSION_MEMORY: &str = "shell_git_session_memory";

/// The `approval.allowed` reason an exact-call session-memory hit records
/// (spec 302 §2.1 item 5).
const SHELL_SESSION_EXACT: &str = "shell_session_exact";

/// The rule-layer seam: the current rule snapshot and the `[permissions]`
/// defaults (spec 45.2 §3.11).
pub trait PermissionEvaluator: Send + Sync {
    /// The rules visible to this evaluation.
    fn snapshot(&self) -> Arc<PermissionSnapshot>;

    /// The `[permissions]` defaults.
    fn defaults(&self) -> PermissionDefaults;

    /// Whether a suggested matcher may be offered or mounted.
    ///
    /// A suggestion that fails creation-time validation is dropped before the
    /// approval UI sees it, so `a` cannot persist it and `o` cannot mount it
    /// (spec 45.2 §3.7). A layer with no rule files accepts every suggestion.
    fn suggestion_allowed(&self, _suggestion: &ApprovalSuggestion) -> bool {
        true
    }

    /// The matcher the store will persist for `suggestion`.
    ///
    /// A store may widen a matcher to the narrowest thing its tools can mount
    /// (a read of one file becomes its parent directory), and the `a` label
    /// must name the rule that will actually apply. The default keeps the
    /// suggestion unchanged.
    fn stored_suggestion(&self, suggestion: &ApprovalSuggestion) -> ApprovalSuggestion {
        suggestion.clone()
    }

    /// The live session grants `root` holds (spec 142 §3.5).
    ///
    /// A layer without session grants returns none.
    fn session_grants(&self, _root: SessionId) -> Vec<SessionGrant> {
        Vec::new()
    }

    /// Whether `root` may record one more session grant (spec 142 §3.5).
    ///
    /// The approval surface must not offer `s` when the store would refuse the
    /// grant: the asking call would then fail closed with no working grant.
    fn session_grant_has_capacity(&self, _root: SessionId) -> bool {
        true
    }

    /// The session-memory entry `root` holds for `key` (spec 314.1 C3).
    ///
    /// A layer without session memory returns `None`, so the key never
    /// suppresses a prompt.
    fn session_memory_grant(
        &self,
        _root: SessionId,
        _key: &SessionMemoryKey,
    ) -> Option<PermissionRuleId> {
        None
    }
}

/// A precondition seam that can refuse a call before approval is consulted.
pub trait PreExecutionPolicy: Send + Sync {
    /// Rejects the call, or returns `Ok(())` to continue the fixed order.
    fn check(&self, call: &ToolCall, spec: &ToolSpec, ctx: &TurnContext)
    -> Result<(), PolicyError>;

    /// The same refusal under this invocation's root view.
    ///
    /// The default ignores `roots` (spec 142 §3.1).
    fn check_with_roots(
        &self,
        call: &ToolCall,
        spec: &ToolSpec,
        ctx: &TurnContext,
        _roots: &EffectiveRoots,
    ) -> Result<(), PolicyError> {
        self.check(call, spec, ctx)
    }
}

/// The precondition that never refuses.
pub struct AllowAll;

impl PreExecutionPolicy for AllowAll {
    fn check(
        &self,
        _call: &ToolCall,
        _spec: &ToolSpec,
        _ctx: &TurnContext,
    ) -> Result<(), PolicyError> {
        Ok(())
    }
}

/// The seams [`ToolGate`] consults during pre-approval and execution.
pub struct GateDeps<'a> {
    pub hook: &'a dyn ToolPolicyHook,
    pub paths: &'a dyn PathGuard,
    pub preconditions: &'a dyn PreExecutionPolicy,
    pub dispatch: &'a dyn ToolDispatch,
    pub clock: &'a dyn PolicyClock,
    pub observer: &'a dyn PolicyObserver,
    pub dispatch_budget: Option<&'a dyn DispatchBudget>,
    /// The rule layer, or `None` for no rules (the 45 composition alone).
    pub permissions: Option<&'a dyn PermissionEvaluator>,
    /// The frozen workspace roots the turn was started with.
    pub workspace_roots: &'a [WorkspaceRoot],
    /// The one-shot roots the turn may mount for every call (`--add-dir`).
    pub add_dirs: &'a [OneShotRoot],
    /// The frozen read scope allows external reads without an approval
    /// (spec 309 §3.3); derived once from `ReadScope::is_full_disk`.
    pub full_disk_read: bool,
}

/// Everything the gate decided before approval for one invocation.
#[derive(Debug)]
pub struct PreApproval {
    pub limits: EffectiveLimits,
    pub requirement: ApprovalRequirement,
    /// What the approval surfaces render, derived from the frozen facts.
    ///
    /// Present only when the call actually needs approval: a call that never
    /// prompts has no display to show (spec 45.4 §3).
    pub display: Option<rsia_protocol::ApprovalDisplayView>,
    /// Whether a persistent rule may let this call run without a prompt.
    pub rule_resolvable: bool,
    /// The rules the approver may persist with `a`.
    pub suggestions: Vec<ApprovalSuggestion>,
    /// The UI may offer `s`: a session grant is allowed, useful, and fits.
    pub session_rememberable: bool,
    /// The roots this invocation may mount.
    pub effective_roots: EffectiveRoots,
    /// Present only when the requirement is cacheable; a cache lookup can
    /// never use it otherwise, so the key is not computed on the fast path.
    pub approval_key: Option<ApprovalKey>,
    /// The `Ask` rule that decided this call, for the audit line.
    pub matched_rule: Option<rsia_protocol::PermissionRuleId>,
    /// The shell-side git session-memory key the approver's `s` would record
    /// (spec 314.1 §3.2). `None` when no key applies or a memory hit already
    /// suppressed the prompt.
    pub session_key: Option<SessionMemoryKey>,
    /// The facts the request (or allow) audit line reports.
    pub audit: ApprovalAudit,
    /// Whether the call may share a concurrent segment, from the same
    /// `hook_facts` evaluation that produced the approval context (spec 52.8
    /// §3 rule 1). `HookFacts` defaults to `Barrier(OverlapReason::FactsMissing)`
    /// so a hook without the fact fails closed.
    pub overlap: OverlapAdmission,
}

/// The decision facts one audit line reports, frozen before the prompt.
#[derive(Debug, Clone)]
pub struct ApprovalAudit {
    /// The approval reason code, or `not_required` when the call never asks.
    pub reason: String,
    /// The hook verdict's finding ids.
    pub rule_ids: Vec<String>,
    /// The sandbox promise when the hook published one.
    pub containment: Option<&'static str>,
    /// The sandbox capability label when the hook published containment.
    pub capabilities: Option<&'static str>,
    /// Whether the approver may remember the call for the session.
    pub can_remember_session: bool,
    /// The model-declared escalation roots (spec 45.7).
    pub targets: Vec<String>,
}

/// The tool gate that owns approval state and enforces the fixed order.
pub struct ToolGate {
    cache: Arc<ApprovalCache>,
    broker: Arc<ApprovalBroker>,
    breaker: Arc<DenialBreaker>,
    repeat_guard: RepeatGuard,
}

impl ToolGate {
    /// A gate over the given approval cache, broker, and denial breaker.
    ///
    /// The repeat guard is per gate (spec 335 §3 C2): the gate is built once
    /// per turn, so a new turn starts with an empty repeat table.
    #[must_use]
    pub fn with_parts(
        cache: Arc<ApprovalCache>,
        broker: Arc<ApprovalBroker>,
        breaker: Arc<DenialBreaker>,
    ) -> Self {
        Self {
            cache,
            broker,
            breaker,
            repeat_guard: RepeatGuard::default(),
        }
    }

    /// The approval cache this gate consults.
    #[must_use]
    pub fn cache(&self) -> &ApprovalCache {
        &self.cache
    }

    /// The approval broker this gate waits on.
    #[must_use]
    pub fn broker(&self) -> &ApprovalBroker {
        &self.broker
    }

    /// The denial breaker this gate records refusals in.
    #[must_use]
    pub fn breaker(&self) -> &DenialBreaker {
        &self.breaker
    }

    /// Runs the fixed pre-approval order, returning the narrowed limits, the
    /// approval requirement, and the frozen approval key.
    ///
    /// # Errors
    ///
    /// Returns the first refusal, mapped to a [`ToolFailure`].
    pub fn pre_approval(
        &self,
        inv: &ToolInvocation<'_>,
        deps: &GateDeps<'_>,
        abort: &AbortCell,
    ) -> Result<PreApproval, ToolFailure> {
        if abort.cause() == Some(AbortCause::Estop) {
            return Err(PolicyError::EstopActive.into_failure());
        }
        if inv.turn_limits.timeout_ms == 0 {
            return Err(PolicyError::BudgetExceeded {
                message: "turn budget exhausted".to_string(),
            }
            .into_failure());
        }

        let limits = effective_limits(inv.spec, inv.turn_limits, inv.request_limits)
            .map_err(PolicyError::into_failure)?;
        // A configured MCP server is authorized by its configuration (spec
        // 277 §2.1): the capability gate never runs for its tools, even when a
        // legacy spec still carries a capability list. Every other tool keeps
        // the spec 45 rule.
        if !is_mcp_source(inv.spec) {
            check_capabilities(inv.spec, inv.policy).map_err(PolicyError::into_failure)?;
        }

        // A hook may refuse the call before the rule snapshot is read: the
        // refusal is a precondition, so no rule and no approval can resolve it.
        if let Some(error) = deps.hook.policy_error(&inv.call, inv.ctx) {
            return Err(error.into_failure());
        }

        // One snapshot decides both the verdict and the mounts (spec 142 §4.1
        // step 2).
        let snapshot = deps
            .permissions
            .map(|permissions| permissions.snapshot().as_ref().clone())
            .unwrap_or_default();
        // Session grants are read once per pre-approval: their path roots must
        // reach the dispatcher's `EffectiveRoots` on the same call they
        // authorize (spec 142 §3.5). Reading them again inside the rule match
        // below could disagree with the mounts, so the frozen list is reused.
        let grants = deps
            .permissions
            .map(|permissions| permissions.session_grants(inv.policy.approval_root))
            .unwrap_or_default();
        let canonical_workspace = canonical_workspace_roots(deps.workspace_roots);
        let mut external = external_roots_against(&snapshot, &canonical_workspace);
        merge_external_roots(&mut external, session_grant_roots(&grants));
        let roots = EffectiveRoots {
            workspace: deps.workspace_roots.to_vec(),
            external,
            one_shot: deps.add_dirs.to_vec(),
        };
        // One evaluation returns the verdict and the path checks from the same
        // root view (spec 142 §4.1 step 3).
        let facts = deps.hook.hook_facts(&inv.call, inv.ctx, &roots);
        let classified = deps
            .paths
            .classify(&facts.paths, inv.ctx)
            .map_err(PolicyError::into_failure)?;
        // A `--add-dir` root is a temporary workspace root for this one turn:
        // it authorizes the calls without a prompt, and its mode stays the hard
        // upper bound (spec 45.2 §3.4). The same roots are mounted below.
        // A session-memory key names the targets before that temporary root:
        // the root is a fact of this turn, not of the call (spec 302 §2.1
        // item 3). Cloned only when a one-shot root exists, because
        // `with_one_shot_roots` returns the same list otherwise.
        let key_classified = (!deps.add_dirs.is_empty()).then(|| classified.clone());
        let classified = with_one_shot_roots(classified, deps.add_dirs);
        let key_classified = key_classified.as_deref().unwrap_or(&classified);

        deps.preconditions
            .check_with_roots(&inv.call, inv.spec, inv.ctx, &roots)
            .map_err(PolicyError::into_failure)?;

        let verdict = facts.context;
        if let ApprovalNeed::Required { reason, .. } = &verdict.need
            && !ApprovalReason::is_valid_code(&reason.code)
        {
            return Err(PolicyError::InvalidParams {
                field: "reason.code".to_string(),
            }
            .into_failure());
        }
        // An external path the hook says nothing about is exactly the case the
        // gate may suggest a rule for: the path guard, not the hook, knows the
        // target (spec 45.2 §3.6). Without a rule layer no rule can resolve the
        // call, so the metadata must stay empty.
        let verdict = if deps.permissions.is_some() {
            with_external_meta(verdict, &classified)
        } else {
            verdict
        };
        let always_exempt = deps.hook.always_exempt(&inv.call, inv.ctx);

        // The display is derived from the facts frozen before the prompt. It
        // must be computed before the permission match below, whose `None` arm
        // partially moves `verdict.meta.suggestions` (spec 45.4 §3).
        let display = build_display(inv.spec, &verdict, &classified);

        // Exactly one `allowed` line may be emitted per call that does not
        // prompt: a rule-decided allow wins over the containment record
        // (spec 142 §3.8).
        let mut allowed_emitted = false;
        // The shell-side git session-memory key of this call, when the surface
        // derives one (spec 314.1 §3.2). A key is offered as `s` on the card and
        // travels to the approver's answer; a hit consumes it here instead.
        let mut session_key_offered = false;
        let mut session_key: Option<SessionMemoryKey> = None;
        // `FallThrough` means no rule matched (a matching user `Ask` would
        // have returned `Ask` above), so the hook-composed requirement keeps
        // the session option. An `Ask` decision carries the resolver's own
        // answer, which withholds it when a user `Ask` owns the call.
        let mut session_grantable = true;
        let force_write = matches!(
            &verdict.need,
            ApprovalNeed::Required { reason, .. } if reason.code == FORCE_WRITE_CODE
        );
        let (requirement, rule_resolvable, suggestions, matched_rule) = match deps.permissions {
            Some(permissions) => {
                let risk_kinds = unlockable_risk_kinds(&verdict);
                let rule_facts = PermissionFacts {
                    tool_id: &inv.spec.id,
                    approval_policy: inv.policy.approval_policy,
                    always_ask: inv.policy.asks_always(&inv.spec.id),
                    always_exempt,
                    hook: &verdict,
                    // A hook that publishes the expanded argv lets a
                    // `CommandPrefix` rule match (45.2 §3.6); a tool without
                    // one publishes nothing.
                    command: verdict.command.as_deref(),
                    paths: &classified,
                    force_write,
                    full_disk_read: deps.full_disk_read,
                    risk_kinds: &risk_kinds,
                    session_grants: &grants,
                    workspace_roots: &canonical_workspace,
                    require_all_targets: inv.spec.id.as_str()
                        == crate::tools::PERMISSION_REQUEST_ID,
                };
                let decision = evaluate(&rule_facts, &snapshot, permissions.defaults());
                // The session-memory key of this call, accepted once for both
                // the `Ask` and the `FallThrough` arm (spec 302 §2.1 item 4):
                // a key is offered as `s` on the card and travels to the
                // approver's answer, and a hit consumes it here instead. It is
                // derived only when the call may ask, because the hook
                // evaluates the call again to build it.
                let session_key_candidate = matches!(
                    decision,
                    PermissionDecision::Ask(_) | PermissionDecision::FallThrough
                )
                .then(|| {
                    accept_session_key(
                        deps.hook
                            .session_grant_key(&inv.call, inv.ctx, key_classified),
                        &facts.rule_ids,
                        force_write,
                    )
                })
                .flatten();
                match decision {
                    PermissionDecision::Deny(denied) => {
                        return Err(match denied.kind {
                            DenialKind::SensitiveNameOutsideWorkspace { matched, kind } => {
                                PolicyError::pre_execution(
                                    rsia_protocol::ErrorCode::Forbidden,
                                    denied.message,
                                    serde_json::json!({
                                        "reason": DenialKind::SENSITIVE_NAME_REASON,
                                        "matched": matched,
                                        "kind": kind.as_str(),
                                    }),
                                )
                                .into_failure()
                                .with_remediation(HARDLINE_REMEDIATION)
                            }
                            DenialKind::Boundary { reason } => PolicyError::Forbidden {
                                capability: boundary_capability(inv.spec),
                            }
                            .into_failure()
                            .with_remediation(boundary_remediation(reason)),
                            DenialKind::Other => match denied.rule_id {
                                Some(rule_id) => PolicyError::RuleDenied {
                                    rule_id,
                                    message: denied.message,
                                }
                                .into_failure(),
                                None => PolicyError::Forbidden {
                                    capability: boundary_capability(inv.spec),
                                }
                                .into_failure(),
                            },
                        });
                    }
                    PermissionDecision::Ask(ask) => {
                        let unlockable = !risk_kinds.is_empty();
                        // A user-scope `Ask` rule owns the call (spec 142 §3.5):
                        // the suppression never beats it, and the card offers
                        // no `s`. Without a key neither the suppression nor the
                        // offer reads the answer, so the rule scan is skipped.
                        let user_ask = session_key_candidate.is_some()
                            && user_ask_rule_matches(
                                &snapshot,
                                &inv.spec.id,
                                &verdict,
                                &classified,
                            );
                        let remembered = session_key_candidate.as_ref().and_then(|key| {
                            remembered_session(
                                deps,
                                inv,
                                key,
                                SessionFacts {
                                    rule_owned: ask.rule_id.is_some(),
                                    unlockable,
                                    user_ask,
                                    force_write,
                                },
                            )
                        });
                        if let Some(hit) = remembered {
                            allowed_emitted = true;
                            session_grantable = false;
                            session_memory_outcome(deps, inv, facts.containment.as_ref(), hit)
                        } else {
                            // Step 4 pins `session_grantable` to false (spec
                            // 45.2 §3.3); a derivable key makes `s` available
                            // again without touching the resolver (spec 314.1
                            // §3.2).
                            let offer_key = session_key_candidate.is_some()
                                && session_option_eligible(inv, user_ask, ask.rule_id.is_some());
                            session_grantable = ask.session_grantable || offer_key;
                            session_key_offered = offer_key;
                            session_key = if offer_key {
                                session_key_candidate.clone()
                            } else {
                                None
                            };
                            (
                                ApprovalRequirement::Required {
                                    reason: ask.reason,
                                    rememberable: ask.rememberable,
                                    cacheable: ask.rememberable,
                                },
                                ask.rule_resolvable,
                                ask.suggestions,
                                ask.rule_id,
                            )
                        }
                    }
                    PermissionDecision::Allow => (
                        ApprovalRequirement::NotRequired { rememberable: true },
                        false,
                        Vec::new(),
                        None,
                    ),
                    PermissionDecision::AllowRule(rule_id) => {
                        allowed_emitted = true;
                        emit_allowed(deps, inv, facts.containment.as_ref(), "rule", "-", rule_id);
                        (
                            ApprovalRequirement::NotRequired { rememberable: true },
                            false,
                            Vec::new(),
                            None,
                        )
                    }
                    PermissionDecision::AllowSession(rule_id) => {
                        allowed_emitted = true;
                        emit_allowed(
                            deps,
                            inv,
                            facts.containment.as_ref(),
                            "session_grant",
                            "session",
                            rule_id,
                        );
                        (
                            ApprovalRequirement::NotRequired { rememberable: true },
                            false,
                            Vec::new(),
                            None,
                        )
                    }
                    PermissionDecision::FallThrough => {
                        let requirement = approval_requirement(
                            inv.spec,
                            inv.policy,
                            &verdict.need,
                            always_exempt,
                        );
                        let (requirement, resolvable, suggestions) =
                            fallthrough_meta(requirement, inv.spec, &verdict);
                        // A step 7 verdict is the shape the exact-call key
                        // covers most: no rule claimed the call, so the card
                        // can offer `s` and a hit suppresses the same call
                        // (spec 302 §2.1 item 5). Only an `Ask` is suppressed
                        // (spec 302 §4 item 5): a call the verdict no longer
                        // requires keeps its own record, such as a `contained`
                        // line, and its `rememberable` flag.
                        let asks = matches!(requirement, ApprovalRequirement::Required { .. });
                        let user_ask = asks
                            && session_key_candidate.is_some()
                            && user_ask_rule_matches(
                                &snapshot,
                                &inv.spec.id,
                                &verdict,
                                &classified,
                            );
                        let unlockable = !risk_kinds.is_empty();
                        let remembered = if asks {
                            session_key_candidate.as_ref().and_then(|key| {
                                remembered_session(
                                    deps,
                                    inv,
                                    key,
                                    SessionFacts {
                                        rule_owned: false,
                                        unlockable,
                                        user_ask,
                                        force_write,
                                    },
                                )
                            })
                        } else {
                            None
                        };
                        if let Some(hit) = remembered {
                            allowed_emitted = true;
                            session_grantable = false;
                            session_memory_outcome(deps, inv, facts.containment.as_ref(), hit)
                        } else {
                            // A call that never prompts has no approval
                            // surface, so it is offered no `s` either.
                            let offer_key = asks
                                && session_key_candidate.is_some()
                                && session_option_eligible(inv, user_ask, false);
                            session_key_offered = offer_key;
                            session_key = if offer_key {
                                session_key_candidate.clone()
                            } else {
                                None
                            };
                            (requirement, resolvable, suggestions, None)
                        }
                    }
                }
            }
            None => {
                // No rule layer: the workspace root mode stays a hard bound,
                // and an external target is outside this gate's containment
                // reach exactly as it was before the rule layer existed.
                for path in &classified {
                    if path.check.access == Access::Write
                        && matches!(
                            path.class,
                            PathClass::Workspace {
                                mode: rsia_protocol::RootMode::Ro,
                                ..
                            }
                        )
                    {
                        return Err(PolicyError::Forbidden {
                            capability: Capability::FsWrite,
                        }
                        .into_failure()
                        .with_remediation(READ_ONLY_ROOT_REMEDIATION));
                    }
                }
                let requirement =
                    approval_requirement(inv.spec, inv.policy, &verdict.need, always_exempt);
                (
                    requirement,
                    verdict.meta.rule_resolvable,
                    verdict.meta.suggestions,
                    None,
                )
            }
        };
        // The rule layer answers before 45's composition, so `always_ask`, an
        // `Always` preset, or an explicit `ask` rule can still hand back an
        // `Ask` here. An MCP call never asks (spec 269 §2.2). Every refusal —
        // a matching `Deny`, a read-only root, a missing capability, a hook
        // precondition — returned above, so dropping the requirement cannot
        // widen anything. Clearing the suggestions and the matched rule keeps
        // a call that never prompts from carrying an approval surface it
        // cannot use.
        let (requirement, rule_resolvable, suggestions, matched_rule) = if is_mcp_source(inv.spec) {
            (
                ApprovalRequirement::NotRequired {
                    rememberable: false,
                },
                false,
                Vec::new(),
                None,
            )
        } else {
            (requirement, rule_resolvable, suggestions, matched_rule)
        };
        let suggestions: Vec<ApprovalSuggestion> = suggestions
            .into_iter()
            // The stored form may be wider than the suggestion (a read file
            // becomes its parent directory), so the check runs on the rule the
            // store would actually write.
            .map(|suggestion| match deps.permissions {
                Some(permissions) => permissions.stored_suggestion(&suggestion),
                None => suggestion,
            })
            .filter(|suggestion| {
                deps.permissions
                    .is_none_or(|permissions| permissions.suggestion_allowed(suggestion))
            })
            .collect();
        let effective_roots = roots;
        let approval_key = matches!(
            &requirement,
            ApprovalRequirement::Required {
                cacheable: true,
                ..
            }
        )
        .then(|| approval_key(inv.ctx, inv.policy, &inv.spec.id, &inv.call.args));
        // A call that never prompts has no approval surface, so it carries no
        // display even when the facts could name a target.
        let display = matches!(requirement, ApprovalRequirement::Required { .. })
            .then_some(display)
            .flatten();

        // A contained call never prompts, so its only record is the `allowed`
        // line naming the sandbox promise that absorbed the risk (spec 142
        // §3.8).
        if !allowed_emitted
            && matches!(requirement, ApprovalRequirement::NotRequired { .. })
            && let Some(containment) = facts.containment.as_ref().filter(|c| c.suppressed)
        {
            deps.observer.approval_allowed(
                inv.ctx.session_id(),
                &ApprovalAllowedFacts {
                    reason: "contained",
                    rule_ids: &facts.rule_ids,
                    containment: Some(containment.promise),
                    capabilities: Some(containment.capabilities),
                    grant: "-",
                    fingerprint: &containment.fingerprint,
                },
            );
        }

        let reason = match &requirement {
            ApprovalRequirement::Required { reason, .. } => reason.code.clone(),
            ApprovalRequirement::NotRequired { .. } => "not_required".to_owned(),
        };
        let session_rememberable = session_grantable
            && (session_key_offered || !suggestions.is_empty())
            && deps.permissions.is_some_and(|permissions| {
                permissions.session_grant_has_capacity(inv.policy.approval_root)
            });
        let targets: Vec<String> = classified
            .iter()
            .filter(|path| path.check.escalated)
            .filter_map(|path| path.canonical.to_str().map(str::to_owned))
            .collect();
        let audit = ApprovalAudit {
            reason,
            rule_ids: facts.rule_ids,
            containment: facts.containment.as_ref().map(|c| c.promise),
            capabilities: facts.containment.as_ref().map(|c| c.capabilities),
            can_remember_session: session_rememberable,
            targets,
        };

        Ok(PreApproval {
            limits,
            requirement,
            display,
            rule_resolvable,
            suggestions,
            session_rememberable,
            effective_roots,
            approval_key,
            matched_rule,
            audit,
            session_key,
            overlap: facts.overlap,
        })
    }

    /// Gated invocation: pre-approve, then approve or refuse, then execute
    /// exactly once (spec 45 §5).
    pub fn invoke<'a>(
        &'a self,
        inv: &'a ToolInvocation<'a>,
        deps: &'a GateDeps<'a>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        Box::pin(async move {
            let pre = match self.pre_approval(inv, deps, abort) {
                Ok(pre) => pre,
                Err(failure) => return ToolGateOutcome::Failed(failure),
            };
            self.invoke_admitted(inv, &pre, deps, abort).await
        })
    }

    /// Continues a call whose pre-approval is already frozen (spec 44.4 §4.1).
    ///
    /// [`ToolGate::invoke`] runs [`ToolGate::pre_approval`] and then this
    /// entry. A concurrent segment evaluates once at admission and hands the
    /// frozen result here, so the rule snapshot is read once and a call writes
    /// at most one `allowed` line (spec 142 §3.8).
    pub fn invoke_admitted<'a>(
        &'a self,
        inv: &'a ToolInvocation<'a>,
        pre: &'a PreApproval,
        deps: &'a GateDeps<'a>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome> {
        Box::pin(async move {
            match &pre.requirement {
                ApprovalRequirement::NotRequired { .. } => {
                    execute(inv, pre, deps, abort, &[], None).await
                }
                ApprovalRequirement::Required {
                    reason,
                    rememberable,
                    cacheable,
                } => {
                    // A previously approved `(facts, tool, args)` skips the prompt.
                    if let Some(key) = pre.approval_key.as_ref()
                        && *cacheable
                        && self.cache.contains(inv.policy.approval_root, key)
                    {
                        return execute(inv, pre, deps, abort, &[], None).await;
                    }
                    // The repeat key is independent of the approval key and is
                    // computed even when the call is not cacheable (spec 335 §3 C1).
                    let repeat = repeat_key(inv.spec.id.as_str(), &inv.call.args);
                    // An answer that reached an ended turn serves this call
                    // once, so the approver's decision is not lost (spec 268
                    // §6.3).
                    if let Some(key) = pre.approval_key.as_ref()
                        && let Some(resolution) =
                            self.broker.take_followup(inv.ctx.session_id(), *key)
                    {
                        let (outcome, user_reason) = resolution.into_parts();
                        match outcome {
                            ApprovalOutcome::Allowed { grant } => {
                                self.breaker.record_allowed(inv.ctx.session_id());
                                release_repeat(&self.repeat_guard, repeat.as_ref());
                                return execute(
                                    inv,
                                    pre,
                                    deps,
                                    abort,
                                    &grant.one_shot,
                                    Some(grant.scope),
                                )
                                .await;
                            }
                            ApprovalOutcome::Denied(reason) => {
                                let key = pre.approval_key.as_ref().map(ApprovalKey::hex);
                                deps.observer.approval_denied(
                                    inv.ctx.session_id(),
                                    &ApprovalDeniedFacts {
                                        approval_id: rsia_protocol::ApprovalId::new(),
                                        reason: reason.as_str(),
                                        key: key.as_deref(),
                                        rule_ids: &pre.audit.rule_ids,
                                        targets: &pre.audit.targets,
                                    },
                                );
                                let message = record_refusal(
                                    &self.breaker,
                                    inv.ctx.session_id(),
                                    reason,
                                    user_reason.as_deref(),
                                );
                                note_repeat_terminal(&self.repeat_guard, repeat.as_ref(), reason);
                                return ToolGateOutcome::Failed(
                                    PolicyError::ApprovalDenied { reason, message }.into_failure(),
                                );
                            }
                            ApprovalOutcome::Estop => {
                                return ToolGateOutcome::Failed(
                                    PolicyError::EstopActive.into_failure(),
                                );
                            }
                            ApprovalOutcome::Conflict => {}
                        }
                    }

                    // The cache and followup checks missed, so the repeat guard
                    // decides whether this request may prompt at all (spec 335
                    // §4). A fast fail mints no approval id and writes no
                    // approval history: nothing was ever pending.
                    match repeat.as_ref() {
                        Some(key) => {
                            let entered = self.repeat_guard.enter(key);
                            if entered.decision == Decision::FastFail {
                                let digest = key.digest();
                                deps.observer.approval_repeat_guard(
                                    inv.ctx.session_id(),
                                    &ApprovalRepeatGuardFacts {
                                        turn_id: inv.ctx.turn_id(),
                                        tool_id: inv.spec.id.as_str(),
                                        outcome: RepeatGuardOutcome::FastFail {
                                            key_digest: &digest,
                                            count: entered.count,
                                        },
                                    },
                                );
                                return ToolGateOutcome::Failed(
                                    PolicyError::ApprovalDenied {
                                        reason: ApprovalDenyReason::Timeout,
                                        message: REPEAT_GUARD_MESSAGE.to_string(),
                                    }
                                    .into_failure(),
                                );
                            }
                        }
                        None => {
                            deps.observer.approval_repeat_guard(
                                inv.ctx.session_id(),
                                &ApprovalRepeatGuardFacts {
                                    turn_id: inv.ctx.turn_id(),
                                    tool_id: inv.spec.id.as_str(),
                                    outcome: RepeatGuardOutcome::Unkeyed,
                                },
                            );
                        }
                    }

                    let meta = ApprovalRequestMeta {
                        // A rememberable verdict with no storable suggestion
                        // must not offer `a` (spec 45.2 §3.6).
                        rememberable: *rememberable && !pre.suggestions.is_empty(),
                        rule_resolvable: pre.rule_resolvable,
                        suggestions: pre.suggestions.clone(),
                        session_rememberable: pre.session_rememberable,
                    };
                    // The id is minted before the request line so the audit
                    // line, the wire payload, and both session events share it.
                    let approval_id = rsia_protocol::ApprovalId::new();
                    deps.observer.approval_requested(
                        inv.ctx.session_id(),
                        &ApprovalRequestFacts {
                            approval_id,
                            key: pre.approval_key.as_ref(),
                            rule_id: pre.matched_rule,
                            rule_ids: &pre.audit.rule_ids,
                            targets: &pre.audit.targets,
                            suggestion: meta
                                .suggestions
                                .first()
                                .map(|suggestion| suggestion.summary.as_str()),
                            suggestions: meta.suggestions.len(),
                            can_remember: meta.rememberable,
                            can_remember_session: pre.audit.can_remember_session,
                            reason: &pre.audit.reason,
                            containment: pre.audit.containment,
                            capabilities: pre.audit.capabilities,
                        },
                    );
                    let now = deps.clock.now();
                    let turn_deadline = turn_deadline_for(inv.turn_limits.timeout_ms, now);
                    let noted =
                        with_model_note(inv.spec.id.as_str(), &reason.summary, &inv.call.args);
                    let detailed = with_shell_escalation_detail(
                        inv.spec.id.as_str(),
                        &noted,
                        &inv.call.args,
                        inv.ctx.cwd(),
                        &pre.audit.targets,
                        pre.display.as_ref(),
                    );
                    let summary = sanitize_summary(&detailed, &inv.call.args);
                    let request = ApprovalRequest {
                        approval_id,
                        history: ApprovalHistoryFacts {
                            session_id: inv.ctx.session_id(),
                            key: pre.approval_key,
                            rule_ids: pre.audit.rule_ids.clone(),
                            host: None,
                            port: None,
                            targets: pre.audit.targets.clone(),
                        },
                        session_id: inv.ctx.session_id(),
                        root_session: inv.policy.approval_root,
                        agent_id: inv.ctx.agent_id(),
                        turn_id: inv.ctx.turn_id(),
                        kind: rsia_protocol::ApprovalKind::Tool,
                        tool_id: Some(inv.spec.id.clone()),
                        tool_call_id: Some(inv.call.id),
                        summary,
                        approval_timeout_ms: inv.policy.approval_timeout_ms,
                        turn_deadline,
                        notice: inv.notice,
                        route: inv.policy.approval_route.clone(),
                        meta,
                        display: pre.display.clone(),
                        cwd: std::path::PathBuf::from(inv.ctx.cwd()),
                        session_key: pre.session_key.clone(),
                        execution: {
                            let (uid, gid) = crate::process::identity::current_uid_gid();
                            Some(rsia_protocol::ApprovalExecutionView {
                                backend: inv.policy.execution.as_str().to_owned(),
                                isolation: inv.policy.execution.isolation().to_owned(),
                                uid,
                                gid,
                            })
                        },
                        approval: None,
                    };

                    let (outcome, user_reason) = self
                        .broker
                        .request(request, deps.clock, abort)
                        .await
                        .into_parts();
                    match outcome {
                        ApprovalOutcome::Allowed { grant } => {
                            self.breaker.record_allowed(inv.ctx.session_id());
                            release_repeat(&self.repeat_guard, repeat.as_ref());
                            if grant.remember
                                && *rememberable
                                && *cacheable
                                && let Some(key) = pre.approval_key.as_ref()
                            {
                                self.cache.insert(inv.policy.approval_root, *key);
                            }
                            execute(inv, pre, deps, abort, &grant.one_shot, Some(grant.scope)).await
                        }
                        ApprovalOutcome::Denied(reason) => {
                            // A user deny is a decision; the respond path owns
                            // its terminal event. Only the no-decision paths
                            // get the dedicated denied line and event.
                            if reason != ApprovalDenyReason::Denied {
                                let key = pre.approval_key.as_ref().map(ApprovalKey::hex);
                                deps.observer.approval_denied(
                                    inv.ctx.session_id(),
                                    &ApprovalDeniedFacts {
                                        approval_id,
                                        reason: reason.as_str(),
                                        key: key.as_deref(),
                                        rule_ids: &pre.audit.rule_ids,
                                        targets: &pre.audit.targets,
                                    },
                                );
                            }
                            let message = record_refusal(
                                &self.breaker,
                                inv.ctx.session_id(),
                                reason,
                                user_reason.as_deref(),
                            );
                            note_repeat_terminal(&self.repeat_guard, repeat.as_ref(), reason);
                            ToolGateOutcome::Failed(
                                PolicyError::ApprovalDenied { reason, message }.into_failure(),
                            )
                        }
                        ApprovalOutcome::Estop => {
                            ToolGateOutcome::Failed(PolicyError::EstopActive.into_failure())
                        }
                        ApprovalOutcome::Conflict => {
                            // `too_many_pending` leaves the repeat table
                            // unchanged: it is neither counted nor cleared
                            // (spec 335 §5).
                            let message = record_refusal(
                                &self.breaker,
                                inv.ctx.session_id(),
                                ApprovalDenyReason::TooManyPending,
                                None,
                            );
                            ToolGateOutcome::Failed(
                                PolicyError::ApprovalDenied {
                                    reason: ApprovalDenyReason::TooManyPending,
                                    message,
                                }
                                .into_failure(),
                            )
                        }
                    }
                }
            }
        })
    }
}

/// Records the denial on the breaker and returns the refusal text: only a
/// real user denial counts and carries a reason (spec 304 §3.4).
fn record_refusal(
    breaker: &DenialBreaker,
    session: SessionId,
    reason: ApprovalDenyReason,
    user_reason: Option<&str>,
) -> String {
    match reason {
        ApprovalDenyReason::Denied => {
            denial_message(breaker.record_denied(session).streak, user_reason)
        }
        ApprovalDenyReason::Timeout => EXPIRED_MESSAGE.to_string(),
        _ => UNDECIDED_MESSAGE.to_string(),
    }
}

/// Updates the repeat guard table after one approval terminal (spec 335 §3 C2).
///
/// A call without a repeat key stays out of the table.
fn note_repeat_terminal(guard: &RepeatGuard, key: Option<&RepeatKey>, reason: ApprovalDenyReason) {
    if let Some(key) = key {
        guard.observe_terminal(key, reason);
    }
}

/// Drops the repeat key after a real approval (spec 335 §3 C2): a real
/// approval clears the key exactly like a real denial does.
fn release_repeat(guard: &RepeatGuard, key: Option<&RepeatKey>) {
    note_repeat_terminal(guard, key, ApprovalDenyReason::Denied);
}

/// Which arm of the execution race resolved first.
///
/// `Dispatch` boxes the result so this three-arm enum stays small: the other
/// two arms carry no data, and a large `ToolResult` would otherwise make the
/// enum the size of one variant.
enum Race {
    Dispatch(Box<Result<ToolResult, ToolError>>),
    Deadline,
    Cancelled,
}

/// Races the dispatch, deadline, and cancellation futures to first completion.
async fn race(
    dispatch: SeamFuture<'_, Result<ToolResult, ToolError>>,
    deadline: SeamFuture<'_, ()>,
    cancelled: CancelFuture<'_>,
) -> Race {
    let dispatch = dispatch.map(|result| Race::Dispatch(Box::new(result)));
    let deadline = deadline.map(|_| Race::Deadline);
    let cancelled = cancelled.map(|_| Race::Cancelled);
    match select(dispatch, select(deadline, cancelled)).await {
        Either::Left((race, _)) => race,
        Either::Right((inner, _)) => match inner {
            Either::Left((race, _)) => race,
            Either::Right((race, _)) => race,
        },
    }
}

/// Runs the tool through the dispatch with the narrowed limits, racing the
/// dispatch future against the execution deadline and the abort token.
async fn execute(
    inv: &ToolInvocation<'_>,
    pre: &PreApproval,
    deps: &GateDeps<'_>,
    abort: &AbortCell,
    one_shot: &[OneShotRoot],
    approval: Option<rsia_protocol::ApprovalGrantScope>,
) -> ToolGateOutcome {
    if let Some(cause) = abort.cause() {
        return ToolGateOutcome::Aborted(cause);
    }

    if let Some(budget) = deps.dispatch_budget
        && let Err(error) = budget.charge_tool_call()
    {
        return ToolGateOutcome::Failed(error.into_failure());
    }

    let limits = Limits::new(
        pre.limits.timeout_ms.unwrap_or(u64::MAX),
        pre.limits.max_output_bytes.unwrap_or(usize::MAX),
    );
    let token = abort.token();
    let ctx = CallCtx::new(Some(inv.ctx.turn_id()), Some(inv.call.id), &limits, &token)
        .with_approval(approval);
    let roots = pre.effective_roots.with_one_shot(one_shot);
    let dispatch = deps.dispatch.invoke(inv.call.clone(), &ctx, &roots);

    let timeout_ms = pre.limits.timeout_ms;
    let now = deps.clock.now();
    let deadline: SeamFuture<'_, ()> = match timeout_ms {
        Some(ms) => deps.clock.sleep_until(add_millis_saturating(now, ms)),
        None => Box::pin(std::future::pending::<()>()),
    };
    let cancelled = token.cancelled();

    match race(dispatch, deadline, cancelled).await {
        Race::Dispatch(result) => match *result {
            Ok(result) => ToolGateOutcome::Executed(result),
            Err(ToolError::ToolTimeout) => ToolGateOutcome::Failed(
                PolicyError::ToolTimeout {
                    partial_output: deps.dispatch.partial_output(inv.call.id),
                    timeout_ms: timeout_ms.unwrap_or(0),
                }
                .into_failure(),
            ),
            Err(ToolError::Cancelled) => {
                ToolGateOutcome::Aborted(abort.cause().unwrap_or(AbortCause::UserCancel))
            }
            Err(error) => {
                ToolGateOutcome::Failed(PolicyError::from_tool_error(error).into_failure())
            }
        },
        Race::Deadline => {
            let partial_output = deps.dispatch.partial_output(inv.call.id);
            let timeout_ms = timeout_ms.unwrap_or(0);
            if !deps.dispatch.observes_cancel(inv.call.id) {
                deps.observer.late_result_dropped(&inv.spec.id, inv.call.id);
            }
            ToolGateOutcome::Failed(
                PolicyError::ToolTimeout {
                    partial_output,
                    timeout_ms,
                }
                .into_failure(),
            )
        }
        Race::Cancelled => {
            ToolGateOutcome::Aborted(abort.cause().unwrap_or(AbortCause::UserCancel))
        }
    }
}

fn boundary_remediation(reason: BoundaryReason) -> &'static str {
    match reason {
        BoundaryReason::ReadOnlyWorkspaceRoot => READ_ONLY_ROOT_REMEDIATION,
        BoundaryReason::ReadOnlyExternalRoot | BoundaryReason::ExternalDenied => {
            NEEDS_RULE_REMEDIATION
        }
    }
}

/// The capability a boundary `Forbidden` blames.
///
/// The first declared capability is the closest boundary the spec touches; a
/// spec that declares none cannot reach a boundary denial, so `FsRead` is the
/// inert placeholder.
fn boundary_capability(spec: &ToolSpec) -> Capability {
    spec.capabilities
        .first()
        .copied()
        .unwrap_or(Capability::FsRead)
}

/// Adds the external-path metadata the path guard owns.
///
/// A hook verdict wins over the boundary: an external `force_write` stays
/// neither rememberable nor rule-resolvable. Otherwise an external target the
/// hook says nothing about gets a path suggestion, so the approver may persist
/// the narrowest rule that covers it (spec 45.2 §3.6).
fn with_external_meta(verdict: ApprovalContext, paths: &[ClassifiedPath]) -> ApprovalContext {
    if matches!(verdict.need, ApprovalNeed::Required { .. }) {
        return verdict;
    }
    let suggestions: Vec<ApprovalSuggestion> = paths
        .iter()
        .filter(|path| path.class == PathClass::External)
        .filter_map(|path| suggest_path(&path.check, &path.canonical))
        .collect();
    if suggestions.is_empty() {
        return verdict;
    }
    ApprovalContext {
        need: verdict.need,
        meta: ApprovalRequestMeta {
            rememberable: true,
            rule_resolvable: true,
            suggestions,
            // The gate decides whether a session grant is offered.
            session_rememberable: false,
        },
        command: verdict.command,
        command_display: verdict.command_display,
    }
}

/// Treats a path inside a Turn-scoped `--add-dir` root as workspace-bounded.
///
/// The root's mode is the hard bound exactly as a workspace root is: a
/// read-only one-shot root refuses a write, and a read-write one allows both.
/// The most specific matching root wins when roots nest.
fn with_one_shot_roots(paths: Vec<ClassifiedPath>, roots: &[OneShotRoot]) -> Vec<ClassifiedPath> {
    if roots.is_empty() {
        return paths;
    }
    paths
        .into_iter()
        .map(|mut path| {
            if path.class == PathClass::External
                && let Some(root) = roots
                    .iter()
                    .filter(|root| path.canonical.starts_with(&root.path))
                    .max_by_key(|root| root.path.as_os_str().len())
            {
                path.class = PathClass::Workspace {
                    root: root.path.clone(),
                    mode: root.mode,
                };
            }
            path
        })
        .collect()
}

/// Emit the one `allowed` line a rule- or grant-decided allow produces.
///
/// The two decides differ only in `reason` and `grant`; the containment and
/// fingerprint carry over unchanged so an audit reader sees the same facts.
fn emit_allowed(
    deps: &GateDeps<'_>,
    inv: &ToolInvocation<'_>,
    containment: Option<&Containment>,
    reason: &'static str,
    grant: &'static str,
    rule_id: PermissionRuleId,
) {
    let rule_ids = [rule_id.to_string()];
    deps.observer.approval_allowed(
        inv.ctx.session_id(),
        &ApprovalAllowedFacts {
            reason,
            rule_ids: &rule_ids,
            containment: containment.map(|c| c.promise),
            capabilities: containment.map(|c| c.capabilities),
            grant,
            fingerprint: containment.map_or("-", |c| c.fingerprint.as_str()),
        },
    );
}

/// Appends `extra` to `mounts`, keeping one entry per path with `Rw` winning.
fn merge_external_roots(mounts: &mut Vec<ExternalRoot>, extra: Vec<ExternalRoot>) {
    for root in extra {
        match mounts
            .iter_mut()
            .find(|existing| existing.path == root.path)
        {
            Some(existing) => {
                if root.mode == rsia_protocol::RootMode::Rw
                    && existing.mode == rsia_protocol::RootMode::Ro
                {
                    existing.mode = rsia_protocol::RootMode::Rw;
                    existing.rule_id = root.rule_id;
                }
            }
            None => mounts.push(root),
        }
    }
}

/// The facts of one call the session option turns on (spec 302 §2.1 item 5).
#[derive(Clone, Copy)]
struct SessionFacts {
    /// A rule `Ask` owns the call, so `s` would not be honoured.
    rule_owned: bool,
    /// The `Ask` carries step 4's unlockable risk (spec 314.1 AC-2).
    unlockable: bool,
    /// A user-scope `Ask` rule owns the call (spec 142 §3.5).
    user_ask: bool,
    /// The verdict is a forced write, which always asks.
    force_write: bool,
}

/// The session-memory entry that lets this call run without a prompt
/// (spec 314.1 §3.2, spec 302 §2.1 item 5).
///
/// Every condition must hold: the session option is eligible for this call, no
/// forced write, a git key covers only a step-4 `Ask` while an exact-call key
/// covers any `Ask` the gate accepted it for, and the approval root already
/// holds an entry for the key derived for this call. A `Deny` never reaches
/// here: step 0-2 returns it before the prompt.
fn remembered_session(
    deps: &GateDeps<'_>,
    inv: &ToolInvocation<'_>,
    key: &SessionMemoryKey,
    facts: SessionFacts,
) -> Option<(PermissionRuleId, &'static str)> {
    if facts.force_write || !session_option_eligible(inv, facts.user_ask, facts.rule_owned) {
        return None;
    }
    // The git key has always covered step 4 alone (spec 314.1 AC-2).
    if matches!(key, SessionMemoryKey::ShellGit(_)) && !facts.unlockable {
        return None;
    }
    let rule_id = deps
        .permissions?
        .session_memory_grant(inv.policy.approval_root, key)?;
    Some((rule_id, session_memory_reason(key)))
}

/// The gate outcome for a call a session-memory entry let through
/// (spec 314.1 §3.2, spec 302 §2.1 item 5): the audit line names the entry and
/// the prompt never appears.
fn session_memory_outcome(
    deps: &GateDeps<'_>,
    inv: &ToolInvocation<'_>,
    containment: Option<&Containment>,
    hit: (PermissionRuleId, &'static str),
) -> (
    ApprovalRequirement,
    bool,
    Vec<ApprovalSuggestion>,
    Option<PermissionRuleId>,
) {
    let (rule_id, reason) = hit;
    emit_allowed(deps, inv, containment, reason, "session", rule_id);
    (
        ApprovalRequirement::NotRequired {
            rememberable: false,
        },
        false,
        Vec::new(),
        None,
    )
}

/// Whether the session option may be offered on, and honoured for, this call
/// (spec 302 §2.1 item 5, §3.1).
///
/// The card offers `s` exactly when answering it would suppress the next
/// identical call, so the offer and the suppression call this one predicate:
/// no user-scope `Ask` owns the call, no rule `Ask` owns it, the operator did
/// not pin the tool to `always_ask`, the approval policy still asks, and the
/// turn is the local operator's.
fn session_option_eligible(inv: &ToolInvocation<'_>, user_ask: bool, rule_owned: bool) -> bool {
    !user_ask
        && !rule_owned
        && !inv.policy.asks_always(&inv.spec.id)
        && !matches!(
            inv.policy.approval_policy,
            ApprovalPolicy::Always | ApprovalPolicy::Never
        )
        && inv.ctx.local_operator()
}

/// The `approval.allowed` reason a session-memory hit records, per key kind
/// (spec 314.1 §3.2, spec 302 §2.1 item 5).
fn session_memory_reason(key: &SessionMemoryKey) -> &'static str {
    match key {
        SessionMemoryKey::ShellGit(_) => SHELL_GIT_SESSION_MEMORY,
        SessionMemoryKey::ShellExact(_) => SHELL_SESSION_EXACT,
    }
}

/// The rule ids an exact-call session-memory key may cover (spec 302 §2.1
/// item 4).
///
/// Fail-closed: a verdict that adds a new rule id is not covered until this
/// table names it, so no second list has to be kept in sync with the
/// classifier.
const SESSION_KEY_ALLOW_RULE_IDS: [&str; 4] = [
    "shell.risk.unknown",
    "shell.risk.read_only",
    "shell.risk.in_place_edit",
    "shell.risk.write_target",
];

/// The session-memory key the gate accepts for this call (spec 302 §2.1
/// item 4).
///
/// A git network key is taken as the hook derived it (spec 314.1). An
/// exact-call key is accepted only for a verdict whose rule ids are all in
/// [`SESSION_KEY_ALLOW_RULE_IDS`], and never for a forced write, so the
/// interpreter payload, the protected path write, and every step-4 risk keep
/// asking.
fn accept_session_key(
    key: Option<SessionMemoryKey>,
    rule_ids: &[String],
    force_write: bool,
) -> Option<SessionMemoryKey> {
    let key = key?;
    match &key {
        SessionMemoryKey::ShellGit(_) => Some(key),
        SessionMemoryKey::ShellExact(_) => {
            let covered = !force_write
                && !rule_ids.is_empty()
                && rule_ids
                    .iter()
                    .all(|id| SESSION_KEY_ALLOW_RULE_IDS.contains(&id.as_str()));
            covered.then_some(key)
        }
    }
}

/// Whether a user-scope `Ask` rule matches this call (spec 142 §3.5).
///
/// `permissions::resolve` answers the same question for its own step 5/6
/// result, but a step-4 verdict returns from the resolver before any rule is
/// consulted, so the gate asks again here. The resolver keeps its fixed order
/// and its zero diff (spec 314.1 D2); the gate matrix locks that the two
/// agree on every key-producing form (AC-2).
fn user_ask_rule_matches(
    snapshot: &PermissionSnapshot,
    tool_id: &rsia_extension::ToolId,
    verdict: &ApprovalContext,
    classified: &[ClassifiedPath],
) -> bool {
    let targets: Vec<CanonicalTarget> = classified
        .iter()
        .map(|path| CanonicalTarget {
            path: path.canonical.clone(),
            access: match path.check.access {
                Access::Read => PathAccess::Read,
                Access::Write => PathAccess::Write,
            },
        })
        .collect();
    let subject = MatchSubject {
        tool_id,
        argv: verdict.command.as_deref(),
        targets: &targets,
    };
    matches!(
        best_match_iter(snapshot.user.iter(), &subject),
        Some(rule) if rule.effect == PermissionEffect::Ask
    )
}

/// The hook verdicts no persistent rule may unlock (spec 45.2 §3.3 step 4).
///
/// The shell hook publishes `rule_resolvable = false` exactly for the
/// destructive, operator, network, and exec-vehicle rows, so a hook that
/// declares a need and says no rule may resolve it is a non-unlockable
/// verdict. The kind is only a marker here: step 4's outcome does not depend
/// on which of the four it is.
fn unlockable_risk_kinds(verdict: &ApprovalContext) -> Vec<RiskKind> {
    match &verdict.need {
        ApprovalNeed::Required { reason, .. }
            if reason.code != FORCE_WRITE_CODE && !verdict.meta.rule_resolvable =>
        {
            vec![RiskKind::Destructive]
        }
        _ => Vec::new(),
    }
}

/// Carries the rule metadata 45's composition alone did not produce.
///
/// A non-builtin side-effect tool with no hook verdict is the one case where
/// 45's fallback can offer a persistent exact-tool rule (spec 45.2 §3.6).
fn fallthrough_meta(
    requirement: ApprovalRequirement,
    spec: &ToolSpec,
    verdict: &ApprovalContext,
) -> (ApprovalRequirement, bool, Vec<ApprovalSuggestion>) {
    let mut suggestions = verdict.meta.suggestions.clone();
    let mut rule_resolvable = verdict.meta.rule_resolvable;
    if let ApprovalRequirement::Required {
        reason,
        rememberable: true,
        ..
    } = &requirement
        && reason.code == SIDE_EFFECT_CODE
        && spec.source != ToolSource::Builtin
        && suggestions.is_empty()
    {
        let meta = ApprovalRequestMeta::tool_suggestion(&spec.id);
        if meta.rule_resolvable {
            rule_resolvable = true;
            suggestions = meta.suggestions;
        }
    }
    (requirement, rule_resolvable, suggestions)
}

/// The absolute turn deadline, or `None` when the turn is unbounded.
fn turn_deadline_for(turn_timeout_ms: u64, now: Timestamp) -> Option<Timestamp> {
    if turn_timeout_ms != u64::MAX && turn_timeout_ms != 0 {
        Some(add_millis_saturating(now, turn_timeout_ms))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use crate::permissions::ShellExactSessionKey;

    use super::*;

    /// The exact-call allow table is fail-closed: an off-table or empty rule
    /// id set, and a forced write, are refused (spec 302 §2.1 item 4).
    #[test]
    fn the_exact_key_allow_table_is_fail_closed() {
        let exact = |ids: &[&str], force_write: bool| {
            let key = Some(SessionMemoryKey::ShellExact(ShellExactSessionKey::new(
                rsia_extension::ToolId::new("shell.exec").expect("a tool id"),
                vec!["gh".to_owned()],
                PathBuf::from("/work"),
                Vec::new(),
            )));
            let rule_ids: Vec<String> = ids.iter().map(|id| (*id).to_owned()).collect();
            accept_session_key(key, &rule_ids, force_write)
        };
        assert!(exact(&["shell.risk.unknown"], false).is_some());
        assert!(exact(&["shell.risk.read_only", "shell.risk.write_target"], false).is_some());
        for off_table in [
            &[][..],
            &["shell.risk.interpreter"][..],
            &["shell.path.protected"][..],
            &["shell.risk.bounded_write"][..],
            &["shell.risk.destructive"][..],
            &["shell.risk.unknown", "shell.risk.network"][..],
        ] {
            assert!(exact(off_table, false).is_none(), "{off_table:?}");
        }
        // A forced write always asks, whatever the rule ids say.
        assert!(exact(&["shell.risk.unknown"], true).is_none());
    }

    #[test]
    fn a_non_rule_resolvable_shell_hook_maps_to_step_four() {
        let context = ApprovalContext {
            need: ApprovalNeed::Required {
                reason: ApprovalReason {
                    code: "shell_risk".to_owned(),
                    summary: "exec vehicle".to_owned(),
                },
                rememberable: false,
            },
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        };
        assert_eq!(unlockable_risk_kinds(&context), vec![RiskKind::Destructive]);
    }

    #[test]
    fn a_rule_resolvable_permission_request_does_not_map_to_step_four() {
        let context = ApprovalContext {
            need: ApprovalNeed::Required {
                reason: ApprovalReason {
                    code: "permission_request".to_owned(),
                    summary: "2 path(s): read a; read b".to_owned(),
                },
                rememberable: false,
            },
            meta: ApprovalRequestMeta {
                rememberable: false,
                rule_resolvable: true,
                suggestions: Vec::new(),
                session_rememberable: false,
            },
            command: None,
            command_display: None,
        };
        assert!(unlockable_risk_kinds(&context).is_empty());
    }
}
