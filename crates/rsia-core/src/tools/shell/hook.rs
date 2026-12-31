//! The `shell.exec` p45 policy hook (spec 52 rule 10, 45.2 §3.6).

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_extension::ToolCall;

use crate::context::turn_context::TurnContext;
use crate::permissions::{
    EffectiveRoots, RiskKind, SuggestInput, suggest_command_from, suggest_known_cli,
};
use crate::tools::policy::hook::{
    Access as HookAccess, Containment, HookFacts, PathCheck, ToolPolicyHook,
};
use crate::tools::policy::types::{
    ApprovalContext, ApprovalNeed, ApprovalReason, ApprovalRequestMeta, ApprovalSuggestion,
};

use super::audit::fingerprint;
use super::containment::leading_kind;
use super::policy::{HOST_GIT_OVER_SSH_RULE, evaluate};
use super::rules::{OPAQUE_RULE_ID, OPAQUE_SCRIPT_RULE_ID, class_of};
use super::safe_set;
use super::sticky::StickyShells;
use super::tool::ShellToolConfig;
use super::types::{
    Access as ShellAccess, CommandPolicy, Plan, RULESET_CURRENT, RiskLevel, RiskVerdict,
    SandboxPromise, ShellRequest,
};
use super::unwrap::Unwrapped;

/// Asks for approval when the verdict is `Confirm`.
pub struct ShellPolicyHook {
    policy: CommandPolicy,
    cwd: PathBuf,
    /// The turn's sticky shell state, when the operator enabled it (spec 52.6
    /// §3 rule 4): the classification baseline follows the resident shell's
    /// current cwd instead of the session cwd.
    sticky: Option<Arc<StickyShells>>,
}

impl ShellPolicyHook {
    /// Copies the frozen policy, cwd, and sticky shell state out of a tool
    /// configuration.
    #[must_use]
    pub fn from_config(config: &ShellToolConfig) -> Self {
        Self {
            policy: config.policy.clone(),
            cwd: config.cwd.clone(),
            sticky: config.sticky.clone(),
        }
    }

    /// The cwd relative paths of `request` are classified against.
    ///
    /// A call that reuses the sticky shell is classified against the resident
    /// shell's current cwd (spec 52.6 §3 rule 4); every other call keeps the
    /// session cwd.
    fn cwd_for(&self, policy: &CommandPolicy, request: &ShellRequest) -> PathBuf {
        self.sticky
            .as_ref()
            .and_then(|sticky| sticky.default_cwd(policy, request))
            .unwrap_or_else(|| self.cwd.clone())
    }

    /// Classifies one call into its hook verdict.
    ///
    /// An `Unavailable` sandbox promise yields `NotRequired` before parsing:
    /// the executor fails closed with `SandboxUnavailable`, so a prompt would
    /// approve a command that cannot run. A malformed request, a `Deny`
    /// verdict, or an unrepresentable reason likewise yield `NotRequired`:
    /// the precondition and the executor own those failures.
    fn context_for(&self, call: &ToolCall, with_hint: bool) -> ApprovalContext {
        let not_required = || ApprovalContext {
            need: ApprovalNeed::NotRequired,
            meta: ApprovalRequestMeta::none(),
            command: None,
            command_display: None,
        };
        if self.policy.capabilities.summary() == SandboxPromise::Unavailable {
            return not_required();
        }
        let Ok(request) = serde_json::from_value::<ShellRequest>(call.args.clone()) else {
            return not_required();
        };
        let policy = self.policy.for_call(Some(&call.id));
        let cwd = self.cwd_for(&policy, &request);
        let Ok(plan) = evaluate(&request, &policy, &cwd, None) else {
            return not_required();
        };
        context_for_plan(&plan, &request, &policy, &cwd, with_hint)
    }

    /// One evaluation under the invocation's roots, published as hook facts.
    ///
    /// Returns `None` for the same three cases the roots-less context treats
    /// as `NotRequired`: an `Unavailable` sandbox promise, an unparsable
    /// request, and a `Deny` verdict (the precondition refuses it).
    fn facts_for(&self, call: &ToolCall, roots: &EffectiveRoots) -> Option<HookFacts> {
        let promise = self.policy.capabilities.summary();
        if promise == SandboxPromise::Unavailable {
            return None;
        }
        let request = serde_json::from_value::<ShellRequest>(call.args.clone()).ok()?;
        let policy = self
            .policy
            .for_invocation(roots, self.policy.writable.clone())
            .for_call(Some(&call.id));
        let cwd = self.cwd_for(&policy, &request);
        let plan = evaluate(&request, &policy, &cwd, None).ok()?;
        let paths = plan
            .paths
            .iter()
            .map(|arg| PathCheck {
                path: arg.value.clone(),
                access: match arg.access {
                    ShellAccess::Read => HookAccess::Read,
                    ShellAccess::Write | ShellAccess::Both => HookAccess::Write,
                },
                escalated: arg.escalated,
            })
            .collect();
        // Suppression means the gate did not prompt. The `shell.risk.contained`
        // finding alone is not enough: the `WriteApproval::All` lift re-raises
        // the verdict to `Confirm` and keeps the finding (AC-7), so only the
        // final level proves a prompt was avoided.
        let suppressed = plan.verdict.level == RiskLevel::Contained;
        let containment = Some(Containment {
            promise: promise.as_str(),
            capabilities: policy.capabilities.label(),
            suppressed,
            fingerprint: fingerprint(
                &request,
                &cwd,
                RULESET_CURRENT,
                &policy.writable_fingerprint(),
            ),
        });
        Some(HookFacts {
            context: context_for_plan(&plan, &request, &policy, &cwd, true),
            paths,
            containment,
            rule_ids: plan.verdict.rule_ids(),
            overlap: super::admission::may_overlap(&plan, &request, self.sticky.is_some()),
        })
    }
}

impl ToolPolicyHook for ShellPolicyHook {
    fn approval_need(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalNeed {
        self.context_for(call, false).need
    }

    fn approval_context(&self, call: &ToolCall, _ctx: &TurnContext) -> ApprovalContext {
        self.context_for(call, true)
    }

    fn approval_context_with_roots(
        &self,
        call: &ToolCall,
        _ctx: &TurnContext,
        roots: &EffectiveRoots,
    ) -> ApprovalContext {
        self.facts_for(call, roots)
            .map_or_else(|| self.context_for(call, true), |facts| facts.context)
    }

    fn hook_facts(&self, call: &ToolCall, _ctx: &TurnContext, roots: &EffectiveRoots) -> HookFacts {
        self.facts_for(call, roots).unwrap_or_default()
    }

    fn path_checks(
        &self,
        _call: &ToolCall,
        _ctx: &TurnContext,
    ) -> Vec<crate::tools::policy::hook::PathCheck> {
        // Rule-5 checks run inside `evaluate`, where the command semantics are
        // known; a raw argument would be checked with the wrong access class.
        Vec::new()
    }
}

/// The approval context for one frozen plan.
#[must_use]
fn context_for_plan(
    plan: &Plan,
    request: &ShellRequest,
    policy: &CommandPolicy,
    cwd: &Path,
    with_hint: bool,
) -> ApprovalContext {
    let meta = approval_meta(plan, policy);
    let command = plan.expanded_argv.clone();
    if plan.verdict.level != RiskLevel::Confirm {
        return ApprovalContext {
            need: ApprovalNeed::NotRequired,
            meta,
            command,
            command_display: Some(plan.launch.display_command()),
        };
    }
    let writable = policy.writable_fingerprint();
    let mut summary = approval_summary(&plan.verdict, request, cwd, &writable);
    // A prompt must say which backend would run the command: a host approval
    // is not the same risk as a sandbox one, and the reader cannot tell them
    // apart from the verdict alone.
    summary.push_str(" backend=");
    summary.push_str(policy.execution.as_str());
    summary.push_str(" isolation=");
    summary.push_str(policy.capabilities.label());
    // `git check-ignore` is a subprocess, so only the full context pays for it;
    // a need-only query skips the hint. The hint is reference information and
    // never decides the safe set (spec 45.7 §3.5).
    if with_hint
        && !plan.destructive_targets.is_empty()
        && plan.destructive_targets.iter().all(|target| {
            !safe_set::has_glob(target)
                && super::gitignore::gitignored(&plan.cwd, Path::new(target))
        })
    {
        summary.push_str(" note=gitignored");
    }
    if has_rule(plan, HOST_GIT_OVER_SSH_RULE) {
        summary.push_str(" note=host_git_over_ssh");
    }
    let Ok(reason) = ApprovalReason::new("shell_risk", summary) else {
        return ApprovalContext {
            need: ApprovalNeed::NotRequired,
            meta,
            command,
            command_display: Some(plan.launch.display_command()),
        };
    };
    ApprovalContext {
        need: ApprovalNeed::Required {
            reason,
            rememberable: meta.rememberable,
        },
        meta,
        command,
        command_display: Some(plan.launch.display_command()),
    }
}

/// The approval metadata for one frozen plan (spec 45.2 §3.6).
///
/// The highest-priority kind among the findings decides the row. A verdict
/// that cannot offer a suggestion fails closed: no `a` and no rule may resolve
/// it, even when the kind's nominal row is rememberable.
#[must_use]
pub fn approval_meta(plan: &Plan, policy: &CommandPolicy) -> ApprovalRequestMeta {
    if policy.capabilities.summary() == SandboxPromise::Unavailable {
        return ApprovalRequestMeta::none();
    }
    let kind = leading_kind(&plan.verdict);
    if let Some(meta) = rule_row(plan, kind) {
        return meta;
    }
    if kind == RiskKind::ExecVehicle {
        return ApprovalRequestMeta::none();
    }
    if kind == RiskKind::Unknown {
        let Some(suggestion) = known_cli_suggestion(plan) else {
            return ApprovalRequestMeta::rule_only();
        };
        return ApprovalRequestMeta {
            rememberable: false,
            rule_resolvable: true,
            suggestions: vec![suggestion],
            // The gate decides whether a session grant is offered.
            session_rememberable: false,
        };
    }
    let (rememberable, rule_resolvable) = match kind {
        RiskKind::Interpreter => (true, true),
        RiskKind::Package => (false, true),
        RiskKind::Destructive
        | RiskKind::Operator
        | RiskKind::Network
        | RiskKind::ExecVehicle
        | RiskKind::Unknown
        | RiskKind::Other => (false, false),
    };
    if !rememberable && !rule_resolvable {
        return ApprovalRequestMeta::none();
    }
    let Some(suggestion) = suggest_for_plan(plan, policy) else {
        // `rememberable = true` requires a suggestion; a rule-resolvable
        // verdict without one (an inline `-c` payload or a bare runner) also
        // fails closed.
        return ApprovalRequestMeta::none();
    };
    ApprovalRequestMeta {
        rememberable,
        rule_resolvable,
        suggestions: vec![suggestion],
        // The gate decides whether a session grant is offered.
        session_rememberable: false,
    }
}

/// The rule-id exceptions that take precedence over the kind row (spec 52.2
/// §3.3 R15).
///
/// The opaque script finding is never rememberable, never rule-resolvable, and
/// offers no prefix suggestion. The legacy opaque wrapper finding keeps its
/// rule-only row when it leads the verdict.
fn rule_row(plan: &Plan, kind: RiskKind) -> Option<ApprovalRequestMeta> {
    if has_rule(plan, OPAQUE_SCRIPT_RULE_ID) {
        return Some(ApprovalRequestMeta::none());
    }
    if kind == RiskKind::Other && has_rule(plan, OPAQUE_RULE_ID) {
        return Some(ApprovalRequestMeta::rule_only());
    }
    None
}

/// The known-CLI table suggestion for an unknown-class verdict.
///
/// Unknown-kind approvals only suggest the fixed `gh`/`hf` prefixes; a
/// passthrough profile prefix (`rtk gh pr list`) fails closed (spec 302.1
/// AC-6), and the known-CLI branch needs no policy roots.
fn known_cli_suggestion(plan: &Plan) -> Option<ApprovalSuggestion> {
    let unwrapped = suggestion_segment(plan)?;
    let input = SuggestInput {
        kind: unwrapped.kind,
        class: class_of(&unwrapped.program),
        program: &unwrapped.program,
        args: &unwrapped.args,
        grant: &unwrapped.grant,
    };
    suggest_known_cli(&input)
}

/// The command suggestion for one frozen plan, from the current policy roots.
fn suggest_for_plan(plan: &Plan, policy: &CommandPolicy) -> Option<ApprovalSuggestion> {
    let unwrapped = suggestion_segment(plan)?;
    let mut roots = policy.read_roots.clone();
    roots.extend(policy.write_roots.iter().cloned());
    roots.extend(policy.read_allow.iter().cloned());
    let input = SuggestInput {
        kind: unwrapped.kind,
        class: class_of(&unwrapped.program),
        program: &unwrapped.program,
        args: &unwrapped.args,
        grant: &unwrapped.grant,
    };
    suggest_command_from(&input, &roots, &plan.cwd)
}

/// The unwrapped segment a suggestion reads, or `None` when the plan publishes
/// no projection: without one no `CommandPrefix` rule or session grant could
/// ever match the suggestion (spec 338 C4).
fn suggestion_segment(plan: &Plan) -> Option<&Unwrapped> {
    plan.expanded_argv.as_ref()?;
    plan.unwrapped.as_ref()
}

/// Whether the verdict carries one exact rule id.
fn has_rule(plan: &Plan, rule_id: &str) -> bool {
    plan.verdict
        .findings
        .iter()
        .any(|finding| finding.rule_id == rule_id)
}

/// A one-line, secret-free approval summary.
#[must_use]
pub fn approval_summary(
    verdict: &RiskVerdict,
    request: &ShellRequest,
    cwd: &Path,
    writable: &str,
) -> String {
    format!(
        "shell command level={} ruleset={} rule_ids={} fingerprint={}",
        verdict.level.as_str(),
        verdict.ruleset,
        verdict.rule_ids().join(","),
        fingerprint(request, cwd, RULESET_CURRENT, writable)
    )
}
