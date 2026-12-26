//! Pure policy evaluator (spec 315.2 §3.2).
//!
//! `evaluate` is a pure function: it reads only the frozen snapshot, rule
//! decisions, grant view, one-shot permit and `now`. It never matches paths,
//! never calls the 306/231 fixed-layer predicates, never builds an
//! `ApprovalAsk`, never computes a digest other than verifying the request
//! digest through 317.1's implementation, and never produces Execute or
//! Unavailable.

use rsia_protocol::security::{
    Action, AuthorityRef, AuthorizationDecision, AuthorizationVerdict, CapabilityGrant,
    EffectiveSecurityPolicy, GrantId, GrantSnapshot, OneShotPermit, PermitState, PolicyDenyReason,
    PolicyLayer, RequestedEffect, ResourceSelector, SecurityRequest, SecuritySnapshot, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, PermissionRuleId, SandboxMode, Timestamp};

use super::compile::profile_allows_action;
use super::grant::grant_covers;
use super::request::request_digest;
use super::{EVALUATOR_VERSION, normalize_path, same_subject_identity};

/// Frozen evaluation inputs (315.2 §3.2).
#[derive(Debug)]
pub struct EvaluationInput<'a> {
    pub snapshot: &'a SecuritySnapshot,
    /// L0 ceiling posture frozen at compile time; only attributes
    /// `Layer(Ceiling)`.
    pub ceiling_profile: SandboxMode,
    /// One frozen L2 rule/boundary projection per `required_effects` entry.
    pub rule_decisions: &'a [RuleDecision],
    /// Grant view at `snapshot.policy_epoch` (session and applicable turn
    /// grants for the request subject).
    pub grant_view: &'a GrantSnapshot,
    /// At most one original-request permit, looked up by `request.request_id`.
    pub once_permit: Option<&'a OneShotPermit>,
    pub now: Timestamp,
}

/// The projection of one frozen L2 rule/boundary decision (315.2 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleDecision {
    /// A rule or boundary allows; `rule_id` is for audit only.
    Allow { rule_id: Option<PermissionRuleId> },
    /// A human decision is needed; only `grantable == true` may be covered
    /// by an L3 grant.
    Ask {
        grantable: bool,
        rule_id: Option<PermissionRuleId>,
    },
    /// A rule or boundary refuses; `origin` names L1 or L2.
    Deny {
        origin: RuleDenyOrigin,
        rule_id: Option<PermissionRuleId>,
    },
    /// The rule layer has no opinion.
    FallThrough,
}

/// Which layer refused in `RuleDecision::Deny`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuleDenyOrigin {
    /// 306 sensitive name outside the workspace (`Layer(HardDeny)`).
    SensitiveName,
    /// 231 credential and system path fixed layer (`Layer(HardDeny)`).
    CredentialOrSystemPath,
    /// Deny rule, read-only root write or external boundary (`Layer(Rule)`).
    RuleOrBoundary,
}

/// The single validity predicate for an original-request permit (315.2 §3.2
/// rule 6). `snapshot_id` is only an audit association.
pub fn permit_valid(
    permit: &OneShotPermit,
    request: &SecurityRequest,
    snapshot: &SecuritySnapshot,
    now: Timestamp,
) -> bool {
    permit.state == PermitState::Issued
        && permit.request_id == request.request_id
        && permit.request_digest == request.request_digest
        && permit.policy_digest == snapshot.policy_digest
        && permit.expires_at > now
}

/// Evaluate one request against the frozen snapshot and inputs.
pub fn evaluate(request: &SecurityRequest, input: &EvaluationInput<'_>) -> AuthorizationDecision {
    let snapshot = input.snapshot;
    let respond = |verdict: AuthorizationVerdict| AuthorizationDecision {
        verdict,
        snapshot_id: snapshot.snapshot_id,
        policy_digest: snapshot.policy_digest.clone(),
        policy_epoch: snapshot.policy_epoch,
    };

    if !same_subject_identity(&request.subject, &snapshot.subject)
        || request.snapshot_id != snapshot.snapshot_id
        || input.grant_view.policy_epoch != snapshot.policy_epoch
        || snapshot.evaluator_version != EVALUATOR_VERSION
    {
        return respond(AuthorizationVerdict::Deny(
            PolicyDenyReason::SnapshotMismatch,
        ));
    }

    if request.required_effects.is_empty()
        || request.required_effects.len() != input.rule_decisions.len()
        || request
            .required_effects
            .iter()
            .any(|effect| !effect_is_valid(effect))
        || !digest_matches(request)
    {
        return respond(AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect));
    }

    let policy = &snapshot.active_policy;
    let outcomes: Vec<EffectOutcome> = request
        .required_effects
        .iter()
        .zip(input.rule_decisions)
        .map(|(effect, rule)| evaluate_effect(policy, input.ceiling_profile, effect, rule))
        .collect();

    respond(bundle_verdict(request, &outcomes, input))
}

fn effect_is_valid(effect: &RequestedEffect) -> bool {
    match &effect.resource {
        ResourceSelector::Path { path, .. } => !path.is_empty() && normalize_path(path).is_ok(),
        ResourceSelector::Command { argv } => argv.first().is_some_and(|first| !first.is_empty()),
    }
}

fn digest_matches(request: &SecurityRequest) -> bool {
    matches!(request_digest(request), Ok(digest) if digest == request.request_digest)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum EffectOutcome {
    Allow(PolicyLayer),
    NeedsConfirmation { grantable: bool },
    Deny(PolicyDenyReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ModeVerdict {
    Allow,
    Deny,
}

fn evaluate_effect(
    policy: &EffectiveSecurityPolicy,
    ceiling_profile: SandboxMode,
    effect: &RequestedEffect,
    rule: &RuleDecision,
) -> EffectOutcome {
    // L0: deployment/agent ceiling baseline.
    if !profile_allows_action(ceiling_profile, effect.action) {
        return EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Ceiling));
    }
    // L1: fixed hard-deny layer, consumed only through the rule projection.
    if let RuleDecision::Deny { origin, .. } = rule
        && matches!(
            origin,
            RuleDenyOrigin::SensitiveName | RuleDenyOrigin::CredentialOrSystemPath
        )
    {
        return EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::HardDeny));
    }
    // L2: compile dimension merged with the rule projection.
    let outcome = merge_l2(mode_dimension(policy, effect.action), rule);
    if matches!(outcome, EffectOutcome::NeedsConfirmation { .. })
        && policy.approval == ApprovalPolicy::Never
    {
        return EffectOutcome::Deny(PolicyDenyReason::ApprovalDenied);
    }
    outcome
}

/// L2 compile dimension: only the action level; path-level decisions come
/// from `rule_decisions`. v1 always has an opinion here, because `actions`
/// covers every v1 action; `None` is the "no opinion" row of 315.2 §3.2
/// rule 3, which a future dimension such as `read_scope` can return.
fn mode_dimension(policy: &EffectiveSecurityPolicy, action: Action) -> Option<ModeVerdict> {
    if profile_allows_action(policy.profile, action) && policy.actions.contains(&action) {
        Some(ModeVerdict::Allow)
    } else {
        Some(ModeVerdict::Deny)
    }
}

fn merge_l2(mode: Option<ModeVerdict>, rule: &RuleDecision) -> EffectOutcome {
    let mode_denies = matches!(mode, Some(ModeVerdict::Deny));
    match rule {
        RuleDecision::FallThrough => match mode {
            Some(ModeVerdict::Allow) => EffectOutcome::Allow(PolicyLayer::Mode),
            Some(ModeVerdict::Deny) => {
                EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
            }
            None => EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule)),
        },
        RuleDecision::Allow { .. } => {
            if mode_denies {
                EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
            } else {
                EffectOutcome::Allow(PolicyLayer::Rule)
            }
        }
        RuleDecision::Ask { grantable, .. } => {
            if mode_denies {
                EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
            } else {
                EffectOutcome::NeedsConfirmation {
                    grantable: *grantable,
                }
            }
        }
        RuleDecision::Deny { .. } => {
            if mode_denies {
                EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
            } else {
                EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule))
            }
        }
    }
}

fn bundle_verdict(
    request: &SecurityRequest,
    outcomes: &[EffectOutcome],
    input: &EvaluationInput<'_>,
) -> AuthorizationVerdict {
    if let Some(reason) = best_deny(outcomes) {
        return AuthorizationVerdict::Deny(reason);
    }

    let pending: Vec<usize> = outcomes
        .iter()
        .enumerate()
        .filter_map(|(index, outcome)| {
            matches!(outcome, EffectOutcome::NeedsConfirmation { .. }).then_some(index)
        })
        .collect();
    if pending.is_empty() {
        let layer = if outcomes
            .iter()
            .any(|outcome| matches!(outcome, EffectOutcome::Allow(PolicyLayer::Rule)))
        {
            PolicyLayer::Rule
        } else {
            PolicyLayer::Mode
        };
        return AuthorizationVerdict::Allow {
            authority: AuthorityRef::Baseline,
            layer,
        };
    }

    if let Some(permit) = input.once_permit
        && permit_valid(permit, request, input.snapshot, input.now)
    {
        return AuthorizationVerdict::Allow {
            authority: AuthorityRef::OneShot(permit.approval_id),
            layer: PolicyLayer::OneShot,
        };
    }

    if let Some(grant_id) = bundle_grant(request, outcomes, &pending, input) {
        return AuthorizationVerdict::Allow {
            authority: AuthorityRef::Grant(grant_id),
            layer: PolicyLayer::Grant,
        };
    }

    AuthorizationVerdict::Ask {
        layer: PolicyLayer::Rule,
    }
}

/// The highest-priority deny in the bundle; on a tie the first effect wins.
fn best_deny(outcomes: &[EffectOutcome]) -> Option<PolicyDenyReason> {
    outcomes
        .iter()
        .filter_map(|outcome| match outcome {
            EffectOutcome::Deny(reason) => Some(*reason),
            _ => None,
        })
        .min_by_key(|reason| deny_rank(*reason))
}

/// One grant authority for the whole bundle, or `None` when any pending effect
/// is not grantable or is not covered (315.2 §3.2 rule 4).
fn bundle_grant(
    request: &SecurityRequest,
    outcomes: &[EffectOutcome],
    pending: &[usize],
    input: &EvaluationInput<'_>,
) -> Option<GrantId> {
    if input.snapshot.active_policy.source == SourceTrust::NonLocal {
        return None;
    }
    let mut first_grant = None;
    for &index in pending {
        if !matches!(
            outcomes[index],
            EffectOutcome::NeedsConfirmation { grantable: true }
        ) {
            return None;
        }
        let grant_id = covering_grant(
            &input.grant_view.grants,
            &request.required_effects[index],
            request,
            input.now,
        )?;
        first_grant.get_or_insert(grant_id);
    }
    first_grant
}

fn covering_grant(
    grants: &[CapabilityGrant],
    effect: &RequestedEffect,
    request: &SecurityRequest,
    now: Timestamp,
) -> Option<GrantId> {
    grants
        .iter()
        .filter(|grant| grant_covers(grant, effect, request, now))
        .map(|grant| grant.id)
        .min()
}

fn deny_rank(reason: PolicyDenyReason) -> u8 {
    match reason {
        PolicyDenyReason::Layer(PolicyLayer::Protected) => 0,
        PolicyDenyReason::Layer(PolicyLayer::Ceiling) => 1,
        PolicyDenyReason::Layer(PolicyLayer::HardDeny) => 2,
        PolicyDenyReason::Layer(PolicyLayer::Mode) => 3,
        PolicyDenyReason::Layer(PolicyLayer::Rule) | PolicyDenyReason::ApprovalDenied => 4,
        PolicyDenyReason::Layer(PolicyLayer::Grant | PolicyLayer::OneShot)
        | PolicyDenyReason::InvalidEffect
        | PolicyDenyReason::SnapshotMismatch => u8::MAX,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_sides_without_an_opinion_deny_by_default() {
        assert_eq!(
            merge_l2(None, &RuleDecision::FallThrough),
            EffectOutcome::Deny(PolicyDenyReason::Layer(PolicyLayer::Rule))
        );
    }
}
