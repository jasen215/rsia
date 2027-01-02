//! Property tests for the pure policy evaluator and its L3 authorities
//! (315.2 §3.2).
//!
//! Every property is a rule the spec states in prose. The generators cover the
//! input combinations that the golden tests pin one at a time, which is the
//! gap `feat/other.md` records for property-based testing.

use crate::security_property_support;

use proptest::prelude::*;
use rsia_core::security::{
    EVALUATOR_VERSION, EvaluationInput, RuleDecision, RuleDenyOrigin, evaluate, grant_covers,
};
use rsia_protocol::security::{
    Action, AuthorityRef, AuthorizationDecision, AuthorizationVerdict, CapabilityGrant,
    EffectiveSecurityPolicy, EvaluatorVersion, PermitState, PolicyDenyReason, PolicyEpoch,
    PolicyLayer, RequestedEffect, SourceTrust,
};
use rsia_protocol::{ApprovalPolicy, SandboxMode, Timestamp};

use security_property_support::grants::*;
use security_property_support::strategies::*;
use security_property_support::*;

/// L1: the two fixed hard-deny origins (315.2 §3.2 rule 3).
fn is_hard_deny(rule: &RuleDecision) -> bool {
    matches!(
        rule,
        RuleDecision::Deny {
            origin: RuleDenyOrigin::SensitiveName | RuleDenyOrigin::CredentialOrSystemPath,
            ..
        }
    )
}

fn is_rule_deny(rule: &RuleDecision) -> bool {
    matches!(rule, RuleDecision::Deny { .. })
}

fn is_ask(rule: &RuleDecision) -> bool {
    matches!(rule, RuleDecision::Ask { .. })
}

/// L2 compile dimension: the action level only (315.2 §3.2 rule 3).
fn mode_denies(policy: &EffectiveSecurityPolicy, action: Action) -> bool {
    !(profile_allows(policy.profile, action) && policy.actions.contains(&action))
}

fn ceiling_denies(ceiling: SandboxMode, effects: &[RequestedEffect]) -> bool {
    effects
        .iter()
        .any(|effect| !profile_allows(ceiling, effect.action))
}

/// Evaluate one case with no grants and no permit.
fn decide(case: &EvalCase) -> AuthorizationDecision {
    let snapshot = case.snapshot();
    let request = case.request();
    let grants = case.grant_view(Vec::new());
    evaluate(&request, &case.input(&snapshot, &grants, None))
}

proptest! {
    // ---------------------------------------------------------------- 315.2 §3.2

    #[test]
    fn evaluate_is_deterministic(case in eval_case()) {
        prop_assert_eq!(decide(&case), decide(&case));
    }

    #[test]
    fn the_decision_echoes_the_snapshot_identity(case in eval_case()) {
        let snapshot = case.snapshot();
        let request = case.request();
        let grants = case.grant_view(Vec::new());
        let decision = evaluate(&request, &case.input(&snapshot, &grants, None));
        prop_assert_eq!(decision.snapshot_id, snapshot.snapshot_id);
        prop_assert_eq!(decision.policy_digest, snapshot.policy_digest.clone());
        prop_assert_eq!(decision.policy_epoch, snapshot.policy_epoch);
    }

    #[test]
    fn a_ceiling_denial_dominates_the_bundle(case in eval_case()) {
        let decision = decide(&case);
        if ceiling_denies(case.ceiling_profile, &case.effects) {
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Ceiling))
            );
        }
    }

    #[test]
    fn a_hard_deny_outranks_a_mode_or_rule_denial(case in eval_case()) {
        let decision = decide(&case);
        let earlier = ceiling_denies(case.ceiling_profile, &case.effects);
        if !earlier && case.rule_decisions.iter().any(is_hard_deny) {
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::HardDeny))
            );
        }
    }

    #[test]
    fn a_mode_denial_cannot_be_overridden_by_a_rule(case in eval_case()) {
        let decision = decide(&case);
        let earlier = ceiling_denies(case.ceiling_profile, &case.effects)
            || case.rule_decisions.iter().any(is_hard_deny);
        let mode = case
            .effects
            .iter()
            .any(|effect| mode_denies(&case.policy, effect.action));
        if !earlier && mode {
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Deny(PolicyDenyReason::Layer(PolicyLayer::Mode))
            );
        }
    }

    #[test]
    fn a_never_approval_turns_a_pending_effect_into_a_denial(case in eval_case()) {
        let decision = decide(&case);
        let no_earlier_denial = !ceiling_denies(case.ceiling_profile, &case.effects)
            && !case.rule_decisions.iter().any(is_rule_deny)
            && !case
                .effects
                .iter()
                .any(|effect| mode_denies(&case.policy, effect.action));
        let pending = case.rule_decisions.iter().any(is_ask);
        if no_earlier_denial && pending && case.policy.approval == ApprovalPolicy::Never {
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Deny(PolicyDenyReason::ApprovalDenied)
            );
        }
    }

    #[test]
    fn a_bundle_without_a_denial_or_a_pending_effect_allows_on_the_baseline(case in eval_case()) {
        let decision = decide(&case);
        let no_denial = !ceiling_denies(case.ceiling_profile, &case.effects)
            && !case.rule_decisions.iter().any(is_rule_deny)
            && !case
                .effects
                .iter()
                .any(|effect| mode_denies(&case.policy, effect.action));
        let no_pending = !case.rule_decisions.iter().any(is_ask);
        if no_denial && no_pending {
            let layer = if case
                .rule_decisions
                .iter()
                .any(|rule| matches!(rule, RuleDecision::Allow { .. }))
            {
                PolicyLayer::Rule
            } else {
                PolicyLayer::Mode
            };
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Allow {
                    authority: AuthorityRef::Baseline,
                    layer,
                }
            );
        }
    }

    #[test]
    fn a_pending_bundle_asks_on_the_rule_layer(case in eval_case()) {
        let decision = decide(&case);
        let no_denial = !ceiling_denies(case.ceiling_profile, &case.effects)
            && !case.rule_decisions.iter().any(is_rule_deny)
            && !case
                .effects
                .iter()
                .any(|effect| mode_denies(&case.policy, effect.action));
        let pending = case.rule_decisions.iter().any(is_ask);
        if no_denial && pending && case.policy.approval != ApprovalPolicy::Never {
            prop_assert_eq!(
                decision.verdict,
                AuthorizationVerdict::Ask {
                    layer: PolicyLayer::Rule,
                }
            );
        }
    }

    #[test]
    fn the_verdict_vocabulary_stays_closed(case in eval_case()) {
        let decision = decide(&case);
        match decision.verdict {
            AuthorizationVerdict::Deny(PolicyDenyReason::Layer(layer)) => prop_assert!(
                !matches!(layer, PolicyLayer::Grant | PolicyLayer::OneShot),
                "L3 never denies"
            ),
            AuthorizationVerdict::Deny(_) => {}
            AuthorizationVerdict::Ask { layer } => prop_assert_eq!(layer, PolicyLayer::Rule),
            AuthorizationVerdict::Allow { authority, layer } => match authority {
                AuthorityRef::Baseline => {
                    prop_assert!(matches!(layer, PolicyLayer::Mode | PolicyLayer::Rule));
                }
                AuthorityRef::Grant(_) => prop_assert_eq!(layer, PolicyLayer::Grant),
                AuthorityRef::OneShot(_) => prop_assert_eq!(layer, PolicyLayer::OneShot),
            },
        }
    }

    #[test]
    fn a_binding_mismatch_fails_closed(case in eval_case(), mutation in 0u8..4) {
        let mut snapshot = case.snapshot();
        let mut request = case.request();
        let mut grants = case.grant_view(Vec::new());
        match mutation {
            0 => request.subject.agent_id = other_agent_id(),
            1 => request.snapshot_id = other_snapshot_id(),
            2 => grants.policy_epoch = PolicyEpoch(snapshot.policy_epoch.0 + 1),
            _ => snapshot.evaluator_version = EvaluatorVersion(EVALUATOR_VERSION.0 + 1),
        }
        let decision = evaluate(&request, &case.input(&snapshot, &grants, None));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::SnapshotMismatch)
        );
    }

    #[test]
    fn a_tampered_request_digest_fails_closed(case in eval_case()) {
        let snapshot = case.snapshot();
        let mut request = case.request();
        request.request_digest = digest(OTHER_DIGEST);
        let grants = case.grant_view(Vec::new());
        let decision = evaluate(&request, &case.input(&snapshot, &grants, None));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
        );
    }

    #[test]
    fn a_sealed_request_never_reports_an_invalid_effect(case in eval_case()) {
        let decision = decide(&case);
        prop_assert!(!matches!(
            decision.verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
        ));
    }

    #[test]
    fn an_empty_effect_set_or_a_rule_length_mismatch_fails_closed(
        case in eval_case(),
        mutation in 0u8..3,
    ) {
        let snapshot = case.snapshot();
        let mut request = case.request();
        let grants = case.grant_view(Vec::new());
        let mut rules = case.rule_decisions.clone();
        match mutation {
            0 => request.required_effects.clear(),
            1 => {
                rules.pop();
            }
            _ => rules.push(RuleDecision::FallThrough),
        }
        let input = EvaluationInput {
            snapshot: &snapshot,
            rule_decisions: &rules,
            grant_view: &grants,
            once_permit: None,
            now: now(),
        };
        prop_assert_eq!(
            evaluate(&request, &input).verdict,
            AuthorizationVerdict::Deny(PolicyDenyReason::InvalidEffect)
        );
    }

    // ---------------------------------------------------------------- 315.2 §3.2 rule 4 (L3)

    #[test]
    fn a_covered_pending_bundle_authorizes_through_the_lowest_grant_of_the_first_effect(
        case in pending_case(),
        pair in distinct_grant_ids(),
        rest in grant_id_pool(),
    ) {
        let snapshot = case.snapshot();
        let request = case.request();
        let mut grants = vec![
            covering_grant(pair.0, &case.effects[0], &case.surface),
            covering_grant(pair.1, &case.effects[0], &case.surface),
        ];
        for (effect, id) in case.effects.iter().zip(rest.iter()) {
            grants.push(covering_grant(*id, effect, &case.surface));
        }
        let view = case.grant_view(grants);
        let expected = view
            .grants
            .iter()
            .filter(|grant| grant_covers(grant, &case.effects[0], &request, now()))
            .map(|grant| grant.id)
            .min()
            .expect("the first effect is covered");
        let decision = evaluate(&request, &case.input(&snapshot, &view, None));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Allow {
                authority: AuthorityRef::Grant(expected),
                layer: PolicyLayer::Grant,
            }
        );
    }

    #[test]
    fn one_uncovered_pending_effect_removes_the_grant_authority(
        case in pending_case(),
        target in 0usize..4,
        kind in grant_break(),
        ids in grant_id_pool(),
    ) {
        let snapshot = case.snapshot();
        let request = case.request();
        let target_effect = &case.effects[target % case.effects.len()];
        let mut grants: Vec<CapabilityGrant> = case
            .effects
            .iter()
            .zip(ids.iter())
            .map(|(effect, id)| covering_grant(*id, effect, &case.surface))
            .collect();
        let mut broken = 0usize;
        for grant in grants.iter_mut() {
            if grant_covers(grant, target_effect, &request, now()) {
                break_grant(grant, kind, &case.surface);
                broken += 1;
            }
        }
        prop_assert!(broken > 0, "the target effect must start covered");
        prop_assert!(
            !grants
                .iter()
                .any(|grant| grant_covers(grant, target_effect, &request, now())),
            "the break must remove coverage of the target effect"
        );
        let view = case.grant_view(grants);
        let decision = evaluate(&request, &case.input(&snapshot, &view, None));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Ask {
                layer: PolicyLayer::Rule,
            }
        );
    }

    #[test]
    fn a_non_local_source_never_authorizes_through_a_grant(
        mut case in pending_case(),
        ids in grant_id_pool(),
    ) {
        case.policy.source = SourceTrust::NonLocal;
        let snapshot = case.snapshot();
        let request = case.request();
        let grants: Vec<CapabilityGrant> = case
            .effects
            .iter()
            .zip(ids.iter())
            .map(|(effect, id)| covering_grant(*id, effect, &case.surface))
            .collect();
        for (effect, grant) in case.effects.iter().zip(grants.iter()) {
            prop_assert!(
                grant_covers(grant, effect, &request, now()),
                "the fixture must start fully covered"
            );
        }
        let view = case.grant_view(grants);
        let decision = evaluate(&request, &case.input(&snapshot, &view, None));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Ask {
                layer: PolicyLayer::Rule,
            }
        );
    }

    #[test]
    fn a_valid_permit_authorizes_the_pending_bundle(case in pending_case()) {
        let snapshot = case.snapshot();
        let request = case.request();
        let view = case.grant_view(Vec::new());
        let valid = permit(
            PermitState::Issued,
            &request,
            &snapshot,
            Timestamp::from_millis(NOW_MS + 1_000),
        );
        let decision = evaluate(&request, &case.input(&snapshot, &view, Some(&valid)));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Allow {
                authority: AuthorityRef::OneShot(approval_id()),
                layer: PolicyLayer::OneShot,
            }
        );
    }

    #[test]
    fn an_unusable_permit_never_authorizes(case in pending_case(), kind in 0u8..4) {
        let snapshot = case.snapshot();
        let request = case.request();
        let view = case.grant_view(Vec::new());
        let mut unusable = permit(
            PermitState::Issued,
            &request,
            &snapshot,
            Timestamp::from_millis(NOW_MS + 1_000),
        );
        match kind {
            0 => unusable.state = PermitState::Consumed,
            1 => unusable.expires_at = now(),
            2 => unusable.request_digest = digest(OTHER_DIGEST),
            _ => unusable.policy_digest = digest(OTHER_DIGEST),
        }
        let decision = evaluate(&request, &case.input(&snapshot, &view, Some(&unusable)));
        prop_assert_eq!(
            decision.verdict,
            AuthorizationVerdict::Ask {
                layer: PolicyLayer::Rule,
            }
        );
    }
}
