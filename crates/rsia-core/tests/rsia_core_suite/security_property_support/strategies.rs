//! Input generators for the compiler and evaluator properties.
#![allow(dead_code)]

use proptest::prelude::*;
use rsia_core::security::{EVALUATOR_VERSION, EvaluationInput, RuleDecision, RuleDenyOrigin};
use rsia_protocol::security::{
    Action, CapabilityGrant, EffectiveSecurityPolicy, ExecutionSurfaceId, GrantSnapshot,
    OneShotPermit, PolicyIntent, Principal, ReadScope, RequestedEffect, ResourcePolicy,
    ResourceSelector, SecurityRequest, SecuritySnapshot, SourceTrust,
};
use rsia_protocol::{
    ApprovalPolicy, PathAccess, RootMode, SandboxMode, WorkspaceRootView, WorkspaceTrust,
};

use super::*;

pub fn sandbox_mode() -> impl Strategy<Value = SandboxMode> {
    prop_oneof![
        Just(SandboxMode::ReadOnly),
        Just(SandboxMode::WorkspaceWrite),
        Just(SandboxMode::DangerFullAccess),
    ]
}

pub fn read_scope() -> impl Strategy<Value = ReadScope> {
    prop_oneof![Just(ReadScope::Scoped), Just(ReadScope::FullDisk)]
}

pub fn approval_policy() -> impl Strategy<Value = ApprovalPolicy> {
    prop_oneof![
        Just(ApprovalPolicy::Never),
        Just(ApprovalPolicy::Ask),
        Just(ApprovalPolicy::Always),
    ]
}

pub fn approval_policy_that_may_ask() -> impl Strategy<Value = ApprovalPolicy> {
    prop_oneof![Just(ApprovalPolicy::Ask), Just(ApprovalPolicy::Always)]
}

pub fn source_trust() -> impl Strategy<Value = SourceTrust> {
    prop_oneof![
        Just(SourceTrust::LocalInteractive),
        Just(SourceTrust::Subagent),
        Just(SourceTrust::NonLocal),
    ]
}

pub fn source_trust_that_may_hold_a_grant() -> impl Strategy<Value = SourceTrust> {
    prop_oneof![
        Just(SourceTrust::LocalInteractive),
        Just(SourceTrust::Subagent)
    ]
}

pub fn workspace_trust() -> impl Strategy<Value = WorkspaceTrust> {
    prop_oneof![
        Just(WorkspaceTrust::Trusted),
        Just(WorkspaceTrust::Untrusted),
    ]
}

pub fn action() -> impl Strategy<Value = Action> {
    prop_oneof![
        Just(Action::FsRead),
        Just(Action::FsWrite),
        Just(Action::ShellExec),
    ]
}

pub fn path_access() -> impl Strategy<Value = PathAccess> {
    prop_oneof![Just(PathAccess::Read), Just(PathAccess::Write)]
}

pub fn root_mode() -> impl Strategy<Value = RootMode> {
    prop_oneof![Just(RootMode::Ro), Just(RootMode::Rw)]
}

/// Absolute paths the canonical form accepts, including spellings that
/// normalize to another path.
pub fn absolute_path() -> impl Strategy<Value = String> {
    prop_oneof![
        Just("/Users/dev/project".to_owned()),
        Just("/Users/dev/project/".to_owned()),
        Just("/Users/dev/project/./src".to_owned()),
        Just("/Users/dev/project/src/..".to_owned()),
        Just("/Users/dev/other".to_owned()),
        Just("/".to_owned()),
    ]
}

/// Paths the canonical form refuses (315.2 §3.1 D1).
pub fn refused_path() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(String::new()),
        Just("relative/path".to_owned()),
        Just("./relative".to_owned()),
    ]
}

pub fn resource() -> impl Strategy<Value = ResourceSelector> {
    prop_oneof![
        (absolute_path(), path_access())
            .prop_map(|(path, access)| ResourceSelector::Path { path, access }),
        prop::collection::vec(
            prop_oneof![
                Just("git".to_owned()),
                Just("status".to_owned()),
                Just("--short".to_owned()),
            ],
            1..3
        )
        .prop_map(|argv| ResourceSelector::Command { argv }),
    ]
}

pub fn effect() -> impl Strategy<Value = RequestedEffect> {
    (action(), resource()).prop_map(|(action, resource)| RequestedEffect { action, resource })
}

pub fn rule_deny_origin() -> impl Strategy<Value = RuleDenyOrigin> {
    prop_oneof![
        Just(RuleDenyOrigin::SensitiveName),
        Just(RuleDenyOrigin::CredentialOrSystemPath),
        Just(RuleDenyOrigin::RuleOrBoundary),
    ]
}

pub fn rule_decision() -> impl Strategy<Value = RuleDecision> {
    prop_oneof![
        Just(RuleDecision::FallThrough),
        Just(RuleDecision::Allow { rule_id: None }),
        Just(RuleDecision::Allow {
            rule_id: Some(rule_id()),
        }),
        any::<bool>().prop_map(|grantable| RuleDecision::Ask {
            grantable,
            rule_id: None,
        }),
        any::<bool>().prop_map(|grantable| RuleDecision::Ask {
            grantable,
            rule_id: Some(rule_id()),
        }),
        rule_deny_origin().prop_map(|origin| RuleDecision::Deny {
            origin,
            rule_id: None,
        }),
        rule_deny_origin().prop_map(|origin| RuleDecision::Deny {
            origin,
            rule_id: Some(rule_id()),
        }),
    ]
}

pub fn actions_subset() -> impl Strategy<Value = Vec<Action>> {
    prop::collection::vec(action(), 0..4).prop_map(|mut actions| {
        actions.sort();
        actions.dedup();
        actions
    })
}

pub fn roots() -> impl Strategy<Value = Vec<WorkspaceRootView>> {
    prop::collection::vec((absolute_path(), root_mode(), any::<bool>()), 0..3).prop_map(|items| {
        items
            .into_iter()
            .map(|(path, mode, primary)| WorkspaceRootView {
                path,
                mode,
                primary,
            })
            .collect()
    })
}

pub fn denied_paths() -> impl Strategy<Value = Vec<String>> {
    prop::collection::vec(absolute_path(), 0..3)
}

pub fn policy_intent() -> impl Strategy<Value = PolicyIntent> {
    (sandbox_mode(), read_scope(), approval_policy()).prop_map(|(profile, read_scope, approval)| {
        PolicyIntent {
            profile,
            read_scope,
            approval,
        }
    })
}

pub fn effective_policy() -> impl Strategy<Value = EffectiveSecurityPolicy> {
    (
        sandbox_mode(),
        source_trust(),
        workspace_trust(),
        read_scope(),
        actions_subset(),
        roots(),
        denied_paths(),
        approval_policy(),
    )
        .prop_map(
            |(
                profile,
                source,
                trust,
                read_scope,
                actions,
                workspace_roots,
                denied_paths,
                approval,
            )| {
                EffectiveSecurityPolicy {
                    profile,
                    source,
                    trust,
                    read_scope,
                    actions,
                    resources: ResourcePolicy {
                        workspace_roots,
                        denied_paths,
                    },
                    approval,
                }
            },
        )
}

/// One owned `compile` input set; `inputs` borrows it.
#[derive(Debug, Clone)]
pub struct CompileCase {
    pub source: SourceTrust,
    pub requested: PolicyIntent,
    pub read_scope_explicit: bool,
    pub ceiling_profile: SandboxMode,
    pub trust: WorkspaceTrust,
    pub roots: Vec<WorkspaceRootView>,
    pub denied_paths: Vec<String>,
    pub read_scope_ceiling: ReadScope,
    pub parent: Option<EffectiveSecurityPolicy>,
}

impl CompileCase {
    pub fn inputs(&self) -> rsia_core::security::CompileInputs<'_> {
        rsia_core::security::CompileInputs {
            source: self.source,
            requested: &self.requested,
            read_scope_explicit: self.read_scope_explicit,
            ceiling_profile: self.ceiling_profile,
            trust: &self.trust,
            roots: &self.roots,
            denied_paths: &self.denied_paths,
            read_scope_ceiling: self.read_scope_ceiling,
            parent_policy: self.parent.as_ref(),
        }
    }
}

pub fn compile_case() -> impl Strategy<Value = CompileCase> {
    (
        source_trust(),
        policy_intent(),
        any::<bool>(),
        sandbox_mode(),
        workspace_trust(),
        roots(),
        denied_paths(),
        read_scope(),
        prop::option::of(effective_policy()),
    )
        .prop_map(
            |(
                source,
                requested,
                read_scope_explicit,
                ceiling_profile,
                trust,
                roots,
                denied_paths,
                read_scope_ceiling,
                parent,
            )| CompileCase {
                source,
                requested,
                read_scope_explicit,
                ceiling_profile,
                trust,
                roots,
                denied_paths,
                read_scope_ceiling,
                parent,
            },
        )
}

/// One owned evaluation input set with a sealed request digest.
#[derive(Debug, Clone)]
pub struct EvalCase {
    pub policy: EffectiveSecurityPolicy,
    pub ceiling_profile: SandboxMode,
    pub effects: Vec<RequestedEffect>,
    pub rule_decisions: Vec<RuleDecision>,
    pub surface: String,
}

impl EvalCase {
    pub fn snapshot(&self) -> SecuritySnapshot {
        SecuritySnapshot {
            snapshot_id: snapshot_id(),
            subject: subject(),
            policy_epoch: POLICY_EPOCH,
            requested_policy: PolicyIntent {
                profile: self.policy.profile,
                read_scope: self.policy.read_scope,
                approval: self.policy.approval,
            },
            active_policy: self.policy.clone(),
            ceiling_profile: self.ceiling_profile,
            policy_digest: digest(POLICY_DIGEST),
            evaluator_version: EVALUATOR_VERSION,
            frozen_at: now(),
        }
    }

    /// A request whose `request_digest` is the canonical digest of its own
    /// facts, so the evaluator's digest check passes.
    pub fn request(&self) -> SecurityRequest {
        let mut request = SecurityRequest {
            request_id: request_id(),
            subject: subject(),
            authorizer: Principal::User,
            required_effects: self.effects.clone(),
            execution_surface: ExecutionSurfaceId(self.surface.clone()),
            session_binding: session_binding(),
            snapshot_id: snapshot_id(),
            request_digest: digest(OTHER_DIGEST),
        };
        request.request_digest =
            rsia_core::security::request_digest(&request).expect("generated effects are valid");
        request
    }

    pub fn grant_view(&self, grants: Vec<CapabilityGrant>) -> GrantSnapshot {
        GrantSnapshot {
            policy_epoch: POLICY_EPOCH,
            grants,
        }
    }

    pub fn input<'a>(
        &'a self,
        snapshot: &'a SecuritySnapshot,
        grant_view: &'a GrantSnapshot,
        once_permit: Option<&'a OneShotPermit>,
    ) -> EvaluationInput<'a> {
        EvaluationInput {
            snapshot,
            rule_decisions: &self.rule_decisions,
            grant_view,
            once_permit,
            now: now(),
        }
    }
}

pub fn surface() -> impl Strategy<Value = String> {
    prop_oneof![
        Just(ExecutionSurfaceId::FS.to_owned()),
        Just(ExecutionSurfaceId::SHELL.to_owned()),
    ]
}

pub fn eval_case() -> impl Strategy<Value = EvalCase> {
    (
        effective_policy(),
        sandbox_mode(),
        prop::collection::vec((effect(), rule_decision()), 1..4),
        surface(),
    )
        .prop_map(|(policy, ceiling_profile, pairs, surface)| EvalCase {
            policy,
            ceiling_profile,
            effects: pairs.iter().map(|(effect, _)| effect.clone()).collect(),
            rule_decisions: pairs.into_iter().map(|(_, rule)| rule).collect(),
            surface,
        })
}

/// An evaluation case whose every effect is a pending, grantable confirmation
/// with no denial anywhere, so only L3 can authorize it.
pub fn pending_case() -> impl Strategy<Value = EvalCase> {
    (
        prop::collection::vec(effect(), 1..4),
        source_trust_that_may_hold_a_grant(),
        approval_policy_that_may_ask(),
        surface(),
    )
        .prop_map(|(effects, source, approval, surface)| {
            let mut actions: Vec<Action> = effects.iter().map(|effect| effect.action).collect();
            actions.sort();
            actions.dedup();
            EvalCase {
                policy: EffectiveSecurityPolicy {
                    profile: SandboxMode::DangerFullAccess,
                    source,
                    trust: WorkspaceTrust::Untrusted,
                    read_scope: ReadScope::FullDisk,
                    actions,
                    resources: ResourcePolicy {
                        workspace_roots: Vec::new(),
                        denied_paths: Vec::new(),
                    },
                    approval,
                },
                ceiling_profile: SandboxMode::DangerFullAccess,
                rule_decisions: effects
                    .iter()
                    .map(|_| RuleDecision::Ask {
                        grantable: true,
                        rule_id: None,
                    })
                    .collect(),
                effects,
                surface,
            }
        })
}
