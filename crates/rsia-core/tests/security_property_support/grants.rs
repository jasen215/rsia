//! Grant and one-shot permit builders for the L3 properties.
#![allow(dead_code)]

use proptest::prelude::*;
use rsia_protocol::security::{
    Action, CapabilityGrant, ExecutionSurfaceId, GrantConstraints, GrantId, GrantScope,
    OneShotPermit, PermitState, Principal, RequestedEffect, ResourceSelector, SecurityRequest,
    SecuritySnapshot,
};
use rsia_protocol::{PathAccess, Timestamp};

use super::*;

/// A grant that covers exactly one effect (316.1 §3.3).
pub fn covering_grant(id: GrantId, effect: &RequestedEffect, surface: &str) -> CapabilityGrant {
    let (resource, constraints) = match &effect.resource {
        ResourceSelector::Path { path, access } => (
            ResourceSelector::Path {
                path: path.clone(),
                access: *access,
            },
            GrantConstraints {
                cwd: CWD.to_owned(),
                path_access: Some(*access),
                command_prefix: None,
                exact_args_digest: None,
            },
        ),
        ResourceSelector::Command { argv } => (
            ResourceSelector::Command { argv: argv.clone() },
            GrantConstraints {
                cwd: CWD.to_owned(),
                path_access: None,
                command_prefix: Some(argv.clone()),
                exact_args_digest: None,
            },
        ),
    };
    CapabilityGrant {
        id,
        subject: subject(),
        authorizer: Principal::User,
        action: effect.action,
        resource,
        execution_surface: ExecutionSurfaceId(surface.to_owned()),
        constraints,
        scope: GrantScope::Session {
            approval_root: session_id(),
            workspace_id: workspace_id(),
        },
        source_approval_id: approval_id(),
        created_at: Timestamp::from_millis(NOW_MS - 1_000),
        expires_at: None,
    }
}

/// One guaranteed way to make a grant stop covering every effect.
#[derive(Debug, Clone, Copy)]
pub enum GrantBreak {
    Action,
    Subject,
    Surface,
    Cwd,
    Expired,
    Scope,
    Resource,
    AccessConstraint,
    PrefixConstraint,
    ExactArgsDigest,
}

pub fn grant_break() -> impl Strategy<Value = GrantBreak> {
    prop_oneof![
        Just(GrantBreak::Action),
        Just(GrantBreak::Subject),
        Just(GrantBreak::Surface),
        Just(GrantBreak::Cwd),
        Just(GrantBreak::Expired),
        Just(GrantBreak::Scope),
        Just(GrantBreak::Resource),
        Just(GrantBreak::AccessConstraint),
        Just(GrantBreak::PrefixConstraint),
        Just(GrantBreak::ExactArgsDigest),
    ]
}

fn other_surface(surface: &str) -> String {
    if surface == ExecutionSurfaceId::FS {
        ExecutionSurfaceId::SHELL.to_owned()
    } else {
        ExecutionSurfaceId::FS.to_owned()
    }
}

fn other_action(action: Action) -> Action {
    match action {
        Action::FsRead => Action::FsWrite,
        Action::FsWrite => Action::ShellExec,
        Action::ShellExec => Action::FsRead,
    }
}

/// Mutate a grant so that it no longer covers any effect. Every branch
/// removes a dimension `grant_covers` requires; none can add coverage.
pub fn break_grant(grant: &mut CapabilityGrant, kind: GrantBreak, surface: &str) {
    match kind {
        GrantBreak::Action => grant.action = other_action(grant.action),
        GrantBreak::Subject => grant.subject.agent_id = other_agent_id(),
        GrantBreak::Surface => grant.execution_surface = ExecutionSurfaceId(other_surface(surface)),
        GrantBreak::Cwd => grant.constraints.cwd = "/Users/dev/elsewhere".to_owned(),
        GrantBreak::Expired => grant.expires_at = Some(Timestamp::from_millis(NOW_MS - 1)),
        GrantBreak::Scope => {
            grant.scope = GrantScope::Turn {
                turn_id: turn_id(),
                workspace_id: workspace_id(),
            };
        }
        GrantBreak::Resource => {
            grant.resource = match &grant.resource {
                ResourceSelector::Path { access, .. } => ResourceSelector::Path {
                    path: "/__grant_break__".to_owned(),
                    access: *access,
                },
                ResourceSelector::Command { .. } => ResourceSelector::Command {
                    argv: vec!["__grant_break__".to_owned()],
                },
            };
        }
        GrantBreak::AccessConstraint => match &grant.resource {
            ResourceSelector::Path { .. } => grant.constraints.path_access = None,
            ResourceSelector::Command { .. } => {
                grant.constraints.path_access = Some(PathAccess::Read);
            }
        },
        GrantBreak::PrefixConstraint => match &grant.resource {
            ResourceSelector::Path { .. } => {
                grant.constraints.command_prefix = Some(vec!["git".to_owned()]);
            }
            ResourceSelector::Command { .. } => grant.constraints.command_prefix = None,
        },
        GrantBreak::ExactArgsDigest => {
            grant.constraints.exact_args_digest = Some(digest(OTHER_DIGEST));
        }
    }
}

/// A permit bound to the request and snapshot facts.
pub fn permit(
    state: PermitState,
    request: &SecurityRequest,
    snapshot: &SecuritySnapshot,
    expires_at: Timestamp,
) -> OneShotPermit {
    OneShotPermit {
        approval_id: approval_id(),
        request_id: request.request_id,
        request_digest: request.request_digest.clone(),
        policy_digest: snapshot.policy_digest.clone(),
        snapshot_id: snapshot.snapshot_id,
        expires_at,
        state,
    }
}

/// Four grant ids from the pool, one per possible effect of a generated case.
pub fn grant_id_pool() -> impl Strategy<Value = Vec<GrantId>> {
    prop::collection::vec(0usize..GRANT_IDS.len(), 4).prop_map(|indexes| {
        indexes
            .into_iter()
            .map(|index| grant_id(GRANT_IDS[index]))
            .collect()
    })
}

/// Two distinct grant ids, so `min` over the pair is defined.
pub fn distinct_grant_ids() -> impl Strategy<Value = (GrantId, GrantId)> {
    (0usize..GRANT_IDS.len(), 0usize..GRANT_IDS.len()).prop_map(|(left, right)| {
        let right = if left == right {
            (left + 1) % GRANT_IDS.len()
        } else {
            right
        };
        (grant_id(GRANT_IDS[left]), grant_id(GRANT_IDS[right]))
    })
}
