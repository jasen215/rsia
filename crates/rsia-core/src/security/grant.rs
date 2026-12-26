//! Grant coverage predicate for L3 evaluation (spec 316.1 §3.3).
//!
//! 315.2 `evaluate` consumes this predicate; 316.1 owns the grant lifecycle
//! and reuses these per-dimension coverage rules.

use rsia_protocol::security::{
    CapabilityGrant, GrantScope, RequestedEffect, ResourceSelector, SecurityRequest,
};
use rsia_protocol::{PathAccess, Timestamp};

use super::{normalize_path, same_subject_identity};

/// Whether one reusable scope grant covers a request effect (316.1 §3.3).
///
/// Every dimension is covered by request facts; a missing optional constraint
/// never acts as a wildcard.
pub fn grant_covers(
    grant: &CapabilityGrant,
    effect: &RequestedEffect,
    request: &SecurityRequest,
    now: Timestamp,
) -> bool {
    if !same_subject_identity(&grant.subject, &request.subject) {
        return false;
    }
    if grant.action != effect.action || grant.execution_surface != request.execution_surface {
        return false;
    }
    if !scope_covers(&grant.scope, request) {
        return false;
    }
    if grant.expires_at.is_some_and(|expires_at| expires_at <= now) {
        return false;
    }
    if !paths_equal(&grant.constraints.cwd, &request.session_binding.cwd) {
        return false;
    }
    if let Some(digest) = &grant.constraints.exact_args_digest
        && *digest != request.request_digest
    {
        return false;
    }
    match (&grant.resource, &effect.resource) {
        (
            ResourceSelector::Path {
                path: granted,
                access: granted_access,
            },
            ResourceSelector::Path {
                path: requested,
                access: requested_access,
            },
        ) => {
            let path_access_covers = grant
                .constraints
                .path_access
                .is_some_and(|path_access| access_covers(path_access, *requested_access));
            if !paths_equal(granted, requested)
                || !access_covers(*granted_access, *requested_access)
                || grant.constraints.command_prefix.is_some()
                || !path_access_covers
            {
                return false;
            }
            true
        }
        (
            ResourceSelector::Command { argv: granted },
            ResourceSelector::Command { argv: requested },
        ) => {
            let prefix_covers = grant
                .constraints
                .command_prefix
                .as_ref()
                .is_some_and(|prefix| !prefix.is_empty() && requested.starts_with(prefix));
            if grant.constraints.path_access.is_some()
                || granted.is_empty()
                || !requested.starts_with(granted)
                || !prefix_covers
            {
                return false;
            }
            true
        }
        _ => false,
    }
}

fn scope_covers(scope: &GrantScope, request: &SecurityRequest) -> bool {
    match scope {
        GrantScope::Turn {
            turn_id,
            workspace_id,
        } => {
            request.subject.turn_id.as_ref() == Some(turn_id)
                && *workspace_id == request.session_binding.workspace_id
        }
        GrantScope::Session {
            approval_root,
            workspace_id,
        } => {
            *approval_root == request.session_binding.approval_root
                && *workspace_id == request.session_binding.workspace_id
        }
    }
}

fn paths_equal(left: &str, right: &str) -> bool {
    if left == right {
        return true;
    }
    match (normalize_path(left), normalize_path(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => false,
    }
}

fn access_covers(granted: PathAccess, requested: PathAccess) -> bool {
    matches!(
        (granted, requested),
        (PathAccess::Write, _) | (PathAccess::Read, PathAccess::Read)
    )
}
