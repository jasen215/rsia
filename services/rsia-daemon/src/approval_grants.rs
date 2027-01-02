//! Lossless mapping of the legacy approval inputs onto ledger grants
//! (spec 316.2 §3.1, §3.3).
//!
//! Every session grant the daemon records today is one of three legacy inputs:
//! a `PermissionMatcher` the approver accepted, the `remember=true` exact
//! approval, or a `turn.start` `add_dirs` root. This module maps each of them
//! onto one [`CapabilityGrant`] without widening what the user agreed to: a
//! matcher the v1 grant vocabulary cannot express yields `None` and is counted
//! conservative, never approximated.

use std::path::PathBuf;
use std::sync::Mutex;

use rsia_core::permissions::{OneShotRoot, PermissionMatcher, SessionGrant, SessionGrantKey};
use rsia_core::security::{GrantFilter, GrantLedger, RevocationTombstone, normalize_path};
use rsia_protocol::methods::{SessionGrantState, SessionGrantView};
use rsia_protocol::security::{
    Action, CapabilityGrant, ExecutionSurfaceId, GrantConstraints, GrantScope, Principal,
    ResourceSelector, SecuritySubject,
};
use rsia_protocol::{
    ApprovalId, GrantId, PathAccess as WirePathAccess, PermissionRuleId, RootMode, SessionId,
    Timestamp, TurnId, WorkspaceId,
};

/// The ledger grant id one session grant view names.
///
/// A session grant keeps its 142 `rule_id` so existing audit lines stay
/// readable; the id is the grant id in another newtype (spec 316.2 §3.2.3).
#[must_use]
pub fn grant_id_of(rule_id: PermissionRuleId) -> GrantId {
    GrantId(rule_id.0)
}

/// The rule id a ledger grant is reported under.
#[must_use]
pub fn rule_id_of(grant_id: GrantId) -> PermissionRuleId {
    PermissionRuleId(grant_id.0)
}

/// Maps one legacy matcher onto a reusable grant (spec 316.2 §3.1).
///
/// `Path` becomes an fs grant on the fs surface, `CommandPrefix` a shell grant
/// on the shell surface. A `Tool` matcher has no v1 [`ResourceSelector`], and an
/// empty command prefix would widen to every command: both yield `None`, which
/// the caller reports as a conservative miss instead of writing a grant.
#[must_use]
pub fn capability_for_matcher(
    subject: &SecuritySubject,
    authorizer: Principal,
    keys: &SessionGrantKey,
    matcher: &PermissionMatcher,
    created_at: Timestamp,
    source_approval_id: ApprovalId,
) -> Option<CapabilityGrant> {
    let cwd = normalize_path(&keys.cwd.to_string_lossy()).ok()?;
    let (action, resource, path_access, command_prefix, execution_surface) = match matcher {
        PermissionMatcher::Path { path, access } => {
            let access = wire_access(*access);
            let action = match access {
                WirePathAccess::Read => Action::FsRead,
                WirePathAccess::Write => Action::FsWrite,
            };
            (
                action,
                ResourceSelector::Path {
                    path: path.to_string_lossy().into_owned(),
                    access,
                },
                Some(access),
                None,
                ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
            )
        }
        PermissionMatcher::CommandPrefix { argv } => {
            if argv.is_empty() {
                return None;
            }
            (
                Action::ShellExec,
                ResourceSelector::Command { argv: argv.clone() },
                None,
                Some(argv.clone()),
                ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned()),
            )
        }
        PermissionMatcher::Tool { .. } => return None,
    };
    Some(CapabilityGrant {
        id: GrantId::new(),
        subject: subject.clone(),
        authorizer,
        action,
        resource,
        execution_surface,
        constraints: GrantConstraints {
            cwd,
            path_access,
            command_prefix,
            exact_args_digest: None,
        },
        scope: GrantScope::Session {
            approval_root: keys.approval_root,
            workspace_id: keys.workspace.clone(),
        },
        source_approval_id,
        created_at,
        expires_at: None,
    })
}

/// Maps one ledger grant back to the session grant the evaluator reads
/// (spec 316.2 §3.3).
///
/// Only a `Session`-scoped grant with an fs or shell resource has a 142
/// projection; anything else yields `None` and is skipped by the caller.
#[must_use]
pub fn session_grant_from(grant: &CapabilityGrant) -> Option<SessionGrant> {
    let GrantScope::Session {
        approval_root,
        workspace_id,
    } = &grant.scope
    else {
        return None;
    };
    let matcher = match &grant.resource {
        ResourceSelector::Path { path, access } => PermissionMatcher::Path {
            path: PathBuf::from(path),
            access: core_access(*access),
        },
        ResourceSelector::Command { argv } => {
            PermissionMatcher::CommandPrefix { argv: argv.clone() }
        }
    };
    Some(SessionGrant {
        key: SessionGrantKey {
            approval_root: *approval_root,
            workspace: workspace_id.clone(),
            cwd: PathBuf::from(&grant.constraints.cwd),
            matcher,
        },
        rule_id: rule_id_of(grant.id),
        created_at: grant.created_at,
    })
}

/// The control-plane subject one approval root acts as when a legacy entry is
/// recorded without a frozen request (spec 316.2 §3.3).
///
/// Session grants recorded before 317.1 carries a subject name this fixed
/// placeholder agent, so re-adding the same grant stays idempotent.
#[must_use]
pub fn subject_for_root(approval_root: SessionId) -> Option<SecuritySubject> {
    let agent_id = rsia_protocol::AgentId::parse(LEGACY_AGENT).ok()?;
    Some(SecuritySubject {
        agent_id,
        session_id: approval_root,
        turn_id: None,
    })
}

/// The placeholder agent a legacy entry names when no request carried one.
const LEGACY_AGENT: &str = "legacy-session-grant";

/// The one way a `--add-dir` grant bundle can fail to build: a validated root
/// or the turn's working directory is not an absolute normalized path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TurnGrantRejected;

impl std::fmt::Display for TurnGrantRejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a --add-dir root or the turn cwd is not a normalized absolute path")
    }
}

/// One `Turn`-scope grant per validated `--add-dir` root (spec 316.2 §3.4, D5).
///
/// `resolve_add_dirs` already validated and canonicalized every root, so this
/// only maps one root onto one grant: a write root is `FsWrite` with
/// `path_access = Write`, a read root `FsRead` with `Read`, both on the fs
/// surface, with the turn's working directory as `constraints.cwd`. The scope
/// is the turn itself, so [`GrantLedger::end_turn`] drops the whole bundle when
/// the turn ends, and the zero approval id records that no approval asked for
/// it (the user's own `turn.start` did).
///
/// # Errors
///
/// Returns [`TurnGrantRejected`] when the turn's cwd or a root is not an
/// absolute normalized path, so the caller can fail the whole turn start
/// instead of committing half the bundle.
pub fn turn_grants_for_add_dirs(
    turn_id: TurnId,
    subject: &SecuritySubject,
    workspace_id: &WorkspaceId,
    cwd: &str,
    authorizer: Principal,
    roots: &[OneShotRoot],
    created_at: Timestamp,
) -> Result<Vec<CapabilityGrant>, TurnGrantRejected> {
    let cwd = normalize_path(cwd).map_err(|_| TurnGrantRejected)?;
    let mut grants = Vec::with_capacity(roots.len());
    for root in roots {
        let path = normalize_path(&root.path.to_string_lossy()).map_err(|_| TurnGrantRejected)?;
        let access = match root.mode {
            RootMode::Ro => WirePathAccess::Read,
            RootMode::Rw => WirePathAccess::Write,
        };
        let action = match access {
            WirePathAccess::Read => Action::FsRead,
            WirePathAccess::Write => Action::FsWrite,
        };
        grants.push(CapabilityGrant {
            id: GrantId::new(),
            subject: subject.clone(),
            authorizer: authorizer.clone(),
            action,
            resource: ResourceSelector::Path { path, access },
            execution_surface: ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned()),
            constraints: GrantConstraints {
                cwd: cwd.clone(),
                path_access: Some(access),
                command_prefix: None,
                exact_args_digest: None,
            },
            scope: GrantScope::Turn {
                turn_id,
                workspace_id: workspace_id.clone(),
            },
            source_approval_id: ApprovalId(ulid::Ulid::nil()),
            created_at,
            expires_at: None,
        });
    }
    Ok(grants)
}

/// The wire access of one core path access.
fn wire_access(access: rsia_core::permissions::PathAccess) -> WirePathAccess {
    match access {
        rsia_core::permissions::PathAccess::Read => WirePathAccess::Read,
        rsia_core::permissions::PathAccess::Write => WirePathAccess::Write,
    }
}

/// The core path access of one wire access.
fn core_access(access: WirePathAccess) -> rsia_core::permissions::PathAccess {
    match access {
        WirePathAccess::Read => rsia_core::permissions::PathAccess::Read,
        WirePathAccess::Write => rsia_core::permissions::PathAccess::Write,
    }
}

// --- spec 316.2 §3.2.4: the derived listing projection ---

/// Which grants one listing or one revoke names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantListScope {
    /// One approval root.
    Root(SessionId),
    /// Every root of one workspace.
    Workspace(WorkspaceId),
}

impl GrantListScope {
    fn filter(&self) -> GrantFilter {
        match self {
            Self::Root(root) => GrantFilter::ApprovalRoot(*root),
            Self::Workspace(workspace) => GrantFilter::Workspace(workspace.clone()),
        }
    }

    fn covers(&self, scope: &GrantScope) -> bool {
        match (self, scope) {
            (Self::Root(root), GrantScope::Session { approval_root, .. }) => approval_root == root,
            (Self::Workspace(workspace), GrantScope::Session { workspace_id, .. }) => {
                workspace_id == workspace
            }
            _ => false,
        }
    }
}

/// How many revoked grant views the daemon keeps for display (spec 316.2 D10).
const MAX_REVOKED_GRANT_VIEWS: usize = 64;

/// The bounded display map of revoked grants (spec 316.2 D10).
///
/// A tombstone keeps the grant id, the reason and the time but not the grant,
/// so a listing that must still show a revoked row's matcher and creation time
/// needs one bounded record per revoke. This is a display cache only: the
/// tombstone is the authority and nothing reads this map to authorize a call.
#[derive(Debug, Default)]
pub struct RevokedGrantViews {
    entries: Mutex<Vec<RevokedGrantEntry>>,
}

#[derive(Debug, Clone)]
struct RevokedGrantEntry {
    approval_root: SessionId,
    workspace_id: WorkspaceId,
    view: SessionGrantView,
}

impl RevokedGrantEntry {
    fn covered_by(&self, scope: &GrantListScope) -> bool {
        match scope {
            GrantListScope::Root(root) => self.approval_root == *root,
            GrantListScope::Workspace(workspace) => self.workspace_id == *workspace,
        }
    }
}

impl RevokedGrantViews {
    /// An empty map.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Record the row of one grant the ledger just revoked.
    ///
    /// A grant outside `GrantScope::Session`, or one the listing projection
    /// cannot express, records nothing: no listing would have shown it.
    pub fn record(&self, grant: &CapabilityGrant, tombstone: &RevocationTombstone) {
        let GrantScope::Session {
            approval_root,
            workspace_id,
        } = &grant.scope
        else {
            return;
        };
        let Some(projected) = session_grant_from(grant) else {
            return;
        };
        let view = SessionGrantView {
            rule_id: projected.rule_id,
            session_id: *approval_root,
            summary: rsia_core::permissions::render_matcher(&projected.key.matcher),
            matcher: crate::permissions::wire_matcher(&projected.key.matcher),
            created_at: projected.created_at,
            grant_id: Some(grant.id),
            state: Some(SessionGrantState::Revoked),
            expires_at: grant.expires_at,
            source_approval_id: Some(grant.source_approval_id),
            revoked_reason: Some(tombstone.reason.clone()),
            revoked_at: Some(tombstone.at),
        };
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries.retain(|entry| entry.view.grant_id != view.grant_id);
        if entries.len() >= MAX_REVOKED_GRANT_VIEWS {
            entries.remove(0);
        }
        entries.push(RevokedGrantEntry {
            approval_root: *approval_root,
            workspace_id: workspace_id.clone(),
            view,
        });
    }

    /// Every revoked row one listing scope covers.
    #[must_use]
    pub fn list(&self, scope: &GrantListScope) -> Vec<SessionGrantView> {
        let entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        entries
            .iter()
            .filter(|entry| entry.covered_by(scope))
            .map(|entry| entry.view.clone())
            .collect()
    }

    /// Forget every revoked row of one root, or every row when `None`
    /// (spec 316.2 §3.2.4: tombstones live as long as the session).
    pub fn clear(&self, approval_root: Option<SessionId>) {
        let mut entries = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match approval_root {
            Some(root) => entries.retain(|entry| entry.approval_root != root),
            None => entries.clear(),
        }
    }
}

/// One wire view per live or revoked ledger grant of `scope`
/// (spec 316.2 §3.2.4, AC-8).
///
/// The state is derived, never stored: a grant still in the snapshot past its
/// `expires_at` lists as `expired`, a grant the ledger revoked lists from the
/// display map as `revoked`, everything else as `active`. A `Turn` grant has no
/// session projection and never appears.
#[must_use]
pub fn session_grant_views(
    ledger: &GrantLedger,
    revoked: &RevokedGrantViews,
    scope: &GrantListScope,
    now: Timestamp,
) -> Vec<SessionGrantView> {
    let mut views: Vec<SessionGrantView> = ledger
        .grants_for(&scope.filter())
        .iter()
        .filter(|grant| scope.covers(&grant.scope))
        .filter_map(|grant| {
            let projected = session_grant_from(grant)?;
            let expired = grant.expires_at.is_some_and(|expires_at| expires_at <= now);
            Some(SessionGrantView {
                rule_id: projected.rule_id,
                session_id: projected.key.approval_root,
                summary: rsia_core::permissions::render_matcher(&projected.key.matcher),
                matcher: crate::permissions::wire_matcher(&projected.key.matcher),
                created_at: projected.created_at,
                grant_id: Some(grant.id),
                state: Some(if expired {
                    SessionGrantState::Expired
                } else {
                    SessionGrantState::Active
                }),
                expires_at: grant.expires_at,
                source_approval_id: Some(grant.source_approval_id),
                revoked_reason: None,
                revoked_at: None,
            })
        })
        .collect();
    views.extend(revoked.list(scope));
    views.sort_by_key(|view| (view.created_at, view.rule_id));
    views
}
