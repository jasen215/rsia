//! The single in-memory scope grant ledger (spec 316.1 §3.2, §3.3).
//!
//! [`GrantLedger`] wraps the one [`SecurityPublication`] and adds what the v1
//! contract attributes to the ledger side: bundle-atomic commits of reusable
//! `Turn`/`Session` grants, the revocation tombstones, turn and session
//! cleanup, expiry sweeps and the listing queries. It keeps no second source
//! of truth: the active grant set is `SecurityPublication`'s `GrantSnapshot`,
//! and every mutation goes through [`SecurityPublication::commit_grants`],
//! which owns the `policy_epoch` rule per scope (315.3 §3.1 rule 3).
//!
//! `OneShotPermit` records never enter this ledger; they live in
//! [`crate::security::PermitStore`] and never touch the publication.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use rsia_protocol::security::{
    Action, CapabilityGrant, GrantId, GrantScope, GrantSnapshot, ResourceSelector,
};
use rsia_protocol::{SessionId, Timestamp, TurnId, WorkspaceId};

use super::normalize_path;
use super::publish::{CommitGrantsError, SecurityPublication};

/// Most `GrantScope::Session` grants one approval root may hold (316.1 §8).
///
/// The same limit the 142 session grant store enforced; the daemon re-exports
/// this constant so existing `crate::permissions::SESSION_GRANT_LIMIT` paths
/// keep naming one value.
pub const SESSION_GRANT_LIMIT: usize = 256;

/// The audit view of one revoked grant (316.1 §3.3): no coverage data, never
/// part of a `GrantSnapshot`, a digest or a decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationTombstone {
    pub grant_id: GrantId,
    /// One secret-free audit line.
    pub reason: String,
    pub at: Timestamp,
}

/// A ledger tombstone plus the scope the removed grant carried.
///
/// The scope is a ledger-internal cleanup key: it decides which tombstones a
/// session end drops. It never leaves the ledger and never enters a view.
#[derive(Debug, Clone)]
struct TombstoneEntry {
    tombstone: RevocationTombstone,
    scope: GrantScope,
}

/// Which active grants a listing asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GrantFilter {
    All,
    ApprovalRoot(SessionId),
    Turn(TurnId),
    Workspace(WorkspaceId),
}

/// Why one grant was refused (fail closed; nothing in the bundle lands).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GrantRejected {
    /// `constraints.cwd` is not an absolute path (317.1 §3.2 form).
    CwdNotAbsolute,
    /// `constraints.cwd` is absolute but not normalized.
    CwdNotNormalized,
    /// The resource does not fit the action (v1: `fs_*` need `Path`,
    /// `shell_exec` needs `Command`).
    ResourceActionMismatch,
    /// A constraint the action requires is missing.
    MissingConstraint,
    /// A constraint the action cannot honour is set.
    UnexpectedConstraint,
    /// `expires_at` is not after `created_at` and `now`.
    InvalidExpiry,
    /// `GrantScope::Turn` names a turn that is not the subject's turn.
    ScopeSubjectMismatch,
}

impl GrantRejected {
    /// The stable, secret-free code an audit line or an error message carries.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CwdNotAbsolute => "cwd_not_absolute",
            Self::CwdNotNormalized => "cwd_not_normalized",
            Self::ResourceActionMismatch => "resource_action_mismatch",
            Self::MissingConstraint => "missing_constraint",
            Self::UnexpectedConstraint => "unexpected_constraint",
            Self::InvalidExpiry => "invalid_expiry",
            Self::ScopeSubjectMismatch => "scope_subject_mismatch",
        }
    }
}

impl std::fmt::Display for GrantRejected {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

/// Why a ledger mutation was refused (fail closed, no partial update).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerError {
    /// One grant failed validation; the whole bundle is refused.
    Rejected(GrantRejected),
    /// A grant id is already present with different content, or the bundle
    /// repeats an id.
    Conflict(GrantId),
    /// The approval root already holds [`SESSION_GRANT_LIMIT`] session grants.
    Capacity { approval_root: SessionId },
    /// `policy_epoch` would overflow `u64`.
    EpochOverflow,
}

impl std::fmt::Display for LedgerError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Rejected(reason) => write!(formatter, "grant refused: {reason}"),
            Self::Conflict(id) => write!(formatter, "grant id conflict: {id}"),
            Self::Capacity { approval_root } => {
                write!(formatter, "session grant limit reached for {approval_root}")
            }
            Self::EpochOverflow => formatter.write_str("policy epoch overflow"),
        }
    }
}

impl std::error::Error for LedgerError {}

/// Result of one committed bundle.
#[derive(Debug, Clone)]
pub struct LedgerCommit {
    /// The grant snapshot after the commit; unchanged sets return the current
    /// snapshot without advancing the epoch.
    pub snapshot: Arc<GrantSnapshot>,
    /// Grants newly added by this call (idempotent repeats excluded).
    pub added: usize,
}

/// Result of one revoke.
#[derive(Debug, Clone)]
pub enum RevokeOutcome {
    Revoked {
        snapshot: Arc<GrantSnapshot>,
        tombstone: RevocationTombstone,
    },
    /// No active grant carries this id.
    NotFound,
}

/// The daemon's single in-memory scope grant ledger (316.1 §3.2).
pub struct GrantLedger {
    publication: Arc<SecurityPublication>,
    revoked: Mutex<HashMap<GrantId, TombstoneEntry>>,
}

impl GrantLedger {
    /// A ledger over the one process-wide publication.
    #[must_use]
    pub fn new(publication: Arc<SecurityPublication>) -> Self {
        Self {
            publication,
            revoked: Mutex::new(HashMap::new()),
        }
    }

    /// Commit one bundle of reusable scope grants atomically (316.1 §3.2).
    ///
    /// Every grant is validated first and the capacity limit is checked on the
    /// draft, so a bundle either lands whole or leaves nothing behind. An
    /// equal grant already present is an idempotent repeat; the same id with
    /// different content is a conflict. Expired grants are swept in the same
    /// commit, so the ledger never keeps an expired grant as active.
    ///
    /// # Errors
    ///
    /// - [`LedgerError::Rejected`] when one grant fails validation;
    /// - [`LedgerError::Conflict`] when an id repeats in the bundle or already
    ///   exists with different content;
    /// - [`LedgerError::Capacity`] when an approval root would exceed
    ///   [`SESSION_GRANT_LIMIT`];
    /// - [`LedgerError::EpochOverflow`] when the publication epoch is at
    ///   `u64::MAX`.
    pub fn commit_grants(
        &self,
        grants: &[CapabilityGrant],
        now: Timestamp,
    ) -> Result<LedgerCommit, LedgerError> {
        for grant in grants {
            validate_grant(grant, now)?;
        }
        self.commit(now, |draft| {
            let mut incoming: Vec<&CapabilityGrant> = Vec::new();
            for grant in grants {
                match draft.iter().find(|existing| existing.id == grant.id) {
                    Some(existing) if existing == grant => {}
                    Some(_) => return Err(LedgerError::Conflict(grant.id)),
                    None => {
                        if incoming.iter().any(|other| other.id == grant.id) {
                            return Err(LedgerError::Conflict(grant.id));
                        }
                        incoming.push(grant);
                    }
                }
            }
            check_capacity(draft, &incoming)?;
            let added = incoming.len();
            draft.extend(incoming.into_iter().cloned());
            Ok(added)
        })
        .map(|commit| LedgerCommit {
            snapshot: commit.snapshot,
            added: commit.changed,
        })
    }

    /// Revoke one grant: remove it from the active set and keep the tombstone
    /// in the same commit (316.1 §3.3).
    ///
    /// The tombstone is written only when the removal lands, and the tombstone
    /// lock is held across the commit: a session clear that commits in that
    /// window then drops this tombstone with the rest of its session instead of
    /// keeping one for a session that has already ended. No other entry point
    /// takes the tombstone lock before the publication lock, so the order cannot
    /// deadlock.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::EpochOverflow`] when the epoch is at `u64::MAX`.
    pub fn revoke(
        &self,
        grant_id: GrantId,
        reason: &str,
        at: Timestamp,
    ) -> Result<RevokeOutcome, LedgerError> {
        let mut revoked = lock(&self.revoked);
        let mut removed_scope = None;
        let commit = self.commit(at, |draft| {
            let Some(index) = draft.iter().position(|grant| grant.id == grant_id) else {
                return Ok(0);
            };
            let removed = draft.remove(index);
            removed_scope = Some(removed.scope);
            Ok(1)
        })?;
        let Some(scope) = removed_scope else {
            return Ok(RevokeOutcome::NotFound);
        };
        let tombstone = RevocationTombstone {
            grant_id,
            reason: reason.to_owned(),
            at,
        };
        revoked.insert(
            grant_id,
            TombstoneEntry {
                tombstone: tombstone.clone(),
                scope,
            },
        );
        Ok(RevokeOutcome::Revoked {
            snapshot: commit.snapshot,
            tombstone,
        })
    }

    /// Drop every `Turn` grant of one finished turn (316.1 §3.2).
    ///
    /// Turn-scope lifecycle changes never advance `policy_epoch` and never
    /// change a `snapshot_id`: the publication installs a new grant snapshot
    /// at the current epoch (315.3 §3.1 rule 3).
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::EpochOverflow`] when the epoch is at `u64::MAX`.
    pub fn end_turn(&self, turn_id: TurnId, now: Timestamp) -> Result<usize, LedgerError> {
        self.commit(now, |draft| {
            let before = draft.len();
            draft.retain(|grant| {
                !matches!(&grant.scope, GrantScope::Turn { turn_id: bound, .. } if *bound == turn_id)
            });
            Ok(before - draft.len())
        })
        .map(|commit| commit.changed)
    }

    /// Drop every `Session` grant of one approval root and its tombstones
    /// (316.1 §8 rule 2: tombstones live as long as the session).
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::EpochOverflow`] when the epoch is at `u64::MAX`.
    pub fn clear_session(
        &self,
        approval_root: SessionId,
        now: Timestamp,
    ) -> Result<usize, LedgerError> {
        let removed = self.commit(now, |draft| {
            let before = draft.len();
            draft.retain(|grant| {
                !matches!(&grant.scope, GrantScope::Session { approval_root: bound, .. } if *bound == approval_root)
            });
            Ok(before - draft.len())
        })?;
        lock(&self.revoked).retain(|_, entry| {
            !matches!(&entry.scope, GrantScope::Session { approval_root: bound, .. } if *bound == approval_root)
        });
        Ok(removed.changed)
    }

    /// Drop every grant and every tombstone (estop, config apply, agent create).
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::EpochOverflow`] when the epoch is at `u64::MAX`.
    pub fn clear_all(&self, now: Timestamp) -> Result<usize, LedgerError> {
        let removed = self.commit(now, |draft| {
            let changed = draft.len();
            draft.clear();
            Ok(changed)
        })?;
        lock(&self.revoked).clear();
        Ok(removed.changed)
    }

    /// Sweep the grants whose `expires_at` has passed (316.1 §3.2).
    ///
    /// Decision paths reject an expired grant on their own (`grant_covers`
    /// checks `expires_at > now`); this sweep only removes it from the active
    /// set, and every other ledger mutation runs it too.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::EpochOverflow`] when the epoch is at `u64::MAX`.
    pub fn expire_due(&self, now: Timestamp) -> Result<usize, LedgerError> {
        // The sweep runs ahead of the mutation inside `commit`, so an expiry
        // sweep reports the swept count and adds nothing of its own.
        self.commit(now, |_draft| Ok(0)).map(|commit| commit.swept)
    }

    /// The current active grant view; members are the active grants.
    #[must_use]
    pub fn active(&self) -> Arc<GrantSnapshot> {
        self.publication.grant_snapshot()
    }

    /// The active grants a listing asks for, in `GrantId` order.
    #[must_use]
    pub fn grants_for(&self, filter: &GrantFilter) -> Vec<CapabilityGrant> {
        let snapshot = self.publication.grant_snapshot();
        snapshot
            .grants
            .iter()
            .filter(|grant| match filter {
                GrantFilter::All => true,
                GrantFilter::ApprovalRoot(root) => matches!(
                    &grant.scope,
                    GrantScope::Session { approval_root, .. } if approval_root == root
                ),
                GrantFilter::Turn(turn) => matches!(
                    &grant.scope,
                    GrantScope::Turn { turn_id, .. } if turn_id == turn
                ),
                GrantFilter::Workspace(workspace) => match &grant.scope {
                    GrantScope::Turn { workspace_id, .. }
                    | GrantScope::Session { workspace_id, .. } => workspace_id == workspace,
                },
            })
            .cloned()
            .collect()
    }

    /// The revocation tombstones of one approval root, oldest first.
    #[must_use]
    pub fn tombstones(&self, approval_root: SessionId) -> Vec<RevocationTombstone> {
        let revoked = lock(&self.revoked);
        let mut found: Vec<RevocationTombstone> = revoked
            .values()
            .filter(|entry| {
                matches!(&entry.scope, GrantScope::Session { approval_root: bound, .. } if *bound == approval_root)
            })
            .map(|entry| entry.tombstone.clone())
            .collect();
        found.sort_by(|left, right| {
            left.at
                .cmp(&right.at)
                .then(left.grant_id.cmp(&right.grant_id))
        });
        found
    }

    /// The tombstone of one revoked grant (317.1 §4 reads it by `grant_id`).
    #[must_use]
    pub fn tombstone(&self, grant_id: GrantId) -> Option<RevocationTombstone> {
        lock(&self.revoked)
            .get(&grant_id)
            .map(|entry| entry.tombstone.clone())
    }

    /// Whether `approval_root` may record one more `Session` grant.
    #[must_use]
    pub fn capacity_ok(&self, approval_root: SessionId) -> bool {
        let snapshot = self.publication.grant_snapshot();
        session_grant_count(&snapshot.grants, approval_root) < SESSION_GRANT_LIMIT
    }

    /// One mutation under the single serial boundary: sweep, mutate, commit.
    ///
    /// Returns the committed snapshot, the count the mutation reported and how
    /// many expired grants the sweep removed ahead of it.
    fn commit(
        &self,
        now: Timestamp,
        mutate: impl FnOnce(&mut Vec<CapabilityGrant>) -> Result<usize, LedgerError>,
    ) -> Result<SweptCommit, LedgerError> {
        let mut changed = 0usize;
        let mut swept = 0usize;
        let snapshot = self
            .publication
            .commit_grants(|draft| -> Result<(), LedgerError> {
                let before = draft.len();
                draft.retain(|grant| !expired(grant, now));
                swept = before - draft.len();
                changed = mutate(draft)?;
                Ok(())
            })
            .map_err(|error| match error {
                CommitGrantsError::EpochOverflow => LedgerError::EpochOverflow,
                CommitGrantsError::DuplicateGrantId(id) => LedgerError::Conflict(id),
                CommitGrantsError::Rejected(reason) => reason,
            })?;
        Ok(SweptCommit {
            snapshot,
            changed,
            swept,
        })
    }
}

/// One commit plus the two counts the entry points report.
struct SweptCommit {
    snapshot: Arc<GrantSnapshot>,
    /// What the mutation itself added or removed.
    changed: usize,
    /// Expired grants the sweep removed before the mutation ran.
    swept: usize,
}

/// Whether `grant` has expired at `now`.
fn expired(grant: &CapabilityGrant, now: Timestamp) -> bool {
    grant.expires_at.is_some_and(|expires_at| expires_at <= now)
}

/// The number of active `Session` grants one approval root holds.
fn session_grant_count(grants: &[CapabilityGrant], approval_root: SessionId) -> usize {
    grants
        .iter()
        .filter(|grant| {
            matches!(&grant.scope, GrantScope::Session { approval_root: bound, .. } if *bound == approval_root)
        })
        .count()
}

/// Refuse a bundle that would push one approval root past
/// [`SESSION_GRANT_LIMIT`].
fn check_capacity(
    draft: &[CapabilityGrant],
    incoming: &[&CapabilityGrant],
) -> Result<(), LedgerError> {
    let mut roots: Vec<SessionId> = Vec::new();
    for grant in incoming {
        if let GrantScope::Session { approval_root, .. } = &grant.scope
            && !roots.contains(approval_root)
        {
            roots.push(*approval_root);
        }
    }
    for root in roots {
        let added = incoming
            .iter()
            .filter(|grant| {
                matches!(
                    &grant.scope,
                    GrantScope::Session { approval_root, .. } if *approval_root == root
                )
            })
            .count();
        if session_grant_count(draft, root) + added > SESSION_GRANT_LIMIT {
            return Err(LedgerError::Capacity {
                approval_root: root,
            });
        }
    }
    Ok(())
}

/// Validate one grant against §3.1's constraint rules (316.1 §3.1, §3.2).
///
/// The optional constraint dimensions are never a wildcard: a grant must state
/// the dimension its action needs, and must not carry one the action cannot
/// honour.
fn validate_grant(grant: &CapabilityGrant, now: Timestamp) -> Result<(), LedgerError> {
    match normalize_path(&grant.constraints.cwd) {
        Err(_) => return Err(LedgerError::Rejected(GrantRejected::CwdNotAbsolute)),
        Ok(normalized) if normalized != grant.constraints.cwd => {
            return Err(LedgerError::Rejected(GrantRejected::CwdNotNormalized));
        }
        Ok(_) => {}
    }
    if let Some(expires_at) = grant.expires_at
        && (expires_at <= grant.created_at || expires_at <= now)
    {
        return Err(LedgerError::Rejected(GrantRejected::InvalidExpiry));
    }
    if let GrantScope::Turn { turn_id, .. } = &grant.scope
        && grant.subject.turn_id.is_some_and(|bound| bound != *turn_id)
    {
        return Err(LedgerError::Rejected(GrantRejected::ScopeSubjectMismatch));
    }
    let constraints = &grant.constraints;
    match (grant.action, &grant.resource) {
        (Action::FsRead | Action::FsWrite, ResourceSelector::Path { .. }) => {
            if constraints.path_access.is_none() {
                return Err(LedgerError::Rejected(GrantRejected::MissingConstraint));
            }
            if constraints.command_prefix.is_some() {
                return Err(LedgerError::Rejected(GrantRejected::UnexpectedConstraint));
            }
        }
        (Action::ShellExec, ResourceSelector::Command { .. }) => {
            if constraints
                .command_prefix
                .as_ref()
                .is_none_or(Vec::is_empty)
            {
                return Err(LedgerError::Rejected(GrantRejected::MissingConstraint));
            }
            if constraints.path_access.is_some() {
                return Err(LedgerError::Rejected(GrantRejected::UnexpectedConstraint));
            }
        }
        _ => {
            return Err(LedgerError::Rejected(GrantRejected::ResourceActionMismatch));
        }
    }
    Ok(())
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}
