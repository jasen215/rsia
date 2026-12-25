//! The effective roots one gate evaluation mounts (spec 45.2 §3.5).
//!
//! The rule layer decides *whether* a call may run; this module decides *where*
//! it may run. An `Allow` path rule becomes an [`ExternalRoot`] the fs, shell,
//! and sandbox layers can mount. The stored rule path is already canonical
//! (Task 1 and Task 3 write canonical paths), so it is trusted here: following
//! it again would let a later symlink swap widen the prefix.

use std::path::{Component, Path, PathBuf};

use rsia_protocol::{PermissionRuleId, RootMode, WorkspaceId};

use crate::domain::WorkspaceRoot;

use super::matcher::is_expired;
use super::types::{
    ExternalRoot, OneShotRoot, PathAccess, PermissionEffect, PermissionMatcher, PermissionSnapshot,
    SessionGrant,
};

/// The id when `path` is exactly `<data_root>/workspaces/<valid user id>`.
///
/// The shape is the whole test: `path` names an internal workspace root only
/// when it is one component below `<data_root>/workspaces` and that component
/// is a user id. `e_` ids, reserved words, uppercase, and nested paths are not
/// internal roots.
#[must_use]
pub fn internal_workspace_id(path: &Path, data_root: &Path) -> Option<WorkspaceId> {
    let relative = path.strip_prefix(data_root).ok()?;
    let mut components = relative.components();
    match components.next()? {
        Component::Normal(first) if first == "workspaces" => {}
        _ => return None,
    }
    let Some(Component::Normal(id)) = components.next() else {
        return None;
    };
    if components.next().is_some() {
        return None;
    }
    WorkspaceId::parse_user(id.to_str()?).ok()
}

/// Whether `path` is exactly the root of one internal workspace.
#[must_use]
pub fn is_internal_workspace_root(path: &Path, data_root: &Path) -> bool {
    internal_workspace_id(path, data_root).is_some()
}

/// Every root one tool invocation may mount.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EffectiveRoots {
    /// The frozen workspace roots.
    pub workspace: Vec<WorkspaceRoot>,
    /// The roots `Allow` path rules grant.
    pub external: Vec<ExternalRoot>,
    /// The roots one approval or `--add-dir` grants for this invocation.
    pub one_shot: Vec<OneShotRoot>,
}

impl EffectiveRoots {
    /// A copy with `roots` appended to the one-shot set.
    ///
    /// A one-shot root lives for exactly one invocation: the caller builds this
    /// value per call and drops it afterwards, so nothing outlives the call.
    #[must_use]
    pub fn with_one_shot(&self, roots: &[OneShotRoot]) -> Self {
        let mut next = self.clone();
        next.one_shot.extend(roots.iter().cloned());
        next
    }

    /// Every external mount, with one-shot roots spelled as [`ExternalRoot`].
    ///
    /// A one-shot root has no rule behind it, so it carries a fresh identifier;
    /// the identifier is for audit only and never enters a rule file.
    #[must_use]
    pub fn mounts(&self) -> Vec<ExternalRoot> {
        let mut mounts = self.external.clone();
        mounts.extend(self.one_shot.iter().map(|root| ExternalRoot {
            path: root.path.clone(),
            mode: root.mode,
            rule_id: PermissionRuleId::new(),
        }));
        mounts
    }
}

/// The external roots the `Allow` path rules grant.
///
/// `snapshot.user` is walked before `snapshot.project`. Only unexpired `Allow`
/// path rules contribute. A rule whose stored path is inside a workspace root is dropped:
/// the workspace root's mode is the hard upper bound and an external write rule
/// may never upgrade a read-only root. A path named more than once keeps one
/// entry, and `Write` beats `Read` on the same path.
#[must_use]
pub fn external_roots(
    snapshot: &PermissionSnapshot,
    workspace_roots: &[WorkspaceRoot],
) -> Vec<ExternalRoot> {
    let workspace = canonical_workspace_roots(workspace_roots);
    external_roots_against(snapshot, &workspace)
}

/// The external roots the `Allow` path rules grant, against canonical roots.
pub(crate) fn external_roots_against(
    snapshot: &PermissionSnapshot,
    canonical_workspace: &[PathBuf],
) -> Vec<ExternalRoot> {
    let mut roots: Vec<ExternalRoot> = Vec::new();
    for rule in snapshot.user.iter().chain(snapshot.project.iter()) {
        if rule.effect != PermissionEffect::Allow || is_expired(rule) {
            continue;
        }
        let PermissionMatcher::Path { path, access } = &rule.matcher else {
            continue;
        };
        if canonical_workspace
            .iter()
            .any(|root| path.starts_with(root))
        {
            continue;
        }
        let mode = match access {
            PathAccess::Read => RootMode::Ro,
            PathAccess::Write => RootMode::Rw,
        };
        match roots.iter_mut().find(|existing| existing.path == *path) {
            Some(existing) => {
                if mode == RootMode::Rw && existing.mode == RootMode::Ro {
                    existing.mode = RootMode::Rw;
                    existing.rule_id = rule.id;
                }
            }
            None => roots.push(ExternalRoot {
                path: path.clone(),
                mode,
                rule_id: rule.id,
            }),
        }
    }
    roots
}

/// The canonical path of every workspace root, in declaration order.
pub(crate) fn canonical_workspace_roots(roots: &[WorkspaceRoot]) -> Vec<PathBuf> {
    roots
        .iter()
        .map(|root| canonical_root(&root.path))
        .collect()
}

/// The external roots the live session grants mount (spec 142 §3.5).
///
/// A grant is a per-session authorization, so its path must be mounted for the
/// calls it decides; otherwise an `AllowSession` verdict would run inside a
/// sandbox that still refuses the path. Only `Path` matchers contribute a
/// root; a command or tool grant authorizes a call but mounts nothing. A path
/// named more than once keeps one entry, and `Write` beats `Read`, exactly as
/// [`external_roots`] does.
#[must_use]
pub fn session_grant_roots(grants: &[SessionGrant]) -> Vec<ExternalRoot> {
    let mut roots: Vec<ExternalRoot> = Vec::new();
    for grant in grants {
        let PermissionMatcher::Path { path, access } = &grant.key.matcher else {
            continue;
        };
        let mode = match access {
            PathAccess::Read => RootMode::Ro,
            PathAccess::Write => RootMode::Rw,
        };
        match roots.iter_mut().find(|existing| existing.path == *path) {
            Some(existing) => {
                if mode == RootMode::Rw && existing.mode == RootMode::Ro {
                    existing.mode = RootMode::Rw;
                    existing.rule_id = grant.rule_id;
                }
            }
            None => roots.push(ExternalRoot {
                path: path.clone(),
                mode,
                rule_id: grant.rule_id,
            }),
        }
    }
    roots
}

/// The canonical path of a root, falling back to its configured path.
pub(crate) fn canonical_root(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}
