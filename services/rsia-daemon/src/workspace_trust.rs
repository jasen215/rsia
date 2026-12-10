//! Workspace trust as a turn reads it (spec 240.3 §3.3, §3.5).
//!
//! Trust is a property of the workspace, read once when a turn starts and
//! frozen with the rest of the context. An untrusted workspace narrows the
//! turn to the existing read-only scope after normal resolution, so no session
//! request or agent default can widen it.

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::policy::GroupToolScope;
use rsia_extension::Capability;
use rsia_protocol::{GroupToolProfile, WorkspaceId, WorkspaceTrust};
use rsia_storage::registry::Registry;

/// Read the workspace trust a new turn freezes.
///
/// A missing workspace, an ephemeral workspace (never listed), a read failure,
/// or a row without the field all read as [`WorkspaceTrust::Untrusted`]. The
/// fallback is fail-closed on purpose: a storage problem must never grant
/// more than the workspace was proven to have.
pub(crate) fn read(registry: &dyn Registry, workspace: &WorkspaceId) -> WorkspaceTrust {
    if workspace.is_ephemeral() {
        return WorkspaceTrust::Untrusted;
    }
    match registry.get_workspace(workspace.clone()) {
        Ok(workspace) => workspace.trust,
        Err(error) => {
            tracing::warn!(
                workspace = %workspace,
                %error,
                "workspace_trust_read_failed"
            );
            WorkspaceTrust::Untrusted
        }
    }
}

/// Narrow an already-resolved scope to the read-only posture.
///
/// The result never widens what the caller resolved: capabilities and the
/// allow-list are intersected with the old scope, every root becomes
/// read-only, and the pinned working directory and exclusions survive. A
/// `none` scope stays `none`, and a client-origin turn with no scope gets the
/// same read-only scope a group turn would.
pub(crate) fn narrow_to_read_only(
    scope: Option<GroupToolScope>,
    preset: &[Capability],
    roots: Vec<WorkspaceRoot>,
) -> GroupToolScope {
    let Some(scope) = scope else {
        return GroupToolScope::read_only(preset, roots, None);
    };
    if scope.profile == GroupToolProfile::None {
        return scope;
    }
    let capabilities: Vec<Capability> = scope
        .capabilities
        .iter()
        .copied()
        .filter(|capability| preset.contains(capability))
        .collect();
    let mut narrowed = GroupToolScope::read_only(&capabilities, roots, None);
    narrowed.cwd = scope.cwd;
    for id in scope.excluded_tools {
        if !narrowed.excluded_tools.contains(&id) {
            narrowed.excluded_tools.push(id);
        }
    }
    if let Some(allowed) = scope.allowed_tools {
        narrowed.allowed_tools = narrowed.allowed_tools.map(|current| {
            current
                .into_iter()
                .filter(|id| allowed.contains(id))
                .collect()
        });
    }
    narrowed
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_extension::ToolId;
    use rsia_protocol::RootMode;
    use std::path::PathBuf;

    fn root(path: &str, mode: RootMode) -> WorkspaceRoot {
        WorkspaceRoot {
            path: PathBuf::from(path),
            mode,
            primary: true,
        }
    }

    #[test]
    fn ac3_an_inherit_scope_narrows_to_read_only() {
        let roots = vec![root("/w", RootMode::Rw)];
        let scope =
            GroupToolScope::inherit(&[Capability::FsRead, Capability::FsWrite], roots.clone());
        let narrowed = narrow_to_read_only(
            Some(scope),
            &[Capability::FsRead, Capability::FsWrite],
            roots,
        );
        assert_eq!(narrowed.profile, GroupToolProfile::ReadOnly);
        assert_eq!(narrowed.capabilities, vec![Capability::FsRead]);
        assert!(narrowed.roots.iter().all(|root| root.mode == RootMode::Ro));
        let allowed: Vec<&str> = narrowed
            .allowed_tools
            .as_ref()
            .expect("allow-list")
            .iter()
            .map(ToolId::as_str)
            .collect();
        assert_eq!(allowed, ["fs.read", "fs.list"]);
    }

    #[test]
    fn ac3_a_shared_read_only_scope_keeps_its_shared_cwd() {
        let shared = PathBuf::from("/w/shared");
        let scope = GroupToolScope::read_only(
            &[Capability::FsRead],
            vec![root("/w/shared", RootMode::Ro)],
            Some(shared.clone()),
        );
        let narrowed = narrow_to_read_only(
            Some(scope),
            &[Capability::FsRead],
            vec![root("/w", RootMode::Rw)],
        );
        assert_eq!(narrowed.cwd.as_deref(), Some(shared.as_path()));
        assert_eq!(narrowed.roots.len(), 1);
        assert_eq!(narrowed.roots[0].mode, RootMode::Ro);
    }

    #[test]
    fn ac3_a_none_scope_stays_none() {
        let narrowed = narrow_to_read_only(
            Some(GroupToolScope::none(vec![root("/w", RootMode::Rw)])),
            &[Capability::FsRead],
            Vec::new(),
        );
        assert_eq!(narrowed.profile, GroupToolProfile::None);
        assert!(narrowed.allowed_tools.as_ref().is_some_and(Vec::is_empty));
    }

    #[test]
    fn ac3_an_inherited_scope_can_only_lose_capabilities() {
        let west = GroupToolScope::read_only(
            &[Capability::FsRead, Capability::FsWrite],
            vec![root("/w", RootMode::Rw)],
            None,
        );
        let narrowed = narrow_to_read_only(
            Some(west),
            &[Capability::FsRead, Capability::FsWrite],
            Vec::new(),
        );
        assert!(!narrowed.capabilities.contains(&Capability::FsWrite));
    }
}
