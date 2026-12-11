//! Workspace trust as a turn reads it (spec 240.3 §3.3, §3.5).
//!
//! Trust is a property of the workspace, read once when a turn starts and
//! frozen with the rest of the context. Trust gates workspace-origin sources
//! only; execution authorization stays with the security profile, roots, deny
//! rules, and approvals.

use rsia_protocol::{WorkspaceId, WorkspaceTrust};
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
