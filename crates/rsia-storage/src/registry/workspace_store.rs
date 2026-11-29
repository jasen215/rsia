//! Workspace projection reads and the shared `missing` computation.
//!
//! `workspace_list.json` is authoritative; the `workspaces` row is a query
//! projection rebuilt by [`super::workspace_list`]. The decoder reads only the
//! columns the new model uses and derives `primary_root` from the primary root
//! record in `roots_json`; the legacy `kind`, `owner_agent_id`, and `status`
//! columns stay unread.

use rsia_core::domain::Workspace;

/// Compute `missing` from the filesystem on every read.
pub(crate) fn hydrate(mut workspace: Workspace) -> Workspace {
    workspace.missing = workspace.roots.iter().any(|root| !root.path.is_dir());
    workspace
}
