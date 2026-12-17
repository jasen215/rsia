//! Personal workspace metadata gate and post-commit asset preparation.
use super::drafts;
use crate::publication::ConfigServiceError;
use rsia_protocol::{ErrorCode, ErrorObject};
use std::{path::Path, sync::Arc};
/// Inspect lexical parent/root metadata only; no directory or file is created.
pub(crate) fn gate(root: &std::path::Path) -> Result<(), ConfigServiceError> {
    let conflict = || ConfigServiceError::Conflict {
        reason: "workspace_dir_not_empty",
        message: "personal workspace must be absent, empty, or contain only a regular SOUL.md"
            .into(),
    };
    let parent = root.parent().ok_or_else(conflict)?;
    match std::fs::symlink_metadata(parent) {
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        _ => return Err(conflict()),
    }
    match std::fs::symlink_metadata(root) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Ok(metadata) if metadata.is_dir() && !metadata.file_type().is_symlink() => {}
        _ => return Err(conflict()),
    }
    let entries: Vec<_> = std::fs::read_dir(root)
        .map_err(|_| conflict())?
        .collect::<Result<_, _>>()
        .map_err(|_| conflict())?;
    if entries.is_empty() {
        return Ok(());
    }
    if entries.len() == 1 && entries[0].file_name() == "SOUL.md" {
        let metadata = std::fs::symlink_metadata(entries[0].path()).map_err(|_| conflict())?;
        if metadata.is_file() && !metadata.file_type().is_symlink() {
            return Ok(());
        }
    }
    Err(conflict())
}

fn prepare_identity(
    registry: Option<&Arc<dyn rsia_storage::registry::Registry>>,
    root: &Path,
    id: &rsia_protocol::WorkspaceId,
    label: &str,
) -> Result<(), ErrorObject> {
    let registry = registry.ok_or_else(|| {
        ErrorObject::from_code(ErrorCode::InternalError, format!("{label} failed"))
    })?;
    let identity = registry
        .resolve_workspace_identity(root)
        .map_err(crate::handlers::wire)?;
    if &identity.id != id || identity.generation != 1 {
        return Err(ErrorObject::from_code(
            ErrorCode::InternalError,
            format!("{label} identity mismatch"),
        ));
    }
    Ok(())
}

pub(super) fn prepare(
    registry: Option<&Arc<dyn rsia_storage::registry::Registry>>,
    root: &Path,
    id: &rsia_protocol::WorkspaceId,
    agent_id: &rsia_protocol::AgentId,
    name: &str,
) -> Result<bool, ErrorObject> {
    let internal = || {
        ErrorObject::from_code(
            ErrorCode::InternalError,
            "personal workspace preparation failed",
        )
    };
    let parent = root.parent().ok_or_else(internal)?;
    rsia_storage::paths::PlatformFs::create_dir_private(parent).map_err(|_| internal())?;
    rsia_storage::paths::PlatformFs::create_dir_private(root).map_err(|_| internal())?;
    let written = drafts::ensure_private_file(
        &root.join("SOUL.md"),
        &drafts::soul_draft(name, agent_id.as_str()),
    )
    .map_err(|_| internal())?;
    prepare_identity(registry, root, id, "personal workspace preparation")?;
    let registry = registry.ok_or_else(internal)?;
    registry
        .set_workspace_trust(id, rsia_protocol::WorkspaceTrust::Trusted)
        .map_err(crate::handlers::wire)?;
    let _ = drafts::ensure_user_md(parent.parent().ok_or_else(internal)?);
    Ok(written)
}

pub(super) fn prepare_direct(
    paths: &rsia_storage::DataPaths,
    registry: Option<&Arc<dyn rsia_storage::registry::Registry>>,
    root: &Path,
    id: &rsia_protocol::WorkspaceId,
) -> Result<(), ErrorObject> {
    let _ = registry;
    rsia_storage::registry::ensure_direct_workspace_generation(paths, root, id.clone())
        .map_err(crate::handlers::wire)?;
    let registry = registry.ok_or_else(|| {
        ErrorObject::from_code(
            ErrorCode::InternalError,
            "direct workspace preparation failed",
        )
    })?;
    let resolved = registry
        .resolve_workspace_generation(id.clone(), 1)
        .map_err(crate::handlers::wire)?;
    if resolved.workspace_id != *id
        || !rsia_storage::registry::direct_workspace_definition_matches(
            id,
            resolved.generation,
            &resolved.roots,
        )
        || !resolved
            .roots
            .first()
            .is_some_and(|entry| entry.path == root)
    {
        return Err(ErrorObject::from_code(
            ErrorCode::InternalError,
            "direct workspace preparation identity mismatch",
        ));
    }
    Ok(())
}

pub(super) fn post_commit_error(mut error: ErrorObject, scope: &str) -> ErrorObject {
    error.message = format!(
        "config remains published; {scope} failed. Existing assets were not removed. {}",
        error.message
    );
    error
}
