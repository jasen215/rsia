//! Bound workspace resolution without display-list file access for direct paths.
use crate::publication::ConfigServiceError;
use rsia_core::{config::name_key, domain::Workspace};
use rsia_protocol::WorkspaceId;
use rsia_storage::registry::{MAX_LIMIT, Registry, RegistryError};
use std::{
    collections::HashMap,
    fs::Metadata,
    path::{Component, Path, PathBuf},
    sync::Arc,
};

fn invalid() -> ConfigServiceError {
    ConfigServiceError::Validation {
        field: "workspace",
        message: "workspace does not resolve to a directory; run `rsia workspace add` first".into(),
    }
}
fn canonical(path: PathBuf) -> Result<PathBuf, ConfigServiceError> {
    let path = path.canonicalize().map_err(|_| invalid())?;
    if !path.is_dir() {
        return Err(invalid());
    }
    Ok(path)
}
fn direct(handle: &str) -> bool {
    let path = PathBuf::from(handle);
    path.is_absolute()
        || handle.starts_with("./")
        || path.components().any(|c| matches!(c, Component::ParentDir))
}

// Cache exact-path metadata only within this gate, never across requests.
fn checked_metadata(
    cache: &mut HashMap<PathBuf, Metadata>,
    path: &Path,
) -> Result<Option<Metadata>, ConfigServiceError> {
    if let Some(metadata) = cache.get(path) {
        return Ok(Some(metadata.clone()));
    }
    match path.symlink_metadata() {
        Ok(metadata) => {
            cache.insert(path.to_path_buf(), metadata.clone());
            Ok(Some(metadata))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(ConfigServiceError::Storage(error.to_string())),
    }
}

/// Read-only precommit gate for a direct external workspace target.
/// Accepts an absent generation or an existing valid generation 1 for the exact
/// ephemeral identity containing the same canonical root; rejects malformed or
/// conflicting generation state without mutating config or assets.
pub(crate) fn gate_direct(
    registry: Option<&Arc<dyn Registry>>,
    root: &str,
    id: &WorkspaceId,
    state_root: &std::path::Path,
) -> Result<(), ConfigServiceError> {
    let Some(registry) = registry else {
        return Err(invalid());
    };
    let conflict = |message: String| ConfigServiceError::Conflict {
        reason: "workspace_generation_conflict",
        message,
    };
    // macOS /tmp is a system alias. Inspect the actual managed path after
    // resolving aliases, while still rejecting a symlink at R itself.
    if state_root
        .symlink_metadata()
        .is_ok_and(|meta| meta.file_type().is_symlink())
    {
        return Err(conflict("managed root must not be a symlink".into()));
    }
    let state_root = state_root
        .canonicalize()
        .map_err(|error| ConfigServiceError::Storage(error.to_string()))?;
    let generations_dir = state_root
        .join("workspaces")
        .join(id.as_str())
        .join("generations");
    let mut metadata = HashMap::new();
    // Every managed-state ancestor must remain a real directory. Never let
    // the atomic writer follow a symlink introduced above generations/.
    for ancestor in state_root.ancestors() {
        if !checked_metadata(&mut metadata, ancestor)
            .map_err(|_| conflict("managed state ancestor must be a real directory".into()))?
            .is_some_and(|meta| meta.is_dir() && !meta.file_type().is_symlink())
        {
            return Err(conflict(
                "managed state ancestor must be a real directory".into(),
            ));
        }
    }
    for ancestor in generations_dir
        .ancestors()
        .take_while(|path| *path != state_root)
    {
        match checked_metadata(&mut metadata, ancestor)? {
            Some(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            None => {}
            Some(_) => {
                return Err(conflict(
                    "managed generation ancestor must be a real directory".into(),
                ));
            }
        }
    }
    match checked_metadata(&mut metadata, &generations_dir)? {
        Some(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {
            let gen_file = generations_dir.join("1.json");
            match checked_metadata(&mut metadata, &gen_file)? {
                Some(fmeta) if fmeta.is_file() && !fmeta.file_type().is_symlink() => {}
                Some(_) => {
                    return Err(conflict(
                        "direct workspace generation 1.json must be a regular file".into(),
                    ));
                }
                None => {}
            }
        }
        Some(_) => {
            return Err(conflict(
                "direct workspace generations entry must be a real directory".into(),
            ));
        }
        None => {}
    }
    match registry.resolve_workspace_generation(id.clone(), 1) {
        Ok(resolved) => {
            if resolved.workspace_id == *id
                && resolved
                    .roots
                    .first()
                    .is_some_and(|entry| entry.path == std::path::Path::new(root))
                && rsia_storage::registry::direct_workspace_definition_matches(
                    id,
                    resolved.generation,
                    &resolved.roots,
                )
            {
                Ok(())
            } else {
                Err(conflict(
                    "direct workspace generation 1 conflicts with target root".into(),
                ))
            }
        }
        Err(RegistryError::NotFound {
            what: "workspace_generation",
            ..
        }) => Ok(()),
        Err(RegistryError::Validation { detail, .. }) => Err(conflict(format!(
            "direct workspace generation 1 is invalid: {detail}"
        ))),
        Err(RegistryError::Conflict { detail, .. }) => Err(conflict(format!(
            "direct workspace generation conflicts with existing identity: {detail}"
        ))),
        Err(RegistryError::Storage(err)) => Err(ConfigServiceError::Storage(err.to_string())),
        Err(other) => Err(ConfigServiceError::Internal(other.to_string())),
    }
}

/// Resolve id, then normalized unique name, then listed roots before direct paths.
pub(crate) fn resolve(
    registry: Option<&Arc<dyn Registry>>,
    handle: &str,
) -> Result<(WorkspaceId, Option<String>), ConfigServiceError> {
    if direct(handle) {
        let path = canonical(handle.into())?;
        let path = path.to_string_lossy().into_owned();
        return Ok((WorkspaceId::ephemeral(&path), Some(path)));
    }
    let Some(registry) = registry else {
        return Err(invalid());
    };
    let mut cursor = None;
    let mut listed: Vec<Workspace> = Vec::new();
    loop {
        let page = registry
            .list_workspaces(cursor, MAX_LIMIT)
            .map_err(|_| invalid())?
            .page;
        let next = page.next_cursor;
        listed.extend(page.items);
        match next {
            Some(value) => cursor = Some(value),
            None => break,
        }
    }
    if let Some(workspace) = listed.iter().find(|w| w.id.as_str() == handle) {
        return Ok((workspace.id.clone(), None));
    }
    let names: Vec<_> = listed
        .iter()
        .filter(|w| name_key(&w.name) == name_key(handle))
        .collect();
    if names.len() == 1 {
        return Ok((names[0].id.clone(), None));
    }
    if names.len() > 1 {
        return Err(ConfigServiceError::Conflict {
            reason: "ambiguous_handle",
            message: "workspace handle matches multiple workspaces".into(),
        });
    }
    if listed.iter().any(|w| {
        w.primary_root.as_os_str() == handle || w.roots.iter().any(|r| r.path.as_os_str() == handle)
    }) {
        return Ok((
            WorkspaceId::ephemeral(canonical(handle.into())?.to_string_lossy().as_ref()),
            None,
        ));
    }
    Err(invalid())
}
