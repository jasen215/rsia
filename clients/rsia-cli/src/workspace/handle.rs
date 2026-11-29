//! Handle classification and resolution against the local catalog (spec 40
//! §4, handle rules).

use std::path::{Path, PathBuf};

use rsia_protocol::WorkspaceId;

use super::catalog::Catalog;
use super::error::ResolutionError;

/// A handle before it is matched against the registry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawHandle {
    Id(WorkspaceId),
    Name(String),
    Path(PathBuf),
}

/// Classify a handle without touching the filesystem.
///
/// A valid workspace id is an id; a string that starts with `/`, `~`, `./`, `../`, or
/// contains the platform separator is a path; anything else is a name. This
/// keeps a dotted name such as `v1.2` a name.
#[must_use]
pub fn classify(raw: &str) -> RawHandle {
    if let Ok(id) = WorkspaceId::parse(raw) {
        return RawHandle::Id(id);
    }
    let separator = std::path::MAIN_SEPARATOR;
    if raw.starts_with('/')
        || raw.starts_with('~')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || (separator != '/' && raw.contains(separator))
    {
        return RawHandle::Path(PathBuf::from(raw));
    }
    RawHandle::Name(raw.to_string())
}

/// Resolve a handle using the process `HOME` for `~`.
///
/// # Errors
///
/// [`ResolutionError`] when the handle matches no Workspace, matches several,
/// is a relative path, or points at an unregistered root.
pub fn resolve_handle(catalog: &Catalog, raw: &str) -> Result<WorkspaceId, ResolutionError> {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    resolve_handle_with(catalog, raw, home.as_deref())
}

/// Resolve a handle with an injected home directory.
///
/// # Errors
///
/// Same as [`resolve_handle`].
pub fn resolve_handle_with(
    catalog: &Catalog,
    raw: &str,
    home: Option<&Path>,
) -> Result<WorkspaceId, ResolutionError> {
    if let Ok(id) = WorkspaceId::parse_user(raw)
        && let Some(entry) = catalog.get(id)
    {
        return Ok(entry.id.clone());
    }

    let names = catalog.by_name(raw);
    if let Some(entry) = newest(&names) {
        if names.len() > 1 {
            eprintln!(
                "warning: {} workspaces are named {raw:?}; using {}",
                names.len(),
                entry.id
            );
        }
        return Ok(entry.id.clone());
    }

    if looks_like_path(raw) {
        return resolve_path(catalog, PathBuf::from(raw), home);
    }
    Err(ResolutionError::UnknownHandle {
        handle: raw.to_string(),
    })
}

fn newest<'a>(
    entries: &[&'a super::catalog::CatalogEntry],
) -> Option<&'a super::catalog::CatalogEntry> {
    entries.iter().copied().max_by_key(|entry| entry.created_at)
}

fn looks_like_path(raw: &str) -> bool {
    let separator = std::path::MAIN_SEPARATOR;
    raw.starts_with('/')
        || raw.starts_with('~')
        || raw.starts_with("./")
        || raw.starts_with("../")
        || (separator != '/' && raw.contains(separator))
}

fn resolve_path(
    catalog: &Catalog,
    path: PathBuf,
    home: Option<&Path>,
) -> Result<WorkspaceId, ResolutionError> {
    let expanded = expand_home(&path, home)?;
    if !expanded.is_absolute() {
        return Err(ResolutionError::InvalidPath {
            path,
            reason: "not_absolute",
        });
    }
    let canonical =
        std::fs::canonicalize(&expanded).map_err(|_| ResolutionError::UnregisteredPath {
            path: expanded.clone(),
        })?;
    let matches = catalog.by_root(&canonical);
    match matches.as_slice() {
        [entry] => Ok(entry.id.clone()),
        [] => Err(ResolutionError::UnregisteredPath { path: canonical }),
        _ => Err(ResolutionError::AmbiguousHandle {
            handle: canonical.display().to_string(),
        }),
    }
}

fn expand_home(path: &Path, home: Option<&Path>) -> Result<PathBuf, ResolutionError> {
    let Ok(rest) = path.strip_prefix("~") else {
        return Ok(path.to_path_buf());
    };
    let home = home.ok_or_else(|| ResolutionError::InvalidPath {
        path: path.to_path_buf(),
        reason: "no_home",
    })?;
    Ok(home.join(rest))
}
