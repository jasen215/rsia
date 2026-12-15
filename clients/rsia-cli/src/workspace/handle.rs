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
    resolve_handle_in(catalog, raw, None, home)
}

/// Resolve a handle with optional `cwd` (for relative paths) and injected home directory.
///
/// Priority: ID first, then path (without requiring catalog admission), then unique display name.
///
/// # Errors
///
/// [`ResolutionError`] when the path is invalid/missing/not a directory, the name matches
/// no workspace or matches multiple workspaces.
pub fn resolve_handle_in(
    catalog: &Catalog,
    raw: &str,
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> Result<WorkspaceId, ResolutionError> {
    if let Ok(id) = WorkspaceId::parse_user(raw) {
        return Ok(id);
    }

    if looks_like_path(raw) {
        return resolve_path(catalog, PathBuf::from(raw), cwd, home);
    }

    let names = catalog.by_name(raw);
    match names.as_slice() {
        [entry] => Ok(entry.id.clone()),
        [] => Err(ResolutionError::UnknownHandle {
            handle: raw.to_string(),
        }),
        _ => Err(ResolutionError::AmbiguousHandle {
            handle: raw.to_string(),
        }),
    }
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
    cwd: Option<&Path>,
    home: Option<&Path>,
) -> Result<WorkspaceId, ResolutionError> {
    let expanded = expand_home(&path, home)?;
    let candidate = if expanded.is_relative() {
        match cwd {
            Some(base) => base.join(&expanded),
            None => {
                return Err(ResolutionError::InvalidPath {
                    path,
                    reason: "not_absolute",
                });
            }
        }
    } else {
        expanded
    };
    let canonical =
        std::fs::canonicalize(&candidate).map_err(|error| ResolutionError::InvalidPath {
            path: candidate.clone(),
            reason: if error.kind() == std::io::ErrorKind::NotFound {
                "not_found"
            } else {
                "unreadable"
            },
        })?;
    if !canonical.is_dir() {
        return Err(ResolutionError::InvalidPath {
            path: canonical,
            reason: "not_dir",
        });
    }
    let matches = catalog.by_root(&canonical);
    match matches.as_slice() {
        [entry] => Ok(entry.id.clone()),
        [] => Ok(WorkspaceId::ephemeral(&canonical.to_string_lossy())),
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
