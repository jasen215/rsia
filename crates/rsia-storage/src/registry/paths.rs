//! Root normalization and the `.rsia/WORKSPACE.md` marker (spec 26 §3.2
//! rules 2-4, 6).
//!
//! A root is normalized exactly once, at registration. Afterwards a missing
//! directory is state, not an error, so nothing here re-canonicalizes on read.

use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use rsia_protocol::WorkspaceId;

use rsia_core::config::MARKER_SCHEMA;

use super::RegistryError;

/// The marker file a project directory may carry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MarkerFrontMatter {
    pub schema: String,
    pub workspace_id: WorkspaceId,
}

impl super::SchemaCheck for MarkerFrontMatter {
    const SCHEMA: &'static str = MARKER_SCHEMA;

    fn schema(&self) -> &str {
        &self.schema
    }
}

/// The marker path inside a root.
pub fn marker_path(root: &Path) -> PathBuf {
    root.join(".rsia").join("WORKSPACE.md")
}

/// Read a marker hint, ignoring a missing or invalid file.
pub fn read_marker(root: &Path) -> Option<WorkspaceId> {
    super::read_front_matter::<MarkerFrontMatter>(&marker_path(root))
        .ok()
        .map(|marker| marker.workspace_id)
}

/// Write a marker file containing only `schema` and `workspace_id`.
pub fn write_marker(root: &Path, id: WorkspaceId) -> Result<(), RegistryError> {
    let marker = MarkerFrontMatter {
        schema: MARKER_SCHEMA.into(),
        workspace_id: id,
    };
    super::write_front_matter_atomic(&marker_path(root), &marker, "")
}

/// Normalize a registration path: absolute, existing, a directory, then
/// `realpath`-resolved once.
pub(crate) fn normalize_root(path: &Path) -> Result<PathBuf, RegistryError> {
    if !path.is_absolute() {
        return Err(RegistryError::PathEscaped {
            path: path.to_path_buf(),
            reason: "not_absolute",
        });
    }
    let canonical = fs::canonicalize(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => RegistryError::NotFound {
            what: "path",
            id: path.display().to_string(),
        },
        _ => RegistryError::Storage(rsia_core::StorageError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        }),
    })?;
    if !canonical.is_dir() {
        return Err(RegistryError::Validation {
            field: "path",
            detail: "path_not_dir".into(),
        });
    }
    Ok(canonical)
}

/// Whether one root contains the other, compared by path components (never by
/// string prefix). Case is folded on the platform families spec 26 §3.2 rule 3
/// calls case-insensitive (Windows, macOS); Linux stays case-sensitive.
pub(crate) fn roots_overlap(a: &Path, b: &Path) -> bool {
    component_prefix(a, b) || component_prefix(b, a)
}

fn component_prefix(prefix: &Path, path: &Path) -> bool {
    #[cfg(not(any(windows, target_os = "macos")))]
    {
        let mut path_components = path.components();
        for component in prefix.components() {
            match path_components.next() {
                Some(found) if found == component => {}
                _ => return false,
            }
        }
        true
    }
    #[cfg(any(windows, target_os = "macos"))]
    {
        let prefix = prefix.to_string_lossy().to_lowercase();
        let path = path.to_string_lossy().to_lowercase();
        let prefix = Path::new(&prefix);
        let path = Path::new(&path);
        let mut path_components = path.components();
        for component in prefix.components() {
            match path_components.next() {
                Some(found) if found == component => {}
                _ => return false,
            }
        }
        true
    }
}

/// Whether `path` is `root` or lies beneath it, by path components.
pub fn path_within(root: &Path, path: &Path) -> bool {
    component_prefix(root, path)
}

/// The nearest ancestor of `path` with a `.git` file, or a `.git` directory
/// that contains `HEAD`, if any.
///
/// The returned path is the ancestor as spelled in `path`, which is already
/// canonical at every call site. Shares one derivation with the write lease
/// (spec 51.2 §3.1) via [`rsia_core::git::checkout_root`].
pub(crate) fn git_root(path: &Path) -> Option<PathBuf> {
    rsia_core::git::checkout_root(path)
}

/// The last component of a path, used as the default workspace name.
pub(crate) fn path_leaf(path: &Path) -> String {
    path.file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| {
            path.components()
                .next_back()
                .and_then(|component| match component {
                    Component::RootDir => None,
                    other => Some(other.as_os_str().to_string_lossy().into_owned()),
                })
                .unwrap_or_else(|| "workspace".to_string())
        })
}
