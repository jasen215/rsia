//! The documented Workspace resolution order (spec 40 §3, workspace-list
//! design §4.1).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rsia_protocol::WorkspaceId;

use super::catalog::{Catalog, CatalogEntry};
use super::error::ResolutionError;
use super::git::git_root;
use super::handle::resolve_handle_in;
use super::profile::{Profile, WorkspaceMode};

/// Everything resolution may consult besides the catalog.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionInput<'a> {
    pub cwd: &'a Path,
    pub explicit: Option<&'a str>,
    pub env: Option<&'a str>,
    pub profile: &'a Profile,
}

/// An unlisted directory and the identity derived from it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EphemeralResolution {
    pub id: WorkspaceId,
    pub cwd: PathBuf,
    pub primary_root: PathBuf,
}

/// The outcome of one resolution pass.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceResolution {
    Explicit(WorkspaceId),
    FromEnv(WorkspaceId),
    FromPath {
        id: WorkspaceId,
        root: PathBuf,
    },
    FromProfileDefault(WorkspaceId),
    /// Kept for compatibility with callers not yet migrated; never produced by [`resolve`].
    #[doc(hidden)]
    FromRegistryRoot {
        id: WorkspaceId,
        matched: PathBuf,
    },
    /// Kept for compatibility with callers not yet migrated; never produced by [`resolve`].
    #[doc(hidden)]
    FromGitRoot {
        id: WorkspaceId,
        root: PathBuf,
    },
    /// Kept for compatibility with callers not yet migrated; never produced by [`resolve`].
    #[doc(hidden)]
    Ephemeral(EphemeralResolution),
    /// Kept for compatibility with callers not yet migrated; never produced by [`resolve`].
    #[doc(hidden)]
    RootMissing {
        id: WorkspaceId,
        path: PathBuf,
    },
}

impl WorkspaceResolution {
    /// The chosen Workspace, when there is one.
    #[must_use]
    pub fn id(&self) -> Option<WorkspaceId> {
        match self {
            Self::Explicit(id)
            | Self::FromEnv(id)
            | Self::FromProfileDefault(id)
            | Self::FromPath { id, .. }
            | Self::FromRegistryRoot { id, .. }
            | Self::FromGitRoot { id, .. }
            | Self::RootMissing { id, .. } => Some(id.clone()),
            Self::Ephemeral(ephemeral) => Some(ephemeral.id.clone()),
        }
    }

    /// The spec's name for where the choice came from.
    #[must_use]
    pub const fn source_label(&self) -> &'static str {
        match self {
            Self::Explicit(_) => "explicit",
            Self::FromEnv(_) => "environment",
            Self::FromPath { .. } => "path",
            Self::FromRegistryRoot { .. } => "registry-root",
            Self::FromGitRoot { .. } => "git-root",
            Self::FromProfileDefault(_) => "profile-default",
            Self::Ephemeral(_) => "ephemeral",
            Self::RootMissing { .. } => "root-missing",
        }
    }
}

/// Warn once per Workspace per process about a missing root (spec 40 §5).
#[derive(Debug, Default)]
pub struct RootWarnings(Mutex<HashSet<WorkspaceId>>);

impl RootWarnings {
    /// Record `id`; `true` only the first time.
    pub fn warn_once(&self, id: &WorkspaceId) -> bool {
        let mut seen = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        seen.insert(id.clone())
    }
}

/// Resolve `input.cwd` against the catalog, in the documented order.
///
/// # Errors
///
/// [`ResolutionError`] for a handle that does not resolve, or a `Fixed` agent
/// selecting a Workspace other than its default.
pub fn resolve(
    input: &ResolutionInput<'_>,
    catalog: &Catalog,
) -> Result<WorkspaceResolution, ResolutionError> {
    let cwd = std::fs::canonicalize(input.cwd).map_err(|error| ResolutionError::InvalidPath {
        path: input.cwd.to_path_buf(),
        reason: if error.kind() == std::io::ErrorKind::NotFound {
            "not_found"
        } else {
            "unreadable"
        },
    })?;

    let home = std::env::var_os("HOME").map(PathBuf::from);

    if let Some(handle) = non_empty(input.explicit) {
        let id = resolve_handle_in(catalog, handle, Some(&cwd), home.as_deref())?;
        return finish(input.profile, id.clone(), || {
            WorkspaceResolution::Explicit(id)
        });
    }
    if let Some(handle) = non_empty(input.env) {
        let id = resolve_handle_in(catalog, handle, Some(&cwd), home.as_deref())?;
        return finish(input.profile, id.clone(), || {
            WorkspaceResolution::FromEnv(id)
        });
    }

    if let Some(default_path) = &input.profile.default_workspace {
        let canonical_default = canonicalize_dir(default_path)?;
        let default_id = WorkspaceId::ephemeral(&canonical_default.to_string_lossy());
        let cwd_root = git_root(&cwd).unwrap_or_else(|| cwd.clone());
        if cwd_root == canonical_default {
            return Ok(WorkspaceResolution::FromPath {
                id: default_id,
                root: canonical_default,
            });
        }
        if input.profile.workspace_mode == WorkspaceMode::Fixed {
            return Err(ResolutionError::Forbidden {
                reason: "workspace_fixed",
                detail: format!(
                    "the agent is fixed to workspace {}",
                    canonical_default.display()
                ),
            });
        }
        return Ok(WorkspaceResolution::FromProfileDefault(default_id));
    }

    if let Some(id) = input.profile.default_workspace_id.clone() {
        return finish(input.profile, id.clone(), || {
            WorkspaceResolution::FromProfileDefault(id)
        });
    }

    let primary_root = git_root(&cwd).unwrap_or_else(|| cwd.clone());
    let id = WorkspaceId::ephemeral(&primary_root.to_string_lossy());
    finish(input.profile, id.clone(), || {
        WorkspaceResolution::FromPath {
            id,
            root: primary_root,
        }
    })
}

fn canonicalize_dir(path: &Path) -> Result<PathBuf, ResolutionError> {
    let canonical = std::fs::canonicalize(path).map_err(|error| ResolutionError::InvalidPath {
        path: path.to_path_buf(),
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
    Ok(canonical)
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.is_empty())
}

fn finish(
    profile: &Profile,
    id: WorkspaceId,
    make: impl FnOnce() -> WorkspaceResolution,
) -> Result<WorkspaceResolution, ResolutionError> {
    if let Some(error) = Gate::from(profile).check(id) {
        return Err(error);
    }
    Ok(make())
}

/// A hint when `cwd` starts outside every root of the chosen Workspace.
#[must_use]
pub fn cwd_outside_hint(entry: &CatalogEntry, cwd: &Path) -> Option<String> {
    let cwd = std::fs::canonicalize(cwd).ok()?;
    let inside = entry.roots.iter().any(|root| {
        std::fs::canonicalize(&root.path)
            .map(|root| cwd.starts_with(root))
            .unwrap_or(false)
    });
    (!inside).then(|| format!("cwd {} is outside workspace {}", cwd.display(), entry.name))
}

/// `Fixed` agents may only select their default Workspace.
struct Gate {
    fixed: bool,
    default: Option<WorkspaceId>,
    default_path: Option<PathBuf>,
}

impl Gate {
    fn from(profile: &Profile) -> Self {
        Self {
            fixed: profile.workspace_mode == WorkspaceMode::Fixed,
            default: profile.default_workspace_id.clone(),
            default_path: profile.default_workspace.clone(),
        }
    }

    fn check(&self, id: WorkspaceId) -> Option<ResolutionError> {
        if !self.fixed {
            return None;
        }
        let path_default = self
            .default_path
            .as_ref()
            .map(|p| WorkspaceId::ephemeral(&p.to_string_lossy()));
        match self.default.as_ref().or(path_default.as_ref()) {
            Some(default) if default == &id => None,
            Some(default) => Some(ResolutionError::Forbidden {
                reason: "workspace_fixed",
                detail: format!("the agent is fixed to workspace {default}"),
            }),
            None => Some(ResolutionError::Forbidden {
                reason: "workspace_fixed",
                detail: "the agent is fixed but has no default workspace".to_string(),
            }),
        }
    }
}

#[allow(dead_code)]
fn missing_root(entry: &CatalogEntry) -> Option<PathBuf> {
    let primary = entry.roots.iter().filter(|root| root.primary);
    let others = entry.roots.iter().filter(|root| !root.primary);
    primary
        .chain(others)
        .find_map(|root| (!root.path.is_dir()).then(|| root.path.clone()))
}
