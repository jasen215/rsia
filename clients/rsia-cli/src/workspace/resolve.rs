//! The documented Workspace resolution order (spec 40 §3, workspace-list
//! design §4.1).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rsia_protocol::WorkspaceId;

use super::catalog::{Catalog, CatalogEntry};
use super::error::ResolutionError;
use super::git::git_root;
use super::handle::resolve_handle;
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
    FromRegistryRoot { id: WorkspaceId, matched: PathBuf },
    FromGitRoot { id: WorkspaceId, root: PathBuf },
    FromProfileDefault(WorkspaceId),
    Ephemeral(EphemeralResolution),
    RootMissing { id: WorkspaceId, path: PathBuf },
}

impl WorkspaceResolution {
    /// The chosen Workspace, when there is one.
    #[must_use]
    pub fn id(&self) -> Option<WorkspaceId> {
        match self {
            Self::Explicit(id)
            | Self::FromEnv(id)
            | Self::FromProfileDefault(id)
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

    if let Some(handle) = non_empty(input.explicit) {
        let id = resolve_handle(catalog, handle)?;
        return finish(catalog, input.profile, id.clone(), || {
            WorkspaceResolution::Explicit(id)
        });
    }
    if let Some(handle) = non_empty(input.env) {
        let id = resolve_handle(catalog, handle)?;
        return finish(catalog, input.profile, id.clone(), || {
            WorkspaceResolution::FromEnv(id)
        });
    }

    if let Some((entry, matched)) = catalog.longest_root_match(&cwd) {
        let id = entry.id.clone();
        return finish(catalog, input.profile, id.clone(), || {
            WorkspaceResolution::FromRegistryRoot { id, matched }
        });
    }

    if let Some(root) = git_root(&cwd)
        && root != cwd
        && let Some((entry, matched)) = catalog.longest_canonical_root_match(&root)
    {
        let id = entry.id.clone();
        return finish(catalog, input.profile, id.clone(), || {
            WorkspaceResolution::FromGitRoot { id, root: matched }
        });
    }

    if let Some(id) = input.profile.default_workspace_id.clone()
        && catalog.get(id.clone()).is_some()
    {
        return finish(catalog, input.profile, id.clone(), || {
            WorkspaceResolution::FromProfileDefault(id)
        });
    }

    Ok(WorkspaceResolution::Ephemeral(ephemeral(&cwd)))
}

/// The in-memory identity of an unlisted directory.
///
/// The identity comes from the git root when there is one, and the working
/// directory itself otherwise. Nothing is written.
fn ephemeral(cwd: &Path) -> EphemeralResolution {
    let primary_root = git_root(cwd).unwrap_or_else(|| cwd.to_path_buf());
    EphemeralResolution {
        id: WorkspaceId::ephemeral(&primary_root.to_string_lossy()),
        cwd: cwd.to_path_buf(),
        primary_root,
    }
}

fn non_empty(value: Option<&str>) -> Option<&str> {
    value.filter(|text| !text.is_empty())
}

fn finish(
    catalog: &Catalog,
    profile: &Profile,
    id: WorkspaceId,
    make: impl FnOnce() -> WorkspaceResolution,
) -> Result<WorkspaceResolution, ResolutionError> {
    let entry = catalog
        .get(id.clone())
        .ok_or_else(|| ResolutionError::UnknownHandle {
            handle: id.to_string(),
        })?;
    if let Some(error) = Gate::from(profile).check(id.clone()) {
        return Err(error);
    }
    if let Some(path) = missing_root(entry) {
        return Ok(WorkspaceResolution::RootMissing { id, path });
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
}

impl Gate {
    fn from(profile: &Profile) -> Self {
        Self {
            fixed: profile.workspace_mode == WorkspaceMode::Fixed,
            default: profile.default_workspace_id.clone(),
        }
    }

    fn check(&self, id: WorkspaceId) -> Option<ResolutionError> {
        if !self.fixed {
            return None;
        }
        match &self.default {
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

fn missing_root(entry: &CatalogEntry) -> Option<PathBuf> {
    let primary = entry.roots.iter().filter(|root| root.primary);
    let others = entry.roots.iter().filter(|root| !root.primary);
    primary
        .chain(others)
        .find_map(|root| (!root.path.is_dir()).then(|| root.path.clone()))
}
