//! Workspace identity resolution from a working directory
//! (workspace-list design §4.1).
//!
//! Resolution never writes the list: an unmatched directory becomes an
//! in-memory [`EphemeralWorkspace`] whose identity is derived from the git root
//! (or the canonical cwd when there is no git root).

use std::path::{Path, PathBuf};

use rsia_core::domain::{EphemeralWorkspace, Workspace, WorkspaceRoot};
use rsia_protocol::{AgentId, RootMode, WorkspaceEntry, WorkspaceId};

use super::paths::{git_root, normalize_root, path_within, read_marker};
use super::workspace_list::workspace_from_entry;
use super::workspace_store::hydrate;
use super::{RegistryError, RegistryService};

/// What a working directory resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkspaceIdentity {
    /// An entry in `workspace_list.json`.
    Listed(Workspace),
    /// A directory that is not listed; nothing was persisted.
    Ephemeral(EphemeralWorkspace),
}

impl RegistryService {
    /// Resolve `cwd` to a listed or ephemeral workspace.
    ///
    /// Order: longest listed root prefix, then the git root, then a listed
    /// `.rsia/WORKSPACE.md` marker, then the agent's default workspace, then an
    /// ephemeral identity.
    pub(crate) fn resolve_identity(
        &self,
        cwd: &Path,
        agent: Option<AgentId>,
    ) -> Result<WorkspaceIdentity, RegistryError> {
        let cwd = normalize_root(cwd)?;
        let file = self.load_workspace_list()?;

        let mut best: Option<(usize, &WorkspaceEntry)> = None;
        for entry in &file.workspaces {
            for root in &entry.roots {
                let root_path = Path::new(&root.path);
                if path_within(root_path, &cwd) {
                    let depth = root_path.components().count();
                    if best.is_none_or(|(current, _)| depth > current) {
                        best = Some((depth, entry));
                    }
                }
            }
        }
        if let Some((_, entry)) = best {
            return Ok(WorkspaceIdentity::Listed(hydrate(workspace_from_entry(
                entry,
            ))));
        }

        let git = git_root(&cwd);
        if let Some(git) = &git
            && let Some(entry) = file.workspaces.iter().find(|entry| {
                entry
                    .roots
                    .iter()
                    .any(|root| path_within(Path::new(&root.path), git))
            })
        {
            return Ok(WorkspaceIdentity::Listed(hydrate(workspace_from_entry(
                entry,
            ))));
        }

        if let Some(id) = read_marker(&cwd) {
            let id = file.resolve_alias(id);
            if let Some(entry) = file.find(&id)
                && entry
                    .roots
                    .iter()
                    .any(|root| path_within(Path::new(&root.path), &cwd))
            {
                return Ok(WorkspaceIdentity::Listed(hydrate(workspace_from_entry(
                    entry,
                ))));
            }
        }

        if let Some(agent_id) = agent {
            let default = self.agent_get(agent_id)?.default_workspace_id;
            if let Some(id) = default
                && let Some(entry) = file.find(&id)
            {
                return Ok(WorkspaceIdentity::Listed(hydrate(workspace_from_entry(
                    entry,
                ))));
            }
        }

        Ok(WorkspaceIdentity::Ephemeral(ephemeral(&cwd, git)))
    }

    /// Whether `id` is an entry in `workspace_list.json` right now.
    ///
    /// Read-only: an absent list means `false` and is not recreated, and an
    /// alias resolves to its current entry before the lookup.
    pub(crate) fn workspace_is_listed(&self, id: WorkspaceId) -> Result<bool, RegistryError> {
        let Some(file) = self.load_workspace_list_if_present()? else {
            return Ok(false);
        };
        let id = file.resolve_alias(id);
        Ok(file.find(&id).is_some())
    }
}

fn ephemeral(cwd: &Path, git: Option<PathBuf>) -> EphemeralWorkspace {
    let primary_root = git.unwrap_or_else(|| cwd.to_path_buf());
    let id = WorkspaceId::ephemeral(&primary_root.to_string_lossy());
    let roots = vec![WorkspaceRoot {
        path: primary_root.clone(),
        mode: RootMode::Rw,
        primary: true,
    }];
    EphemeralWorkspace {
        id,
        canonical_cwd: cwd.to_path_buf(),
        primary_root,
        roots,
    }
}

/// A `cwd` the caller supplied to `session.create`.
pub(crate) fn canonical_cwd(cwd: &str) -> Result<PathBuf, RegistryError> {
    let path = Path::new(cwd);
    if !path.is_absolute() {
        return Err(RegistryError::Validation {
            field: "cwd",
            detail: "cwd_not_absolute".into(),
        });
    }
    let canonical = std::fs::canonicalize(path).map_err(|error| match error.kind() {
        std::io::ErrorKind::NotFound => RegistryError::NotFound {
            what: "path",
            id: cwd.to_owned(),
        },
        _ => RegistryError::Storage(rsia_core::StorageError::Io {
            path: path.to_path_buf(),
            detail: error.to_string(),
        }),
    })?;
    if canonical != path {
        return Err(RegistryError::Validation {
            field: "cwd",
            detail: "cwd_not_canonical".into(),
        });
    }
    if !canonical.is_dir() {
        return Err(RegistryError::Validation {
            field: "cwd",
            detail: "cwd_not_dir".into(),
        });
    }
    Ok(canonical)
}
