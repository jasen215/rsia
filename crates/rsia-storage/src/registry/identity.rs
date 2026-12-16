//! Workspace directory resolution. Display-list membership never grants capability.
use super::paths::{git_root, normalize_root};
use super::{RegistryError, RegistryService};
use rsia_core::domain::WorkspaceRoot;
use rsia_protocol::{RootMode, WorkspaceId};
use std::path::{Path, PathBuf};

impl RegistryService {
    pub(crate) fn workspace_identity(
        &self,
        cwd: &Path,
    ) -> Result<rsia_core::domain::WorkspaceIdentity, RegistryError> {
        let cwd = normalize_root(cwd)?;
        let root = git_root(&cwd).unwrap_or(cwd);
        let mut matches = Vec::new();
        let entries = match std::fs::read_dir(&self.paths.workspaces) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return self.new_workspace_identity(&root);
            }
            Err(error) => {
                return Err(RegistryError::Storage(rsia_core::StorageError::Io {
                    path: self.paths.workspaces.clone(),
                    detail: error.to_string(),
                }));
            }
        };
        for entry in entries {
            let entry = entry.map_err(|error| {
                RegistryError::Storage(rsia_core::StorageError::Io {
                    path: self.paths.workspaces.clone(),
                    detail: error.to_string(),
                })
            })?;
            let Ok(id) = WorkspaceId::parse(&entry.file_name().to_string_lossy()) else {
                continue;
            };
            if let Some(definition) = self.latest_definition(id.clone())?
                && definition
                    .roots
                    .iter()
                    .any(|candidate| candidate.primary && candidate.path == root)
            {
                matches.push((id, definition));
            }
        }
        match matches.as_slice() {
            [(id, definition)] => Ok(rsia_core::domain::WorkspaceIdentity {
                id: id.clone(),
                primary_root: root,
                generation: definition.generation,
                created_at: definition.created_at,
            }),
            [] => self.new_workspace_identity(&root),
            _ => Err(RegistryError::Conflict {
                reason: "ambiguous_workspace_identity",
                detail: root.display().to_string(),
            }),
        }
    }
    fn new_workspace_identity(
        &self,
        root: &Path,
    ) -> Result<rsia_core::domain::WorkspaceIdentity, RegistryError> {
        let id = self
            .internal_workspace_candidate(root)?
            .map(|(id, _)| id)
            .unwrap_or_else(|| WorkspaceId::ephemeral(&root.to_string_lossy()));
        let roots = vec![WorkspaceRoot {
            path: root.to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        }];
        let created_at = self.now();
        let generation = self.ensure_generation_for(id.clone(), &roots, created_at)?;
        Ok(rsia_core::domain::WorkspaceIdentity {
            id,
            primary_root: root.to_path_buf(),
            generation,
            created_at,
        })
    }
    pub(crate) fn workspace_is_listed(&self, id: WorkspaceId) -> Result<bool, RegistryError> {
        Ok(self
            .load_workspace_list_if_present()?
            .is_some_and(|file| file.find(&id).is_some()))
    }
}

pub(crate) fn canonical_cwd(cwd: &str) -> Result<PathBuf, RegistryError> {
    let path = Path::new(cwd);
    if !path.is_absolute() {
        return Err(RegistryError::Validation {
            field: "cwd",
            detail: "cwd_not_absolute".into(),
        });
    }
    let canonical = std::fs::canonicalize(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            RegistryError::NotFound {
                what: "path",
                id: cwd.to_owned(),
            }
        } else {
            RegistryError::Storage(rsia_core::StorageError::Io {
                path: path.to_path_buf(),
                detail: error.to_string(),
            })
        }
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
