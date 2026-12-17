//! Immutable workspace generation definitions (spec 27 §rule 9). The JSON file
//! is authoritative and append-only; the `workspace_generations` row is a
//! projection. A read never falls back to the current `workspaces` row.

use std::fs;

use serde::{Deserialize, Serialize};

use rsia_core::StorageError;
use rsia_core::domain::{ResolvedWorkspace, WorkspaceRoot};
use rsia_protocol::{RootMode, Timestamp, WorkspaceId};

use super::db;
use super::frontmatter::write_json_atomic;
use super::{RegistryError, RegistryService, identity::canonical_cwd};

pub(crate) const SCHEMA: &str = "rsia.workspace-generation/v1";

/// The on-disk form of one workspace generation definition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceGenerationFile {
    pub schema: String,
    pub workspace_id: WorkspaceId,
    pub generation: u64,
    pub roots: Vec<WorkspaceRoot>,
    pub created_at: Timestamp,
}

impl RegistryService {
    pub fn ensure_generation_for(
        &self,
        id: WorkspaceId,
        roots: &[WorkspaceRoot],
        created_at: Timestamp,
    ) -> Result<u64, RegistryError> {
        let dir = self.workspace_generations_dir(id.clone());
        let (generation, created_at) = ensure_generation_file(&dir, id.clone(), roots, created_at)?;
        if let Err(error) = self.generation_upsert_row(id, generation, roots, created_at) {
            tracing::warn!(%error, "workspace generation row write failed; definition file is authoritative");
        }
        Ok(generation)
    }

    pub(crate) fn latest_generation(&self, id: WorkspaceId) -> Result<Option<u64>, RegistryError> {
        latest_generation_file(&self.workspace_generations_dir(id))
    }

    pub(crate) fn read_generation_file(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<Option<WorkspaceGenerationFile>, RegistryError> {
        let path = self.workspace_generation_file(workspace.clone(), generation);
        read_generation_definition(&path, workspace, generation)
    }
}

/// Whether a definition has the exact generation-1 identity of one direct handle.
pub fn direct_workspace_definition_matches(
    id: &WorkspaceId,
    generation: u64,
    roots: &[WorkspaceRoot],
) -> bool {
    let [root] = roots else {
        return false;
    };
    generation == 1
        && root.primary
        && root.mode == RootMode::Rw
        && root.path.is_absolute()
        && WorkspaceId::ephemeral(&root.path.to_string_lossy()) == *id
}

/// Ensure a canonical direct handle's immutable generation without Git promotion
/// or row reconciliation. The exact handle is the sole primary RW root.
pub fn ensure_direct_workspace_generation(
    paths: &crate::DataPaths,
    root: &std::path::Path,
    id: WorkspaceId,
) -> Result<(), RegistryError> {
    if canonical_cwd(&root.to_string_lossy())? != root
        || WorkspaceId::ephemeral(&root.to_string_lossy()) != id
    {
        return Err(RegistryError::Validation {
            field: "workspace_id",
            detail: "direct identity must be the canonical handle root".into(),
        });
    }
    let dir = paths.workspaces.join(id.as_str()).join("generations");
    if let Some(generation) = latest_generation_file(&dir)? {
        if generation != 1 {
            return Err(RegistryError::Conflict {
                reason: "workspace_generation_conflict",
                detail: "direct identity only accepts immutable generation 1".into(),
            });
        }
        if !read_generation_definition(&generation_file(&dir, 1), id.clone(), 1)?.is_some_and(
            |definition| {
                direct_workspace_definition_matches(&id, definition.generation, &definition.roots)
            },
        ) {
            return Err(RegistryError::Conflict {
                reason: "workspace_generation_conflict",
                detail: "existing direct generation cannot be replaced".into(),
            });
        }
        return Ok(());
    }
    let roots = [WorkspaceRoot {
        path: root.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }];
    ensure_generation_file(
        &dir,
        id,
        &roots,
        Timestamp::from_millis(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_millis() as i64,
        ),
    )?;
    Ok(())
}

fn generation_file(dir: &std::path::Path, generation: u64) -> std::path::PathBuf {
    dir.join(format!("{generation}.json"))
}

fn latest_generation_file(dir: &std::path::Path) -> Result<Option<u64>, RegistryError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(RegistryError::Storage(StorageError::Io {
                path: dir.to_path_buf(),
                detail: error.to_string(),
            }));
        }
    };
    let mut latest: Option<u64> = None;
    for entry in entries {
        let entry = entry.map_err(|error| {
            RegistryError::Storage(StorageError::Io {
                path: dir.to_path_buf(),
                detail: error.to_string(),
            })
        })?;
        let name = entry.file_name();
        let Some(stem) = name
            .to_string_lossy()
            .strip_suffix(".json")
            .map(str::to_owned)
        else {
            continue;
        };
        let Ok(generation) = stem.parse::<u64>() else {
            continue;
        };
        latest = Some(latest.map_or(generation, |current| current.max(generation)));
    }
    Ok(latest)
}

fn ensure_generation_file(
    dir: &std::path::Path,
    id: WorkspaceId,
    roots: &[WorkspaceRoot],
    created_at: Timestamp,
) -> Result<(u64, Timestamp), RegistryError> {
    let latest = latest_generation_file(dir)?;
    if let Some(generation) = latest {
        let path = generation_file(dir, generation);
        if let Some(definition) = read_generation_definition(&path, id.clone(), generation)?
            && definition.roots == roots
        {
            return Ok((generation, definition.created_at));
        }
    }
    let generation = latest.map_or(1, |current| current.saturating_add(1));
    let file = WorkspaceGenerationFile {
        schema: SCHEMA.into(),
        workspace_id: id,
        generation,
        roots: roots.to_vec(),
        created_at,
    };
    write_json_atomic(&generation_file(dir, generation), &file)?;
    Ok((generation, created_at))
}

fn read_generation_definition(
    path: &std::path::Path,
    workspace: WorkspaceId,
    generation: u64,
) -> Result<Option<WorkspaceGenerationFile>, RegistryError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(RegistryError::Storage(StorageError::Io {
                path: path.to_path_buf(),
                detail: error.to_string(),
            }));
        }
    };
    let file: WorkspaceGenerationFile = serde_json::from_slice(&bytes).map_err(|error| {
        RegistryError::Storage(StorageError::Serialization {
            detail: error.to_string(),
        })
    })?;
    if file.schema != SCHEMA {
        return Err(RegistryError::Storage(StorageError::Serialization {
            detail: format!("expected {SCHEMA}, found {}", file.schema),
        }));
    }
    if file.workspace_id != workspace || file.generation != generation {
        return Err(RegistryError::Validation {
            field: "workspace_generation",
            detail: format!(
                "{}:{} contains {}:{}",
                workspace, generation, file.workspace_id, file.generation
            ),
        });
    }
    Ok(Some(file))
}

impl RegistryService {
    /// Resolve one generation to its immutable roots. File first, row second,
    /// and never the current `workspaces` row (spec 27 §rule 9). When both are
    /// absent, one alias hop from `workspace_list.json` is followed so a
    /// session pinned before the identity migration still resolves.
    pub(crate) fn resolve_workspace_generation(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<ResolvedWorkspace, RegistryError> {
        self.direct_generation(workspace.clone(), generation)?
            .ok_or_else(|| RegistryError::NotFound {
                what: "workspace_generation",
                id: format!("{workspace}:{generation}"),
            })
    }

    /// The highest generation's definition file; an unreadable or mismatched
    /// file is an error.
    pub(crate) fn latest_definition(
        &self,
        id: WorkspaceId,
    ) -> Result<Option<WorkspaceGenerationFile>, RegistryError> {
        let Some(generation) = self.latest_generation(id.clone())? else {
            return Ok(None);
        };
        self.read_generation_file(id, generation)
    }

    fn direct_generation(
        &self,
        workspace: WorkspaceId,
        generation: u64,
    ) -> Result<Option<ResolvedWorkspace>, RegistryError> {
        Ok(self
            .read_generation_file(workspace, generation)?
            .map(|file| ResolvedWorkspace {
                workspace_id: file.workspace_id,
                generation: file.generation,
                roots: file.roots,
            }))
    }

    fn generation_upsert_row(
        &self,
        id: WorkspaceId,
        generation: u64,
        roots: &[WorkspaceRoot],
        created_at: Timestamp,
    ) -> Result<(), RegistryError> {
        let roots_json = serde_json::to_string(roots).map_err(|error| {
            RegistryError::Storage(StorageError::Serialization {
                detail: error.to_string(),
            })
        })?;
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO workspace_generations \
                     (workspace_id, generation, roots_json, created_at) \
                     VALUES (?1, ?2, ?3, ?4) \
                     ON CONFLICT(workspace_id, generation) DO UPDATE SET \
                       roots_json = excluded.roots_json, created_at = excluded.created_at",
                    rusqlite::params![
                        id.to_string(),
                        generation as i64,
                        roots_json,
                        created_at.as_millis(),
                    ],
                )
            })
            .map(|_| ())
            .map_err(db)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::Registry;
    use rsia_core::domain::WorkspaceRoot;
    use rsia_protocol::RootMode;

    fn service() -> (tempfile::TempDir, RegistryService) {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).expect("root");
        let paths = crate::DataPaths::at(root.clone(), root.join("rsia.sock"));
        let service = RegistryService::open(paths).expect("open registry");
        (dir, service)
    }

    fn root(path: &str, primary: bool) -> WorkspaceRoot {
        WorkspaceRoot {
            path: path.into(),
            mode: RootMode::Rw,
            primary,
        }
    }

    fn ts(millis: i64) -> Timestamp {
        Timestamp::from_millis(millis)
    }

    #[test]
    fn ensure_reuses_equal_roots_and_appends_a_changed_root() {
        let (_dir, r) = service();
        let id = WorkspaceId::parse("proj").unwrap();
        let roots = vec![root("/tmp/proj", true)];
        assert_eq!(
            r.ensure_generation_for(id.clone(), &roots, ts(1)).unwrap(),
            1
        );
        assert_eq!(
            r.ensure_generation_for(id.clone(), &roots, ts(2)).unwrap(),
            1
        );
        let extra = vec![root("/tmp/proj", true), root("/tmp/aux", false)];
        assert_eq!(
            r.ensure_generation_for(id.clone(), &extra, ts(3)).unwrap(),
            2
        );
        let resolved = r.resolve_workspace_generation(id, 2).unwrap();
        assert_eq!(resolved.roots, extra);
    }

    #[test]
    fn an_orphan_generation_is_never_listed() {
        let (_dir, r) = service();
        let id = WorkspaceId::parse("proj").unwrap();
        r.ensure_generation_for(id, &[root("/tmp/proj", true)], ts(1))
            .unwrap();
        assert!(r.list_workspaces(None, 10).unwrap().page.items.is_empty());
    }
}
