//! Display-list persistence and projection.
use super::frontmatter::write_bytes_atomic;
use super::{RegistryError, RegistryService, db};
use rsia_core::StorageError;
use rsia_core::domain::{Workspace, WorkspaceRoot};
use rsia_protocol::{WorkspaceEntry, WorkspaceListError, WorkspaceListFile};

impl RegistryService {
    pub(crate) fn load_workspace_list(&self) -> Result<WorkspaceListFile, RegistryError> {
        Ok(self.load_workspace_list_if_present()?.unwrap_or_default())
    }

    pub(crate) fn load_workspace_list_if_present(
        &self,
    ) -> Result<Option<WorkspaceListFile>, RegistryError> {
        self.migrate_workspace_list_v1()?;
        let path = self.paths.workspace_list();
        match WorkspaceListFile::read(&path) {
            Ok(file) => Ok(Some(file)),
            Err(WorkspaceListError::Io {
                kind: std::io::ErrorKind::NotFound,
                ..
            }) => Ok(None),
            Err(WorkspaceListError::Io { path, detail, .. }) => {
                Err(RegistryError::Storage(StorageError::Io { path, detail }))
            }
            Err(
                WorkspaceListError::Parse { detail, .. } | WorkspaceListError::Invalid { detail },
            ) => Err(RegistryError::Storage(StorageError::Serialization {
                detail,
            })),
            Err(WorkspaceListError::IdentityConflict { detail }) => Err(RegistryError::Conflict {
                reason: "workspace_identity_conflict",
                detail,
            }),
        }
    }

    pub(crate) fn save_workspace_list(
        &self,
        file: &WorkspaceListFile,
    ) -> Result<(), RegistryError> {
        let bytes = serde_json::to_vec_pretty(file).map_err(|error| {
            RegistryError::Storage(StorageError::Serialization {
                detail: error.to_string(),
            })
        })?;
        write_bytes_atomic(&self.paths.workspace_list(), &bytes)
    }

    pub(crate) fn project_workspace_list(
        &self,
        file: &WorkspaceListFile,
    ) -> Result<(), RegistryError> {
        let generations = file
            .workspaces
            .iter()
            .map(|entry| {
                Ok((
                    entry.workspace_id.clone(),
                    self.latest_generation(entry.workspace_id.clone())?
                        .unwrap_or(1),
                ))
            })
            .collect::<Result<Vec<_>, RegistryError>>()?;
        self.index.with_connection(|conn| {
            let tx = conn.unchecked_transaction()?;
            tx.execute("DELETE FROM workspaces", [])?;
            tx.execute("DELETE FROM workspace_order", [])?;
            for (position, (entry, (_, generation))) in file.workspaces.iter().zip(generations.iter()).enumerate() {
                tx.execute(
                    "INSERT INTO workspaces (id, name, name_key, kind, owner_agent_id, default_agent_id, roots_json, status, generation, created_at) VALUES (?1, ?2, ?3, NULL, NULL, NULL, ?4, NULL, ?5, ?6)",
                    rusqlite::params![entry.workspace_id.to_string(), entry.name, super::name_key(&entry.name), "[]", *generation as i64, entry.added_at.as_millis()],
                )?;
                tx.execute("INSERT INTO workspace_order (position, workspace_id) VALUES (?1, ?2)", rusqlite::params![position as i64, entry.workspace_id.to_string()])?;
            }
            tx.commit()
        }).map_err(db)
    }

    pub(crate) fn workspace_from_entry(
        &self,
        entry: &WorkspaceEntry,
    ) -> Result<Workspace, RegistryError> {
        let id = entry.workspace_id.clone();
        let definition = self.latest_definition(id.clone())?;
        let (generation, primary_root, roots, created_at) = match definition {
            Some(file) => (
                file.generation,
                file.roots
                    .iter()
                    .find(|root| root.primary)
                    .map(|root| root.path.clone())
                    .unwrap_or_else(|| entry.path.clone().into()),
                file.roots,
                file.created_at,
            ),
            None => (
                1,
                entry.path.clone().into(),
                vec![WorkspaceRoot {
                    path: entry.path.clone().into(),
                    mode: rsia_protocol::RootMode::Rw,
                    primary: true,
                }],
                entry.added_at,
            ),
        };
        Ok(Workspace {
            id,
            name: entry.name.clone(),
            primary_root,
            roots,
            default_agent_id: None,
            generation,
            trust: self.workspace_trust_value(&entry.workspace_id)?,
            created_at,
            missing: false,
        })
    }

    pub(crate) fn hydrate_workspace(
        &self,
        entry: &WorkspaceEntry,
    ) -> Result<Workspace, RegistryError> {
        Ok(super::workspace_store::hydrate(
            self.workspace_from_entry(entry)?,
        ))
    }
}
