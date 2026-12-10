//! `workspace_list.json`: the single source of list membership, order, and
//! workspace metadata (workspace-list design §3.3).
//!
//! The file is written atomically before the SQLite projection. A projection
//! failure is logged, never returned, because the file is already authority
//! and the next reconcile rebuilds the rows from it.

use rsia_core::StorageError;
use rsia_core::domain::{Workspace, WorkspaceRoot};
use rsia_protocol::{
    WorkspaceEntry, WorkspaceId, WorkspaceListError, WorkspaceListFile, WorkspaceRootRecord,
};

use super::db;
use super::frontmatter::write_bytes_atomic;
use super::{RegistryError, RegistryService};

impl RegistryService {
    /// Read the list, creating and saving an empty document when it is absent.
    ///
    /// A corrupt document is an error, never an empty list.
    pub(crate) fn load_workspace_list(&self) -> Result<WorkspaceListFile, RegistryError> {
        match self.load_workspace_list_if_present()? {
            Some(file) => Ok(file),
            None => {
                let file = WorkspaceListFile::default();
                self.save_workspace_list(&file)?;
                Ok(file)
            }
        }
    }

    /// Read the list, reporting a missing document as `Ok(None)`.
    ///
    /// Never creates or writes the file, so a read-only membership check uses
    /// this and a corrupt document is still an error.
    pub(crate) fn load_workspace_list_if_present(
        &self,
    ) -> Result<Option<WorkspaceListFile>, RegistryError> {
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
            Err(WorkspaceListError::Parse { detail, .. })
            | Err(WorkspaceListError::Invalid { detail }) => {
                Err(RegistryError::Storage(StorageError::Serialization {
                    detail,
                }))
            }
            Err(WorkspaceListError::IdentityConflict { detail }) => Err(RegistryError::Conflict {
                reason: "workspace_identity_conflict",
                detail,
            }),
        }
    }

    /// Write the list atomically. The caller owns the revision bump.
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

    /// Rebuild the `workspaces` and `workspace_order` rows from `file`.
    ///
    /// Rows for entries that left the list are deleted, every entry is
    /// upserted, and the order table is rewritten in one transaction. The
    /// legacy columns are written as `NULL`.
    pub(crate) fn project_workspace_list(
        &self,
        file: &WorkspaceListFile,
    ) -> Result<(), RegistryError> {
        let mut rows = Vec::with_capacity(file.workspaces.len());
        for entry in &file.workspaces {
            let roots_json =
                serde_json::to_string(&roots_from_records(&entry.roots)).map_err(|error| {
                    RegistryError::Storage(StorageError::Serialization {
                        detail: error.to_string(),
                    })
                })?;
            rows.push(ProjectionRow {
                id: entry.workspace_id.clone(),
                name: entry.name.clone(),
                default_agent_id: entry.default_agent_id.clone(),
                roots_json,
                generation: entry.generation,
                created_at: entry.created_at.as_millis(),
            });
        }

        let result = self.index.with_connection(|conn| {
            let tx = conn.unchecked_transaction()?;
            let listed: std::collections::HashSet<WorkspaceId> = file
                .workspaces
                .iter()
                .map(|entry| entry.workspace_id.clone())
                .collect();
            let existing: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id FROM workspaces")?;
                let rows = stmt.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<rusqlite::Result<Vec<_>>>()?
            };
            for id in existing {
                let keep = WorkspaceId::parse(&id)
                    .map(|workspace| listed.contains(&workspace))
                    .unwrap_or(false);
                if !keep {
                    tx.execute("DELETE FROM workspaces WHERE id = ?1", [&id])?;
                }
            }
            // A rename may swap two names; clear the unique keys first so the
            // upsert order cannot collide on the unique index.
            tx.execute("UPDATE workspaces SET name_key = NULL", [])?;
            for row in &rows {
                tx.execute(
                    "INSERT INTO workspaces \
                     (id, name, name_key, kind, owner_agent_id, default_agent_id, roots_json, \
                      status, generation, created_at) \
                     VALUES (?1, ?2, ?3, NULL, NULL, ?4, ?5, NULL, ?6, ?7) \
                     ON CONFLICT(id) DO UPDATE SET name = excluded.name, \
                       name_key = excluded.name_key, kind = NULL, owner_agent_id = NULL, \
                       default_agent_id = excluded.default_agent_id, \
                       roots_json = excluded.roots_json, status = NULL, \
                       generation = excluded.generation, created_at = excluded.created_at",
                    rusqlite::params![
                        row.id.to_string(),
                        row.name,
                        super::name_key(&row.name),
                        row.default_agent_id
                            .as_ref()
                            .map(std::string::ToString::to_string),
                        row.roots_json,
                        row.generation as i64,
                        row.created_at,
                    ],
                )?;
            }
            tx.execute("DELETE FROM workspace_order", [])?;
            for (position, row) in rows.iter().enumerate() {
                tx.execute(
                    "INSERT INTO workspace_order (position, workspace_id) VALUES (?1, ?2)",
                    rusqlite::params![position as i64, row.id.to_string()],
                )?;
            }
            tx.commit()
        });
        result.map_err(db)
    }
}

struct ProjectionRow {
    id: WorkspaceId,
    name: String,
    default_agent_id: Option<rsia_protocol::AgentId>,
    roots_json: String,
    generation: u64,
    created_at: i64,
}

/// The projection form of one entry's roots.
pub(crate) fn roots_from_records(records: &[WorkspaceRootRecord]) -> Vec<WorkspaceRoot> {
    records
        .iter()
        .map(|root| WorkspaceRoot {
            path: root.path.clone().into(),
            mode: root.mode,
            primary: root.primary,
        })
        .collect()
}

/// The document form of one workspace's roots.
pub(crate) fn records_from_roots(roots: &[WorkspaceRoot]) -> Vec<WorkspaceRootRecord> {
    roots
        .iter()
        .map(|root| WorkspaceRootRecord {
            path: root.path.to_string_lossy().into_owned(),
            mode: root.mode,
            primary: root.primary,
        })
        .collect()
}

/// Read one list entry as the registry's domain value.
pub(crate) fn workspace_from_entry(entry: &WorkspaceEntry) -> Workspace {
    Workspace {
        id: entry.workspace_id.clone(),
        name: entry.name.clone(),
        primary_root: entry.primary_root.clone().into(),
        roots: roots_from_records(&entry.roots),
        default_agent_id: entry.default_agent_id.clone(),
        generation: entry.generation,
        trust: entry.trust,
        created_at: entry.created_at,
        missing: false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_protocol::{RootMode, Timestamp, WorkspaceTrust};

    fn service() -> (tempfile::TempDir, RegistryService) {
        let dir = tempfile::tempdir().expect("temp dir");
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).expect("root");
        let paths = crate::DataPaths::at(root.clone(), root.join("rsia.sock"));
        let service = RegistryService::open(paths).expect("open registry");
        (dir, service)
    }

    fn entry_for(path: &str) -> WorkspaceEntry {
        WorkspaceEntry {
            workspace_id: WorkspaceId::parse("proj").expect("test workspace id"),
            name: "proj".into(),
            primary_root: path.into(),
            roots: vec![WorkspaceRootRecord {
                path: path.into(),
                mode: RootMode::Rw,
                primary: true,
            }],
            default_agent_id: None,
            generation: 1,
            trust: WorkspaceTrust::Untrusted,
            created_at: Timestamp::from_millis(1),
        }
    }

    fn order(service: &RegistryService) -> Vec<String> {
        service.with_connection(|conn| {
            let mut stmt = conn
                .prepare("SELECT workspace_id FROM workspace_order ORDER BY position")
                .expect("prepare");
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))
                .expect("query");
            rows.map(Result::unwrap).collect()
        })
    }

    #[test]
    fn a_missing_list_becomes_an_empty_file_and_projects_order() {
        let (_dir, service) = service();
        let file = service.load_workspace_list().expect("load");
        assert_eq!(file.version, 1);
        assert_eq!(file.revision, 0);
        assert!(file.workspaces.is_empty());
        assert!(service.paths().workspace_list().is_file());

        let mut file = file;
        file.workspaces = vec![entry_for("/tmp/proj")];
        service.save_workspace_list(&file).expect("save");
        service.project_workspace_list(&file).expect("project");
        assert_eq!(
            order(&service),
            vec![file.workspaces[0].workspace_id.to_string()]
        );
    }

    #[test]
    fn a_corrupt_list_is_an_error_not_an_empty_list() {
        let (_dir, service) = service();
        let path = service.paths().workspace_list();
        std::fs::create_dir_all(path.parent().expect("parent")).expect("dir");
        std::fs::write(&path, "{not json").expect("write");
        assert!(service.load_workspace_list().is_err());
    }
}
