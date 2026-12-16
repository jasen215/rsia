use super::{RegistryError, RegistryService, db, frontmatter::write_json_atomic};
use rsia_core::StorageError;
use rsia_protocol::{
    AgentId, RootMode, Timestamp, WorkspaceEntry, WorkspaceId, WorkspaceListFile, WorkspaceTrust,
};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::fs;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyFile {
    version: u32,
    revision: u64,
    workspaces: Vec<LegacyEntry>,
    #[serde(default)]
    aliases: Option<BTreeMap<String, String>>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct LegacyEntry {
    workspace_id: String,
    name: String,
    primary_root: String,
    roots: Vec<LegacyRoot>,
    #[serde(default)]
    default_agent_id: Option<AgentId>,
    generation: u64,
    #[serde(default)]
    trust: Option<WorkspaceTrust>,
    created_at: Timestamp,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LegacyRoot {
    path: String,
    mode: RootMode,
    primary: bool,
}

impl RegistryService {
    pub(crate) fn migrate_workspace_list_v1(&self) -> Result<(), RegistryError> {
        let path = self.paths.workspace_list();
        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(RegistryError::Storage(StorageError::Io {
                    path,
                    detail: error.to_string(),
                }));
            }
        };
        let value: serde_json::Value = match serde_json::from_str(&text) {
            Ok(value) => value,
            Err(_) => return Ok(()),
        };
        if value.get("version").and_then(serde_json::Value::as_u64) != Some(1) {
            return Ok(());
        }
        let legacy: LegacyFile = serde_json::from_value(value).map_err(|e| {
            RegistryError::Storage(StorageError::Serialization {
                detail: e.to_string(),
            })
        })?;
        if legacy.version != 1 {
            return Ok(());
        }
        let mut display = WorkspaceListFile {
            version: 2,
            revision: legacy.revision.saturating_add(1),
            workspaces: Vec::with_capacity(legacy.workspaces.len()),
        };
        let mut has_aux = false;
        for old in &legacy.workspaces {
            let Ok(workspace_id) = WorkspaceId::parse(&old.workspace_id) else {
                continue;
            };
            if let Some(trust) = old.trust {
                self.insert_migrated_trust(&workspace_id, trust)?;
            }
            if self.latest_generation(workspace_id.clone())?.is_none() {
                self.ensure_generation_for(
                    workspace_id.clone(),
                    &old.roots
                        .iter()
                        .map(|r| rsia_core::domain::WorkspaceRoot {
                            path: r.path.clone().into(),
                            mode: r.mode,
                            primary: r.primary,
                        })
                        .collect::<Vec<_>>(),
                    old.created_at,
                )?;
            }
            has_aux |= old.roots.iter().filter(|r| r.primary).count() > 1
                || old
                    .roots
                    .iter()
                    .any(|r| !r.primary && r.mode == RootMode::Ro);
            display.workspaces.push(WorkspaceEntry {
                workspace_id: workspace_id.clone(),
                name: old.name.clone(),
                path: old.primary_root.clone(),
                added_at: old.created_at,
            });
        }
        for (old_id, target) in legacy.aliases.unwrap_or_default() {
            let old_id = WorkspaceId::parse(&old_id).map_err(RegistryError::Domain)?;
            let target = WorkspaceId::parse(&target).map_err(RegistryError::Domain)?;
            if self.latest_generation(old_id.clone())?.is_none()
                && let Some(generation) = self.latest_generation(target.clone())?
            {
                for number in 1..=generation {
                    if let Some(definition) = self.read_generation_file(target.clone(), number)? {
                        let mut copy = definition;
                        copy.workspace_id = old_id.clone();
                        write_json_atomic(
                            &self.workspace_generation_file(old_id.clone(), number),
                            &copy,
                        )?;
                    }
                }
            }
        }
        display.validate().map_err(|e| {
            RegistryError::Storage(StorageError::Serialization {
                detail: e.to_string(),
            })
        })?;
        self.save_workspace_list(&display)?;
        if has_aux {
            tracing::warn!(
                "workspace list migration removed auxiliary root permissions; use --add-dir"
            );
        }
        Ok(())
    }

    fn insert_migrated_trust(
        &self,
        id: &WorkspaceId,
        trust: WorkspaceTrust,
    ) -> Result<(), RegistryError> {
        self.index.with_connection(|conn| conn.execute("INSERT OR IGNORE INTO workspace_trust (workspace_id, trust, updated_at) VALUES (?1, ?2, ?3)", rusqlite::params![id.to_string(), trust.as_str(), self.now().as_millis()])).map(|_| ()).map_err(db)
    }
}
