//! Agent projection: the published `[agents.<id>]` tables become `agents`
//! rows, and the rows are read back for `agent.get` / `agent.list`
//! (spec 28.2 §3.3).
//!
//! `created_at` belongs to the registry and survives a projection; the retired
//! `role`, `avatar`, `status`, and `config_version` columns are still written
//! as NULL/`active`/0 so the table keeps its frozen shape.

use std::collections::{BTreeMap, HashSet};

use rusqlite::{Connection, Row, params};

use rsia_core::StorageError;
use rsia_core::config::AgentConfig;
use rsia_core::domain::{Agent, WorkspaceMode};
use rsia_protocol::{AgentId, Cursor, Page, PresetId, Timestamp, WorkspaceId};

use super::db;
use super::name_key;
use super::page::{decode_cursor, encode_cursor, page_bounds, split_key_id};
use super::{RegistryError, RegistryService};

const CURSOR_PREFIX: &str = "agents";

impl RegistryService {
    /// Delete projection rows whose `id` is not a user agent id.
    ///
    /// Legacy ULID rows cannot be read back as [`AgentId`], and a listing must
    /// not fail because one old row survived an upgrade.
    pub(crate) fn purge_invalid_agent_rows(&self) -> Result<(), StorageError> {
        self.index
            .with_connection(|conn| -> rusqlite::Result<()> {
                let mut stmt = conn.prepare("SELECT id FROM agents")?;
                let ids: Vec<String> = stmt
                    .query_map([], |row| row.get(0))?
                    .collect::<rusqlite::Result<_>>()?;
                for id in ids {
                    if AgentId::parse(&id).is_err() {
                        conn.execute("DELETE FROM agents WHERE id = ?1", [&id])?;
                    }
                }
                Ok(())
            })
            .map_err(|error| StorageError::Database {
                detail: error.to_string(),
            })
    }

    /// Project the published `[agents.<id>]` tables into the `agents` rows.
    ///
    /// The map is the complete set: every row whose id is absent is deleted,
    /// and an empty map clears the table. `created_at` belongs to the registry,
    /// so a projection that keeps an id keeps its original timestamp. An
    /// effective name is unique by [`name_key`]; a collision inside the map is
    /// rejected before any row work. Every existing key is freed before the
    /// upserts, so swapping or chaining names between kept rows cannot trip the
    /// unique index while the new keys are written.
    pub(crate) fn project_agents(
        &self,
        agents: &BTreeMap<AgentId, AgentConfig>,
    ) -> Result<(), RegistryError> {
        let _writer = self.lock_writer();
        let entries: Vec<(&AgentId, &AgentConfig, String)> = agents
            .iter()
            .map(|(id, config)| (id, config, name_key(&config.name)))
            .collect();
        let mut keys = HashSet::with_capacity(entries.len());
        for (_, config, key) in &entries {
            if !keys.insert(key.clone()) {
                return Err(RegistryError::Conflict {
                    reason: "name_taken",
                    detail: config.name.clone(),
                });
            }
        }
        let created_at = self.now();
        self.index
            .with_connection(|conn| -> Result<(), RegistryError> {
                let transaction = conn.unchecked_transaction().map_err(db)?;
                let ids: Vec<&str> = agents.keys().map(AgentId::as_str).collect();
                // Every key is re-derived below; freeing them all lets a kept
                // row take a name another kept row still held at entry.
                transaction
                    .execute("UPDATE agents SET name_key = NULL", [])
                    .map_err(db)?;
                for (id, config, key) in &entries {
                    let allowed_json =
                        serde_json::to_string(&config.allowed_preset_ids).map_err(|error| {
                            RegistryError::Storage(StorageError::Serialization {
                                detail: error.to_string(),
                            })
                        })?;
                    upsert_agent(&transaction, id, config, key, &allowed_json, created_at)?;
                }
                if ids.is_empty() {
                    transaction.execute("DELETE FROM agents", []).map_err(db)?;
                } else {
                    transaction
                        .execute(
                            &format!(
                                "DELETE FROM agents WHERE id NOT IN ({})",
                                placeholders(ids.len())
                            ),
                            rusqlite::params_from_iter(ids.iter().copied()),
                        )
                        .map_err(db)?;
                }
                transaction.commit().map_err(db)
            })
    }

    /// Read one agent row.
    pub(crate) fn agent_get(&self, id: AgentId) -> Result<Agent, RegistryError> {
        let found = self.index.with_connection(|conn| {
            conn.query_row(
                &format!("SELECT {COLUMNS} FROM agents WHERE id = ?1"),
                [id.to_string()],
                agent_from_row,
            )
        });
        match found {
            Ok(agent) => Ok(agent),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(RegistryError::NotFound {
                what: "agent",
                id: id.to_string(),
            }),
            Err(error) => Err(db(error)),
        }
    }

    /// List agents ordered by `name_key, id`, with a stable cursor.
    pub(crate) fn agent_list(
        &self,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<Agent>, RegistryError> {
        let limit = page_bounds(limit)?;
        let after = match &cursor {
            Some(cursor) => Some(parse_agent_cursor(cursor)?),
            None => None,
        };
        let mut rows = self
            .index
            .with_connection(|conn| select_agents(conn, after.as_ref(), limit + 1))?;
        let has_more = rows.len() > limit;
        rows.truncate(limit);
        let next_cursor = has_more.then(|| rows.last()).flatten().map(|agent| {
            encode_cursor(
                CURSOR_PREFIX,
                &format!("{}|{}", name_key(&agent.name), agent.id),
            )
        });
        Ok(Page {
            items: rows,
            next_cursor,
            has_more,
        })
    }

    /// Whether an agent row exists.
    #[allow(dead_code)]
    pub(crate) fn agent_exists(&self, id: AgentId) -> Result<bool, RegistryError> {
        self.row_exists("agents", &id.to_string())
    }
}

/// One placeholder per id, for a `NOT IN` list.
fn placeholders(count: usize) -> String {
    vec!["?"; count].join(", ")
}

const COLUMNS: &str = "id, name, default_workspace_id, workspace_mode, \
                       default_preset_id, allowed_preset_ids_json, created_at";

fn select_agents(
    conn: &Connection,
    after: Option<&(String, String)>,
    limit: usize,
) -> Result<Vec<Agent>, RegistryError> {
    let mut agents = Vec::new();
    match after {
        Some((key, id)) => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM agents \
                     WHERE name_key > ?1 OR (name_key = ?1 AND id > ?2) \
                     ORDER BY name_key, id LIMIT ?3"
                ))
                .map_err(db)?;
            let rows = stmt
                .query_map(params![key, id, limit as i64], agent_from_row)
                .map_err(db)?;
            for row in rows {
                agents.push(row.map_err(db)?);
            }
        }
        None => {
            let mut stmt = conn
                .prepare(&format!(
                    "SELECT {COLUMNS} FROM agents ORDER BY name_key, id LIMIT ?1"
                ))
                .map_err(db)?;
            let rows = stmt.query_map([limit as i64], agent_from_row).map_err(db)?;
            for row in rows {
                agents.push(row.map_err(db)?);
            }
        }
    }
    Ok(agents)
}

fn agent_from_row(row: &Row<'_>) -> rusqlite::Result<Agent> {
    let id_text: String = row.get(0)?;
    let id = AgentId::parse(&id_text).map_err(|_| rusqlite::Error::InvalidQuery)?;
    let default_workspace_id = row
        .get::<_, Option<String>>(2)?
        .map(|text| WorkspaceId::parse(&text).map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()?;
    // A legacy row may have no mode; the column's default is `follow`.
    let workspace_mode = match row.get::<_, Option<String>>(3)? {
        Some(text) => parse_workspace_mode(&text)?,
        None => WorkspaceMode::Follow,
    };
    let default_preset_id = row
        .get::<_, Option<String>>(4)?
        .map(|text| PresetId::parse(&text).map_err(|_| rusqlite::Error::InvalidQuery))
        .transpose()?;
    let allowed_json: Option<String> = row.get(5)?;
    let allowed_preset_ids = allowed_json
        .map(|json| serde_json::from_str::<Vec<PresetId>>(&json))
        .transpose()
        .map_err(|_| rusqlite::Error::InvalidQuery)?
        .unwrap_or_default();
    Ok(Agent {
        id,
        name: row.get(1)?,
        default_workspace_id,
        workspace_mode,
        default_preset_id,
        allowed_preset_ids,
        created_at: Timestamp::from_millis(row.get::<_, Option<i64>>(6)?.unwrap_or_default()),
    })
}

fn parse_agent_cursor(cursor: &Cursor) -> Result<(String, String), RegistryError> {
    split_key_id(decode_cursor(cursor, CURSOR_PREFIX)?)
}

pub(crate) fn workspace_mode_str(mode: WorkspaceMode) -> &'static str {
    match mode {
        WorkspaceMode::Fixed => "fixed",
        WorkspaceMode::Follow => "follow",
    }
}

pub(crate) fn parse_workspace_mode(text: &str) -> rusqlite::Result<WorkspaceMode> {
    match text {
        "fixed" => Ok(WorkspaceMode::Fixed),
        "follow" => Ok(WorkspaceMode::Follow),
        _ => Err(rusqlite::Error::InvalidQuery),
    }
}

fn upsert_agent(
    conn: &Connection,
    id: &AgentId,
    config: &AgentConfig,
    key: &str,
    allowed_json: &str,
    created_at: Timestamp,
) -> Result<(), RegistryError> {
    conn.execute(
        "INSERT INTO agents \
         (id, name, name_key, role, status, config_version, default_workspace_id, \
          workspace_mode, default_preset_id, allowed_preset_ids_json, created_at, avatar) \
         VALUES (?1, ?2, ?3, NULL, 'active', 0, ?4, ?5, ?6, ?7, ?8, NULL) \
         ON CONFLICT(id) DO UPDATE SET name = excluded.name, name_key = excluded.name_key, \
           role = NULL, status = 'active', config_version = 0, \
           default_workspace_id = excluded.default_workspace_id, \
           workspace_mode = excluded.workspace_mode, \
           default_preset_id = excluded.default_preset_id, \
           allowed_preset_ids_json = excluded.allowed_preset_ids_json, avatar = NULL",
        params![
            id.to_string(),
            config.name,
            key,
            config
                .default_workspace_id
                .as_ref()
                .map(std::string::ToString::to_string),
            workspace_mode_str(config.workspace_mode),
            config.default_preset_id.map(|preset| preset.to_string()),
            allowed_json,
            created_at.as_millis(),
        ],
    )
    .map_err(db)?;
    Ok(())
}
