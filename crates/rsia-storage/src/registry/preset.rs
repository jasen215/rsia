//! Builtin preset identity and the three-layer resolution (spec 26 §3.2 rule
//! 8, §3.3).
//!
//! The layers are explicit `(id, generation)` → the agent default → the
//! deployment default. A layer that is set but unavailable is an error, never
//! a reason to fall through.

use rusqlite::params;

use rsia_core::Capability;
use rsia_core::StorageError;
use rsia_protocol::{
    BlobRef, Cursor, Page, PresetId, PresetNarrowing, PresetRef, PresetSource, PresetSummary,
    PresetView, ResolvedPresetView,
};

use super::db;
use super::page::{decode_cursor, encode_cursor, page_bounds};
use super::{RegistryError, RegistryService};

/// The `PresetId` of the `standard` builtin, which is also the deployment
/// default until feature 28 supplies `config.toml`.
pub const BUILTIN_STANDARD_ID: &str = rsia_protocol::STANDARD_PRESET_ID;

/// The `PresetId` of the `minimal` builtin.
pub const BUILTIN_MINIMAL_ID: &str = rsia_protocol::MINIMAL_PRESET_ID;

/// The SHA-256 of the empty string, used for `standard`'s empty differential.
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// The deployment-default preset id.
pub fn builtin_preset_id() -> PresetId {
    PresetId::standard()
}

/// The `minimal` builtin id.
pub fn minimal_preset_id() -> PresetId {
    PresetId::minimal()
}

/// The builtin ids, `standard` first.
pub fn builtin_preset_ids() -> [PresetId; 2] {
    [builtin_preset_id(), minimal_preset_id()]
}

/// Read an explicitly named preset's active generation before an agent exists.
/// Does not read agent rows or consult agent-bound permissions.
///
/// # Errors
///
/// Returns a storage error when the active generation lookup fails.
pub fn active_preset_generation(
    index: &crate::SqliteIndex,
    id: PresetId,
) -> Result<Option<u64>, RegistryError> {
    index.with_connection(|conn| {
        match conn.query_row(
            "SELECT g.generation FROM agent_presets p JOIN preset_generations g ON g.preset_id = p.id AND g.generation = p.current_generation WHERE p.id = ?1 AND p.status = 'active' AND g.status = 'active'",
            [id.to_string()], |row| row.get::<_, i64>(0),
        ) {
            Ok(generation) => u64::try_from(generation).map(Some).map_err(|_| RegistryError::Storage(StorageError::Database { detail: "negative preset generation".into() })),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(db(error)),
        }
    })
}

impl RegistryService {
    /// Read one preset at one generation.
    pub(crate) fn preset_get(&self, want: PresetRef) -> Result<PresetView, RegistryError> {
        self.ensure_reconciled()?;
        let (_, hash) = self.preset_generation(want.clone())?;
        Ok(PresetView {
            preset_id: want.preset_id,
            generation: want.generation,
            prompt_hash: hash,
            capability_count: 0,
            capabilities: Vec::new(),
            prompt_preview: String::new(),
        })
    }

    /// List the presets an agent may use: the deployment default plus its
    /// allowed set.
    pub(crate) fn preset_list(
        &self,
        agent_id: rsia_protocol::AgentId,
        cursor: Option<Cursor>,
        limit: u16,
    ) -> Result<Page<PresetSummary>, RegistryError> {
        self.ensure_reconciled()?;
        let limit = page_bounds(limit)?;
        let agent = self.agent_get(agent_id.clone())?;
        let prefix = format!("presets:{agent_id}");
        let after = match &cursor {
            Some(cursor) => Some(decode_cursor(cursor, &prefix)?),
            None => None,
        };
        let active = self.active_presets()?;
        let mut items: Vec<PresetSummary> = self
            .allowed_presets(&agent)
            .into_iter()
            .filter_map(|id| {
                active
                    .iter()
                    .find(|summary| summary.preset_id == id)
                    .cloned()
            })
            .collect();
        items.sort_by_key(|summary| summary.preset_id.to_string());
        if let Some(after) = &after {
            items.retain(|summary| summary.preset_id.to_string().as_str() > after.as_str());
        }
        let has_more = items.len() > limit;
        items.truncate(limit);
        let next_cursor = has_more
            .then(|| items.last())
            .flatten()
            .map(|summary| encode_cursor(&prefix, &summary.preset_id.to_string()));
        Ok(Page {
            items,
            next_cursor,
            has_more,
        })
    }

    /// Resolve the preset for `agent` (spec 26 §3.2 rule 8).
    pub(crate) fn preset_resolve(
        &self,
        agent_id: rsia_protocol::AgentId,
        want: Option<PresetRef>,
    ) -> Result<ResolvedPresetView, RegistryError> {
        self.ensure_reconciled()?;
        let agent = self.agent_get(agent_id)?;
        let allowed = self.allowed_presets(&agent);

        if let Some(want) = want {
            let hash = self.require_active(want.clone())?;
            if !allowed.contains(&want.preset_id) {
                return Err(forbidden(want.preset_id));
            }
            return Ok(resolved(want, hash, PresetSource::Explicit));
        }

        if let Some(default) = agent.default_preset_id {
            let generation = self
                .active_generation(default)?
                .ok_or_else(|| unavailable(default))?;
            let want = PresetRef {
                preset_id: default,
                generation,
            };
            let hash = self.require_active(want.clone())?;
            if !allowed.contains(&default) {
                return Err(forbidden(default));
            }
            return Ok(resolved(want, hash, PresetSource::AgentDefault));
        }

        let deployment = PresetRef {
            preset_id: builtin_preset_id(),
            generation: self
                .active_generation(builtin_preset_id())?
                .ok_or_else(|| unavailable(builtin_preset_id()))?,
        };
        let hash = self.require_active(deployment.clone())?;
        Ok(resolved(deployment, hash, PresetSource::DeploymentDefault))
    }

    /// The ids an agent may use: the deployment default plus its allowed set.
    fn allowed_presets(&self, agent: &rsia_core::domain::Agent) -> Vec<PresetId> {
        let mut ids = vec![builtin_preset_id()];
        if agent.allowed_preset_ids.is_empty() {
            ids.extend(builtin_preset_ids());
        } else {
            ids.extend(agent.allowed_preset_ids.iter().copied());
        }
        ids.sort_by_key(|id| id.to_string());
        ids.dedup();
        ids
    }

    /// Load a preset generation that must be active.
    fn require_active(&self, want: PresetRef) -> Result<BlobRef, RegistryError> {
        match self.preset_generation(want.clone()) {
            Ok((_, hash)) => Ok(hash),
            Err(RegistryError::NotFound { .. }) => Err(unavailable(want.preset_id)),
            Err(error) => Err(error),
        }
    }

    fn preset_generation(&self, want: PresetRef) -> Result<(u64, BlobRef), RegistryError> {
        let row = self.index.with_connection(|conn| {
            conn.query_row(
                "SELECT g.generation, g.prompt_hash FROM preset_generations g \
                 JOIN agent_presets p ON p.id = g.preset_id \
                 WHERE g.preset_id = ?1 AND g.generation = ?2 \
                   AND g.status = 'active' AND p.status = 'active'",
                params![want.preset_id.to_string(), want.generation as i64],
                |row| {
                    Ok((
                        row.get::<_, i64>(0)? as u64,
                        row.get::<_, Option<String>>(1)?,
                    ))
                },
            )
        });
        match row {
            Ok((generation, hash)) => Ok((generation, blob(hash)?)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(unavailable(want.preset_id)),
            Err(error) => Err(db(error)),
        }
    }

    /// Every active preset at its current generation, in one query.
    fn active_presets(&self) -> Result<Vec<PresetSummary>, RegistryError> {
        let rows = self
            .index
            .with_connection(|conn| {
                let mut stmt = conn.prepare(
                    "SELECT p.id, g.generation, g.prompt_hash \
                     FROM agent_presets p \
                     JOIN preset_generations g ON g.preset_id = p.id \
                       AND g.generation = p.current_generation \
                     WHERE p.status = 'active' AND g.status = 'active'",
                )?;
                let rows = stmt.query_map([], |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, i64>(1)?,
                        row.get::<_, Option<String>>(2)?,
                    ))
                })?;
                rows.collect::<rusqlite::Result<Vec<_>>>()
            })
            .map_err(db)?;
        let mut presets = Vec::with_capacity(rows.len());
        for (id, generation, hash) in rows {
            let id = PresetId::parse(&id).map_err(|_| RegistryError::Validation {
                field: "preset_id",
                detail: "malformed row".into(),
            })?;
            presets.push(PresetSummary {
                preset_id: id,
                generation: generation as u64,
                prompt_hash: blob(hash)?,
                capability_count: 0,
            });
        }
        Ok(presets)
    }

    pub(crate) fn active_generation(&self, id: PresetId) -> Result<Option<u64>, RegistryError> {
        let row = self.index.with_connection(|conn| {
            conn.query_row(
                "SELECT current_generation FROM agent_presets WHERE id = ?1 AND status = 'active'",
                [id.to_string()],
                |row| row.get::<_, Option<i64>>(0),
            )
        });
        match row {
            Ok(generation) => Ok(generation.map(|value| value as u64)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(error) => Err(db(error)),
        }
    }

    /// The `prompt_hash` of one generation, ignoring status. An absent row is
    /// `NotFound`; a NULL or malformed hash is `Validation { field: "prompt_hash" }`.
    pub(crate) fn prompt_hash_of_generation(
        &self,
        id: PresetId,
        generation: u64,
    ) -> Result<BlobRef, RegistryError> {
        let row = self.index.with_connection(|conn| {
            conn.query_row(
                "SELECT prompt_hash FROM preset_generations \
                 WHERE preset_id = ?1 AND generation = ?2",
                params![id.to_string(), generation as i64],
                |row| row.get::<_, Option<String>>(0),
            )
        });
        match row {
            Ok(hash) => blob(hash),
            Err(rusqlite::Error::QueryReturnedNoRows) => Err(RegistryError::NotFound {
                what: "preset",
                id: id.to_string(),
            }),
            Err(error) => Err(db(error)),
        }
    }

    /// The capabilities a preset generation requests, regardless of status. An
    /// absent row requests nothing; a malformed value is a serialization error.
    pub fn preset_capabilities(
        &self,
        preset_id: PresetId,
        generation: u64,
    ) -> Result<Vec<Capability>, RegistryError> {
        let row = self.index.with_connection(|conn| {
            conn.query_row(
                "SELECT requested_capabilities FROM preset_generations \
                 WHERE preset_id = ?1 AND generation = ?2",
                params![preset_id.to_string(), generation as i64],
                |row| row.get::<_, String>(0),
            )
        });
        match row {
            Ok(json) => serde_json::from_str(&json).map_err(|error| {
                RegistryError::Storage(StorageError::Serialization {
                    detail: error.to_string(),
                })
            }),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(Vec::new()),
            Err(error) => Err(db(error)),
        }
    }
}

fn blob(hash: Option<String>) -> Result<BlobRef, RegistryError> {
    let Some(hash) = hash else {
        return Err(RegistryError::Validation {
            field: "prompt_hash",
            detail: "missing prompt hash".into(),
        });
    };
    BlobRef::parse(&hash).map_err(|_| RegistryError::Validation {
        field: "prompt_hash",
        detail: "malformed prompt hash".into(),
    })
}

fn resolved(want: PresetRef, prompt_hash: BlobRef, source: PresetSource) -> ResolvedPresetView {
    ResolvedPresetView {
        preset: want,
        prompt_hash,
        source,
        narrowing: PresetNarrowing {
            remove_tools: Vec::new(),
            remove_skills: Vec::new(),
            remove_capabilities: Vec::new(),
            raise_approval: None,
            reduce_budget: None,
        },
    }
}

fn unavailable(id: PresetId) -> RegistryError {
    RegistryError::NotFound {
        what: "preset",
        id: id.to_string(),
    }
}

fn forbidden(id: PresetId) -> RegistryError {
    RegistryError::Forbidden {
        reason: "preset_not_allowed",
        detail: id.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::{builtin_preset_id, minimal_preset_id};

    #[test]
    fn storage_builtin_ids_are_the_protocol_ids() {
        assert_eq!(builtin_preset_id(), rsia_protocol::PresetId::standard());
        assert_eq!(minimal_preset_id(), rsia_protocol::PresetId::minimal());
    }
}
