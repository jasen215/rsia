//! Typed reads over the runtime projections: `runtime_security_state`,
//! `config_publications`, and `permission_presets`.
//!
//! `runtime_security_state` stores one JSON document per runtime security key
//! (for example whether the emergency stop is engaged). The other two are reads
//! the daemon needs at turn start, plus the transactional write that records a
//! successful config publication. The daemon goes through this seam instead of
//! writing SQL, so decoding lives next to the schema.
//!
//! Every read is a single row lookup and takes no transaction: the value is
//! whatever the last committed write stored.

use rusqlite::{OptionalExtension, params};
use serde_json::Value;

use rsia_core::StorageError;

use super::SqliteIndex;
use super::db_error;

/// One row of the `permission_presets` table: a named sandbox/approval pair.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionPresetRow {
    /// The preset name, the table's primary key.
    pub name: String,
    /// The sandbox mode this preset grants.
    pub sandbox: String,
    /// The approval policy this preset requires.
    pub approval: String,
}

/// One row of the `config_publications` table: a successful config publication.
///
/// `status` is the literal string `"applied"` or `"restart_required"`; this
/// layer does not interpret it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigPublicationRow {
    /// The published generation, the table's primary key.
    pub generation: u64,
    /// Hash of the saved config document.
    pub saved_hash: String,
    /// Hash of the config document the runtime applied.
    pub applied_hash: String,
    /// `"applied"` or `"restart_required"`.
    pub status: String,
    /// Unix timestamp of the save.
    pub saved_at: i64,
    /// Unix timestamp of the apply.
    pub applied_at: i64,
}

impl SqliteIndex {
    /// The JSON value stored for `key`, or `None` when no row exists.
    ///
    /// An unparseable `value_json` (including a NULL, which is never written by
    /// this crate) is [`StorageError::Database`], so a corrupt row surfaces
    /// instead of silently reading as absent.
    pub fn runtime_state(&self, key: &str) -> Result<Option<Value>, StorageError> {
        let conn = self.lock();
        let stored: Option<String> = conn
            .query_row(
                "SELECT value_json FROM runtime_security_state WHERE \"key\" = ?1",
                params![key],
                |row| row.get(0),
            )
            .optional()
            .map_err(db_error)?;
        let Some(raw) = stored else {
            return Ok(None);
        };
        serde_json::from_str(&raw)
            .map(Some)
            .map_err(|error| StorageError::Database {
                detail: format!("runtime_security_state value for {key:?}: {error}"),
            })
    }

    /// Record one runtime security value, replacing the row for `key`.
    ///
    /// The write is an upsert keyed by the table's primary key, so the single
    /// `estop` row is overwritten in place instead of accumulating rows.
    ///
    /// # Errors
    ///
    /// Returns [`StorageError::Database`] when the value cannot be encoded or
    /// the statement fails; nothing was committed in that case.
    pub fn set_runtime_state(
        &self,
        key: &str,
        value: &Value,
        updated_at: i64,
    ) -> Result<(), StorageError> {
        let encoded = serde_json::to_string(value).map_err(|error| StorageError::Database {
            detail: format!("runtime_security_state value for {key:?}: {error}"),
        })?;
        let conn = self.lock();
        conn.execute(
            "INSERT INTO runtime_security_state (\"key\", value_json, updated_at) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(\"key\") DO UPDATE SET value_json = excluded.value_json, \
             updated_at = excluded.updated_at",
            params![key, encoded, updated_at],
        )
        .map(|_| ())
        .map_err(db_error)
    }

    /// The highest published config generation, or `0` when nothing has been
    /// published yet.
    pub fn config_generation(&self) -> Result<u64, StorageError> {
        let conn = self.lock();
        conn.query_row(
            "SELECT COALESCE(MAX(generation), 0) FROM config_publications",
            [],
            |row| row.get::<_, i64>(0),
        )
        .map(|generation| generation as u64)
        .map_err(db_error)
    }

    /// The highest published config generation with its hashes and status, or
    /// `None` when nothing has been published yet.
    ///
    /// A row is only meaningful when every column this read selects was
    /// written. The table's columns are nullable, so a sparse row (NULL hash,
    /// status, or timestamp) is [`StorageError::Database`] rather than a
    /// partially filled [`ConfigPublicationRow`].
    pub fn latest_config_publication(&self) -> Result<Option<ConfigPublicationRow>, StorageError> {
        let conn = self.lock();
        let stored: Option<(i64, String, String, String, i64, i64)> = conn
            .query_row(
                "SELECT generation, saved_hash, applied_hash, status, saved_at, applied_at \
                 FROM config_publications ORDER BY generation DESC LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(db_error)?;
        let Some((generation, saved_hash, applied_hash, status, saved_at, applied_at)) = stored
        else {
            return Ok(None);
        };
        let generation = u64::try_from(generation).map_err(|_| StorageError::Database {
            detail: format!("negative config publication generation {generation}"),
        })?;
        Ok(Some(ConfigPublicationRow {
            generation,
            saved_hash,
            applied_hash,
            status,
            saved_at,
            applied_at,
        }))
    }

    /// Record one successful config publication, with `error` left NULL.
    ///
    /// The write takes `BEGIN IMMEDIATE` so the generation claim is serialized
    /// against other writers. Any failure, including a duplicate generation,
    /// rolls back and surfaces as [`StorageError::Database`].
    pub fn insert_config_publication(
        &self,
        row: &ConfigPublicationRow,
    ) -> Result<(), StorageError> {
        let generation = i64::try_from(row.generation).map_err(|_| StorageError::Database {
            detail: format!(
                "config publication generation {} exceeds i64",
                row.generation
            ),
        })?;
        let conn = self.lock();
        conn.execute_batch("BEGIN IMMEDIATE").map_err(db_error)?;
        let inserted = conn.execute(
            "INSERT INTO config_publications \
             (generation, saved_hash, applied_hash, status, saved_at, applied_at, error) \
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![
                generation,
                row.saved_hash,
                row.applied_hash,
                row.status,
                row.saved_at,
                row.applied_at
            ],
        );
        let result = match inserted {
            Ok(_) => conn.execute_batch("COMMIT").map_err(db_error),
            Err(error) => Err(db_error(error)),
        };
        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK");
        }
        result
    }

    /// The permission preset named `name`, or `None` when no such preset is
    /// seeded.
    pub fn permission_preset(
        &self,
        name: &str,
    ) -> Result<Option<PermissionPresetRow>, StorageError> {
        let conn = self.lock();
        conn.query_row(
            "SELECT name, sandbox, approval FROM permission_presets WHERE name = ?1",
            params![name],
            |row| {
                Ok(PermissionPresetRow {
                    name: row.get(0)?,
                    sandbox: row.get(1)?,
                    approval: row.get(2)?,
                })
            },
        )
        .optional()
        .map_err(db_error)
    }
}
