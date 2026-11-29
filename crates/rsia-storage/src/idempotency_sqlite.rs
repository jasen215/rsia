//! The SQLite-backed [`IdempotencyStore`] (spec 27).

use std::sync::Arc;

use rsia_protocol::{
    AgentId, DomainError, ErrorCode, IdempotencyEntry, IdempotencyKey, IdempotencyRecord, Timestamp,
};
use rusqlite::OptionalExtension;

use crate::idempotency::IdempotencyStore;
use crate::index::SqliteIndex;

/// An idempotency store persisted in the SQLite index database, scoped by
/// `(agent_id, key)`.
pub struct SqliteIdempotencyStore {
    index: Arc<SqliteIndex>,
}

impl SqliteIdempotencyStore {
    /// A store over the given index database.
    pub fn new(index: Arc<SqliteIndex>) -> Self {
        Self { index }
    }

    /// Drop the storage detail on purpose: SQL text and paths never reach the
    /// wire, and the store's failure mode is always `InternalError`.
    fn opaque(_error: rusqlite::Error) -> DomainError {
        DomainError::new(ErrorCode::InternalError, "idempotency store failure")
    }
}

impl IdempotencyStore for SqliteIdempotencyStore {
    fn get(
        &self,
        agent_id: AgentId,
        key: &IdempotencyKey,
    ) -> Result<Option<IdempotencyEntry>, DomainError> {
        let row = self
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT method, request_hash, result_hash, result_json, expires_at \
                     FROM idempotency_keys WHERE agent_id = ?1 AND \"key\" = ?2",
                    rusqlite::params![agent_id.to_string(), key.as_str()],
                    |row| {
                        Ok((
                            row.get::<_, String>(0)?,
                            row.get::<_, String>(1)?,
                            row.get::<_, String>(2)?,
                            row.get::<_, String>(3)?,
                            row.get::<_, i64>(4)?,
                        ))
                    },
                )
                .optional()
            })
            .map_err(Self::opaque)?;

        let Some((method, request_hash, result_hash, result_json, expires_at)) = row else {
            return Ok(None);
        };

        let result = serde_json::from_str(&result_json).map_err(|_| {
            DomainError::new(ErrorCode::InternalError, "corrupt idempotency result")
        })?;
        let record = IdempotencyRecord {
            key: key.as_str().to_string(),
            agent_id,
            method,
            request_hash,
            result_hash,
            expires_at: Timestamp::from_millis(expires_at),
        };
        Ok(Some(IdempotencyEntry::new(record, result)?))
    }

    fn put(&self, entry: IdempotencyEntry) -> Result<(), DomainError> {
        let record = entry.record();
        let result_json =
            serde_json::to_string(entry.result()).expect("JSON values always serialize");
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "INSERT INTO idempotency_keys \
                       (agent_id, \"key\", method, request_hash, result_hash, result_json, expires_at) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
                     ON CONFLICT(agent_id, \"key\") DO UPDATE SET \
                       method = excluded.method, \
                       request_hash = excluded.request_hash, \
                       result_hash = excluded.result_hash, \
                       result_json = excluded.result_json, \
                       expires_at = excluded.expires_at",
                    rusqlite::params![
                        record.agent_id.to_string(),
                        record.key.as_str(),
                        record.method.as_str(),
                        record.request_hash.as_str(),
                        record.result_hash.as_str(),
                        result_json,
                        record.expires_at.as_millis(),
                    ],
                )
            })
            .map(|_| ())
            .map_err(Self::opaque)
    }

    fn purge_expired(&self, now: Timestamp) -> Result<usize, DomainError> {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "DELETE FROM idempotency_keys WHERE expires_at <= ?1",
                    [now.as_millis()],
                )
            })
            .map_err(Self::opaque)
    }
}
