//! The SQLite half of the turn context store: the `turn_contexts` row.
//!
//! The row holds the immutable context as one JSON wrapper
//! (`{ "schema": "rsia.turn-context/v2", "context": … }`) beside the columns the
//! read paths need: session, turn, configuration generation, orphan flag, and
//! creation time. The wrapper is versioned separately from the payload file so
//! either document can gain fields without moving the other's schema.
//!
//! A `rsia.turn-context/v1` row still reads: v1 carried `workspace_kind`, which
//! v2 removed, so the read path drops that key before deserializing. Any other
//! schema is rejected.
//!
//! The payload and blobs are written before this row, so a row always names a
//! payload that exists. The reverse failure is the orphan case: a row whose
//! `turn.start` event never landed is hidden from [`latest`] by the orphan flag.

use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};

use rsia_core::context::turn_context::{
    TURN_CONTEXT_ROW_SCHEMA, TurnBuild, TurnContext, TurnContextStoreError,
};
use rsia_protocol::{SessionId, TurnContextId};

use crate::index::SqliteIndex;

/// The row wrapper schema written before `workspace_kind` was removed.
const LEGACY_ROW_SCHEMA: &str = "rsia.turn-context/v1";

/// The v1 context key the v2 reader drops.
const LEGACY_WORKSPACE_KIND_KEY: &str = "workspace_kind";

/// The JSON document stored in `turn_contexts.payload`.
#[derive(Serialize)]
struct RowDocument<'a> {
    schema: &'a str,
    context: &'a TurnContext,
}

/// The same document on the read path.
#[derive(Deserialize)]
struct StoredRowDocument {
    schema: String,
    context: serde_json::Value,
}

/// Insert the row for `build`.
///
/// A unique `(session_id, turn_id)` conflict is a
/// [`TurnContextStoreError::RowWriteFailed`] like any other insert failure: the
/// payload already exists, and the caller must not treat the turn as started.
pub(crate) fn save_row(
    index: &SqliteIndex,
    build: &TurnBuild,
) -> Result<(), TurnContextStoreError> {
    let context = &*build.context;
    let document = RowDocument {
        schema: TURN_CONTEXT_ROW_SCHEMA,
        context,
    };
    let payload =
        serde_json::to_string(&document).map_err(|error| TurnContextStoreError::Serialization {
            detail: format!("turn context row {}: {error}", context.id()),
        })?;

    let id = context.id().to_string();
    let written = index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO turn_contexts \
             (id, session_id, turn_id, config_generation, payload, orphan, created_at) \
             VALUES (?1, ?2, ?3, ?4, ?5, 0, ?6)",
            params![
                id,
                context.session_id().to_string(),
                context.turn_id().to_string(),
                context.config_generation() as i64,
                payload,
                context.created_at().as_millis(),
            ],
        )
    });
    written
        .map(|_| ())
        .map_err(|error| TurnContextStoreError::RowWriteFailed {
            detail: format!("insert turn context {id}: {error}"),
        })
}

/// The newest non-orphan context of `session`, or `None`.
///
/// Ordering is `created_at DESC, id DESC` so two rows written in the same
/// millisecond still have one deterministic winner.
pub(crate) fn latest_context(
    index: &SqliteIndex,
    session: SessionId,
) -> Result<Option<TurnContext>, TurnContextStoreError> {
    let stored: Option<String> = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT payload FROM turn_contexts \
                 WHERE session_id = ?1 AND orphan = 0 \
                 ORDER BY created_at DESC, id DESC LIMIT 1",
                params![session.to_string()],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|error| read_failed("latest", &error))?;
    stored.as_deref().map(decode_row).transpose()
}

/// The non-orphan context `id` of `session`.
pub(crate) fn context_by_id(
    index: &SqliteIndex,
    session: SessionId,
    id: TurnContextId,
) -> Result<TurnContext, TurnContextStoreError> {
    let stored: Option<String> = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT payload FROM turn_contexts \
                 WHERE session_id = ?1 AND id = ?2 AND orphan = 0",
                params![session.to_string(), id.to_string()],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|error| read_failed("load", &error))?;
    match stored {
        Some(payload) => decode_row(&payload),
        None => Err(TurnContextStoreError::NotFound {
            what: "turn_context_row",
            id: id.to_string(),
        }),
    }
}

/// The session of `id`, without needing the session up front.
///
/// Used by [`frozen`](super::SqliteTurnContextStore::frozen), which restores
/// one turn's prompt inputs by id alone.
pub(crate) fn session_for_id(
    index: &SqliteIndex,
    id: TurnContextId,
) -> Result<SessionId, TurnContextStoreError> {
    let stored: Option<String> = index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT session_id FROM turn_contexts WHERE id = ?1",
                params![id.to_string()],
                |row| row.get(0),
            )
            .optional()
        })
        .map_err(|error| read_failed("frozen", &error))?;
    let session = stored.ok_or(TurnContextStoreError::NotFound {
        what: "turn_context_row",
        id: id.to_string(),
    })?;
    SessionId::parse(&session).map_err(|error: rsia_protocol::DomainError| {
        TurnContextStoreError::Serialization {
            detail: format!(
                "turn context row {id} has an invalid session id: {}",
                error.message
            ),
        }
    })
}

/// Mark every row without a `turn.start` event as an orphan.
///
/// Returns the number of rows changed. Only rows still marked `orphan = 0` are
/// visited, so a repeated sweep is a no-op and its count is zero.
pub(crate) fn mark_orphans(index: &SqliteIndex) -> Result<u64, TurnContextStoreError> {
    let changed = index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE turn_contexts SET orphan = 1 \
                 WHERE orphan = 0 AND NOT EXISTS ( \
                     SELECT 1 FROM events_index \
                     WHERE events_index.turn_context_id = turn_contexts.id \
                       AND events_index.kind = 'turn.start' \
                 )",
                [],
            )
        })
        .map_err(|error| TurnContextStoreError::RowWriteFailed {
            detail: format!("mark orphan turn contexts: {error}"),
        })?;
    Ok(changed as u64)
}

/// Parse the stored wrapper and reject a schema this binary does not know.
fn decode_row(raw: &str) -> Result<TurnContext, TurnContextStoreError> {
    let document: StoredRowDocument =
        serde_json::from_str(raw).map_err(|error| TurnContextStoreError::Serialization {
            detail: format!("turn context row: {error}"),
        })?;
    let StoredRowDocument {
        schema,
        mut context,
    } = document;
    match schema.as_str() {
        TURN_CONTEXT_ROW_SCHEMA => {}
        LEGACY_ROW_SCHEMA => {
            if let Some(object) = context.as_object_mut() {
                object.remove(LEGACY_WORKSPACE_KIND_KEY);
            }
        }
        _ => {
            return Err(TurnContextStoreError::Serialization {
                detail: format!(
                    "turn context row schema is {schema}, expected {TURN_CONTEXT_ROW_SCHEMA}"
                ),
            });
        }
    }
    serde_json::from_value(context).map_err(|error| TurnContextStoreError::Serialization {
        detail: format!("turn context row: {error}"),
    })
}

/// A database read failure on the turn context row.
fn read_failed(operation: &str, error: &rusqlite::Error) -> TurnContextStoreError {
    TurnContextStoreError::RowReadFailed {
        detail: format!("{operation} turn context row: {error}"),
    }
}
