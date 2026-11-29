//! Shared search queries and row decoding: the session row, the watermark, the
//! message text projection, and snippet fitting.

use rusqlite::{Connection, OptionalExtension, params};
use serde_json::json;

use rsia_protocol::{
    ContentBlock, DomainError, ErrorCode, HitSurface, MessageId, MessageRole, SearchHit, SessionId,
    ShadowReason, Timestamp,
};

/// The `sessions` columns search needs: who owns the session and where it came
/// from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SessionRow {
    /// The owning agent, or `NULL` in a partial row.
    pub agent_id: Option<String>,
    /// The session source, e.g. `"cli"`; becomes each hit's `source`.
    pub origin: Option<String>,
}

/// One `session_messages` row before its content is parsed.
#[derive(Debug, Clone)]
pub(crate) struct StoredMessage {
    pub message_id: String,
    pub seq: i64,
    pub role: String,
    pub content_json: String,
    pub created_at: i64,
}

/// Run a query selecting `message_id, seq, role, content_json, created_at` and
/// map every row into a [`StoredMessage`].
pub(crate) fn collect_messages(
    conn: &Connection,
    sql: &str,
    params: impl rusqlite::Params,
) -> Result<Vec<StoredMessage>, DomainError> {
    let mut stmt = conn.prepare(sql).map_err(internal)?;
    let rows = stmt
        .query_map(params, |row| {
            Ok(StoredMessage {
                message_id: row.get(0)?,
                seq: row.get(1)?,
                role: row.get(2)?,
                content_json: row.get(3)?,
                created_at: row.get(4)?,
            })
        })
        .map_err(internal)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(internal)?);
    }
    Ok(out)
}

/// One stored message decoded for a hit.
#[derive(Debug, Clone)]
pub(crate) struct DecodedMessage {
    pub message_id: MessageId,
    pub seq: u64,
    pub role: MessageRole,
    pub text: String,
    pub created_at: i64,
}

/// An internal-consistency failure: a row the projection cannot decode.
pub(crate) fn internal(error: impl std::fmt::Display) -> DomainError {
    DomainError::new(ErrorCode::InternalError, error.to_string())
}

/// A session the caller may not read. Cross-agent access is indistinguishable
/// from a missing session.
pub(crate) fn not_found(field: &'static str) -> DomainError {
    DomainError::new(ErrorCode::NotFound_, "session not found")
        .with_details(json!({ "field": field }))
}

/// A scroll anchor that is absent from the requested session.
pub(crate) fn missing_anchor() -> DomainError {
    DomainError::new(ErrorCode::NotFound_, "anchor message not found")
        .with_details(json!({ "field": "around" }))
}

/// The index is rebuilding; the caller retries the same query later.
pub(crate) fn index_rebuilding() -> DomainError {
    DomainError::new(
        ErrorCode::IndexRebuilding,
        "index is rebuilding; retry the same query",
    )
}

/// One session's row, or `None` when it has no row.
pub(crate) fn session_row(
    conn: &Connection,
    session: SessionId,
) -> Result<Option<SessionRow>, DomainError> {
    conn.query_row(
        "SELECT agent_id, origin FROM sessions WHERE id = ?1",
        params![session.to_string()],
        |row| {
            Ok(SessionRow {
                agent_id: row.get(0)?,
                origin: row.get(1)?,
            })
        },
    )
    .optional()
    .map_err(internal)
}

/// The session row, or `NotFound_` when the session is missing or belongs to
/// another agent.
pub(crate) fn visible_session(
    conn: &Connection,
    session: SessionId,
    agent: &str,
) -> Result<SessionRow, DomainError> {
    let Some(row) = session_row(conn, session)? else {
        return Err(not_found("session_id"));
    };
    if row.agent_id.as_deref() != Some(agent) {
        return Err(not_found("session_id"));
    }
    Ok(row)
}

/// The highest `seq` the index covers for `session`, or `None` when the index
/// holds no event for it.
pub(crate) fn watermark(conn: &Connection, session: SessionId) -> Result<Option<u64>, DomainError> {
    let raw: Option<i64> = conn
        .query_row(
            "SELECT MAX(seq) FROM events_index WHERE session_id = ?1",
            params![session.to_string()],
            |row| row.get(0),
        )
        .map_err(internal)?;
    match raw {
        None => Ok(None),
        Some(seq) => u64::try_from(seq)
            .map(Some)
            .map_err(|_| internal("negative seq in events_index")),
    }
}

/// The searchable text of one stored `content_json`, the same projection the
/// FTS row stores.
pub(crate) fn parse_content_text(content_json: &str) -> Result<String, DomainError> {
    let content: Vec<ContentBlock> = serde_json::from_str(content_json).map_err(internal)?;
    Ok(crate::index::text::content_text(&content))
}

/// Decode one stored row into the shape a hit needs.
pub(crate) fn decode_message(row: StoredMessage) -> Result<DecodedMessage, DomainError> {
    let seq = u64::try_from(row.seq).map_err(|_| internal("negative seq in session_messages"))?;
    Ok(DecodedMessage {
        message_id: MessageId::parse(&row.message_id).map_err(internal)?,
        seq,
        role: parse_role(&row.role)?,
        text: parse_content_text(&row.content_json)?,
        created_at: row.created_at,
    })
}

/// Map a stored role wire name back onto [`MessageRole`].
pub(crate) fn parse_role(role: &str) -> Result<MessageRole, DomainError> {
    MessageRole::from_wire(role).ok_or_else(|| internal(format!("unknown message role: {role}")))
}

/// Assemble one hit from a decoded message and its surface.
pub(crate) fn hit(
    decoded: DecodedMessage,
    session_id: SessionId,
    source: String,
    score: f32,
    surface: HitSurface,
    shadow_reason: Option<ShadowReason>,
) -> SearchHit {
    let (snippet, truncated) = fit_snippet(decoded.text);
    SearchHit {
        message_id: decoded.message_id,
        session_id,
        role: decoded.role,
        snippet,
        created_at: Timestamp::from_millis(decoded.created_at),
        source,
        score,
        seq: decoded.seq,
        surface,
        shadow_reason,
        truncated,
    }
}

/// Cut `text` to at most `MAX_SNIPPET_BYTES` on a UTF-8 boundary.
///
/// Returns the snippet and whether it was cut.
pub(crate) fn fit_snippet(text: String) -> (String, bool) {
    if text.len() <= rsia_protocol::MAX_SNIPPET_BYTES {
        return (text, false);
    }
    let mut end = rsia_protocol::MAX_SNIPPET_BYTES;
    while end > 0 && !text.is_char_boundary(end) {
        end -= 1;
    }
    let mut snippet = text;
    snippet.truncate(end);
    (snippet, true)
}

#[cfg(test)]
mod tests {
    use super::fit_snippet;

    #[test]
    fn a_snippet_at_or_below_the_cap_is_untouched() {
        let (snippet, truncated) = fit_snippet("short".into());
        assert_eq!(snippet, "short");
        assert!(!truncated);
    }

    #[test]
    fn a_multibyte_character_straddling_the_cap_backs_up_to_its_start() {
        let text = format!("{}é tail", "a ".repeat(16_383) + "a");
        let (snippet, truncated) = fit_snippet(text);
        assert!(truncated);
        assert_eq!(snippet.len(), 32_767);
    }
}
