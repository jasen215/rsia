//! `Discovery`: full-text search across one agent's messages, with hits from
//! subagent and cron sessions demoted behind interactive ones.
//!
//! The query is treated as a bag of literal terms rather than FTS5 syntax: each
//! whitespace-separated word that contains an alphanumeric character becomes a
//! quoted phrase, joined with implicit AND. A caller's `-`, `*`, or `()` is
//! therefore data, not an operator, and a query with no searchable word is a
//! validation failure. The raw BM25 score is reported unchanged; source
//! demotion lives only in the ordering.

use std::collections::HashMap;
use std::collections::hash_map::Entry;

use rusqlite::{Connection, params};

use rsia_protocol::{DomainError, MessageId, SearchPage, SearchRequest, SessionId};

use super::SqliteSessionSearch;
use super::classify::{self, ShadowInfo};
use super::query::{DecodedMessage, hit, internal, parse_role};

/// Build the FTS5 match expression for `query`.
///
/// Words without any alphanumeric character are dropped, each remaining word is
/// wrapped in double quotes with its own `"` doubled, and the phrases are joined
/// with spaces (implicit AND). A query with no searchable word is `Validation_`.
pub(crate) fn match_expression(query: &str) -> Result<String, DomainError> {
    let mut phrases: Vec<String> = Vec::new();
    for word in query.split_whitespace() {
        if !word.chars().any(char::is_alphanumeric) {
            continue;
        }
        let escaped = word.replace('"', "\"\"");
        phrases.push(format!("\"{escaped}\""));
    }
    if phrases.is_empty() {
        return Err(DomainError::validation(
            "query",
            "search query has no searchable terms",
        ));
    }
    Ok(phrases.join(" "))
}

/// The `FROM`/`WHERE` both the count and the page query share.
const FROM: &str = "FROM message_fts \
     JOIN session_messages sm ON sm.rowid = message_fts.rowid \
     JOIN sessions s ON s.id = sm.session_id \
     WHERE message_fts MATCH ?1 \
       AND s.agent_id = ?2 \
       AND (?3 = 1 OR COALESCE(s.status, 'active') != 'archived')";

/// One page row, decoded from SQLite but not yet given its surface.
struct Row {
    message_id: String,
    session_id: String,
    role: String,
    snippet: String,
    created_at: i64,
    source: String,
    score: f64,
    seq: i64,
}

/// Run one Discovery query.
pub(crate) fn run(
    search: &SqliteSessionSearch,
    request: &SearchRequest,
    query: &str,
    include_archived: bool,
) -> Result<SearchPage, DomainError> {
    let expression = match_expression(query)?;
    let agent = request.agent_id.as_str();
    let include_archived = i64::from(include_archived);
    let limit = i64::from(request.limit);
    let offset = i64::from(request.offset);

    let (total, rows) = search.index.with_connection(|conn| {
        let total = count(conn, &expression, agent, include_archived)?;
        let rows = page(conn, &expression, agent, include_archived, limit, offset)?;
        Ok::<_, DomainError>((total, rows))
    })?;

    let mut shadow: HashMap<SessionId, ShadowInfo> = HashMap::new();
    let mut hits = Vec::with_capacity(rows.len());
    for row in rows {
        let session_id = SessionId::parse(&row.session_id).map_err(internal)?;
        let message_id = MessageId::parse(&row.message_id).map_err(internal)?;
        let seq =
            u64::try_from(row.seq).map_err(|_| internal("negative seq in session_messages"))?;
        let info = match shadow.entry(session_id) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(classify::load(&search.store, session_id)?),
        };
        let (surface, shadow_reason) = info.classify(seq);
        let decoded = DecodedMessage {
            message_id,
            seq,
            role: parse_role(&row.role)?,
            text: row.snippet,
            created_at: row.created_at,
        };
        hits.push(hit(
            decoded,
            session_id,
            row.source,
            row.score as f32,
            surface,
            shadow_reason,
        ));
    }

    let returned = u64::from(request.offset).saturating_add(u64::from(request.limit));
    let next_offset = match u32::try_from(returned) {
        Ok(next) if u64::from(next) < total => Some(next),
        _ => None,
    };
    Ok(SearchPage {
        hits,
        next_offset,
        indexed_through_seq: None,
        total,
    })
}

fn count(
    conn: &Connection,
    expression: &str,
    agent: &str,
    include_archived: i64,
) -> Result<u64, DomainError> {
    let total: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) {FROM}"),
            params![expression, agent, include_archived],
            |row| row.get(0),
        )
        .map_err(internal)?;
    u64::try_from(total).map_err(|_| internal("negative discovery count"))
}

fn page(
    conn: &Connection,
    expression: &str,
    agent: &str,
    include_archived: i64,
    limit: i64,
    offset: i64,
) -> Result<Vec<Row>, DomainError> {
    let sql = format!(
        "SELECT sm.message_id, sm.session_id, sm.role, \
                snippet(message_fts, 2, '', '', '…', 16), \
                sm.created_at, COALESCE(s.origin, ''), bm25(message_fts), sm.seq \
         {FROM} \
         ORDER BY CASE WHEN s.origin IN ('subagent', 'cron') THEN 1 ELSE 0 END ASC, \
                  bm25(message_fts) ASC, \
                  sm.created_at ASC, sm.seq ASC, sm.message_id ASC \
         LIMIT ?4 OFFSET ?5"
    );
    let mut stmt = conn.prepare(&sql).map_err(internal)?;
    let rows = stmt
        .query_map(
            params![expression, agent, include_archived, limit, offset],
            |row| {
                Ok(Row {
                    message_id: row.get(0)?,
                    session_id: row.get(1)?,
                    role: row.get(2)?,
                    snippet: row.get(3)?,
                    created_at: row.get(4)?,
                    source: row.get(5)?,
                    score: row.get(6)?,
                    seq: row.get(7)?,
                })
            },
        )
        .map_err(internal)?;
    let mut out = Vec::new();
    for row in rows {
        out.push(row.map_err(internal)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::match_expression;
    use rsia_protocol::ErrorCode;

    #[test]
    fn a_plain_word_becomes_a_quoted_phrase() {
        assert_eq!(match_expression("needle").expect("match"), "\"needle\"");
    }

    #[test]
    fn operators_are_data_and_quotes_are_doubled() {
        assert_eq!(
            match_expression("-needle (hay)").expect("match"),
            "\"-needle\" \"(hay)\""
        );
        assert_eq!(
            match_expression("\"needle\"").expect("match"),
            "\"\"\"needle\"\"\""
        );
    }

    #[test]
    fn words_without_an_alphanumeric_character_are_dropped() {
        assert_eq!(
            match_expression("needle * hay").expect("match"),
            "\"needle\" \"hay\""
        );
    }

    #[test]
    fn an_empty_expression_is_validation() {
        for query in ["", "   ", "*", "-", "()"] {
            assert_eq!(
                match_expression(query).expect_err(query).code,
                ErrorCode::Validation_,
                "{query}"
            );
        }
    }
}
