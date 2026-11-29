//! Pagination bounds and the opaque cursor format (spec 26 §3.2 rule 12).
//!
//! A cursor is `"<prefix>|<payload>"`. The prefix binds the cursor to the call
//! that produced it (list kind, and for sessions the `include_archived` flag),
//! so a cursor from another query is rejected instead of silently returning a
//! different page.

use rsia_protocol::Cursor;

use super::RegistryError;

/// The largest page size a caller may ask for.
pub const MAX_LIMIT: u16 = 200;

/// Validate `limit`; out of range is an error, never a silent clamp.
pub fn page_bounds(limit: u16) -> Result<usize, RegistryError> {
    if (1..=MAX_LIMIT).contains(&limit) {
        Ok(usize::from(limit))
    } else {
        Err(RegistryError::InvalidParams {
            field: "limit",
            detail: format!("limit must be 1..={MAX_LIMIT}, got {limit}"),
        })
    }
}

/// Build a cursor for `prefix` around `payload`.
pub fn encode_cursor(prefix: &str, payload: &str) -> Cursor {
    Cursor::new(format!("{prefix}|{payload}"))
}

/// Check a cursor belongs to `expected_prefix` and return its payload.
pub fn decode_cursor(cursor: &Cursor, expected_prefix: &str) -> Result<String, RegistryError> {
    let token = cursor.as_str();
    match token.split_once('|') {
        Some((prefix, payload)) if prefix == expected_prefix => Ok(payload.to_string()),
        _ => Err(RegistryError::CursorInvalid {
            detail: format!("cursor does not belong to {expected_prefix}"),
        }),
    }
}

/// Split a `<key>|<id>` cursor payload.
pub(crate) fn split_key_id(payload: String) -> Result<(String, String), RegistryError> {
    payload
        .rsplit_once('|')
        .map(|(key, id)| (key.to_string(), id.to_string()))
        .ok_or_else(|| RegistryError::CursorInvalid {
            detail: "cursor payload is not <key>|<id>".into(),
        })
}
