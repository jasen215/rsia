//! Reading a session's header and its last `turn.end` from the JSONL log.

use rsia_core::StorageError;
use rsia_protocol::{SessionEvent, SessionHeader, SessionId, Timestamp};

use crate::JsonlEventStore;

/// The first known event, when it is a `Header`.
///
/// An empty log, or a first event of another kind, returns `None`; the caller
/// reports `invalid_headers`. A torn first line is a read error, because the
/// header cannot be recovered from it (spec 27.2 §5).
pub(crate) fn read_header(
    store: &JsonlEventStore,
    id: SessionId,
) -> Result<Option<SessionHeader>, StorageError> {
    let page = store.replay_page(id, 1, 1)?;
    let Some(entry) = page.entries.into_iter().next() else {
        if let Some(path) = page.torn_path {
            return Err(StorageError::TornTail { path });
        }
        return Ok(None);
    };
    match entry.event.event {
        SessionEvent::Header(header) => Ok(Some(header)),
        _ => Ok(None),
    }
}

/// The `(seq, created_at)` of the last `turn.end`, or `(0, header_created_at)`.
///
/// One pass over the log, so a large session costs one read rather than one
/// re-scan per page. A torn tail after recovery is a read error.
pub(super) fn scan_last_turn_end(
    store: &JsonlEventStore,
    id: SessionId,
    header_created_at: Timestamp,
) -> Result<(u64, Timestamp), StorageError> {
    let mut last = None;
    store.replay_each(id, |event| {
        if matches!(event.event, SessionEvent::TurnEnd { .. }) {
            last = Some((event.seq, event.created_at));
        }
    })?;
    Ok(last.unwrap_or((0, header_created_at)))
}
