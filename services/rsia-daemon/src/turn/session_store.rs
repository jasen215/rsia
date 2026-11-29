//! The session-log read and `sessions` row adapter (spec 44.2 §3.3).

use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, SessionId, Timestamp, TurnId};
use rsia_runtime::TurnSessionStore;
use rsia_storage::SqliteIndex;

use crate::log::DaemonLog;

/// Reads one session's log and records its committed `turn.end`.
pub struct DaemonSessionStore<'a> {
    events: &'a dyn EventStore,
    index: &'a SqliteIndex,
    log: &'a DaemonLog,
}

impl<'a> DaemonSessionStore<'a> {
    /// Bind the adapter to the process stores.
    #[must_use]
    pub fn new(events: &'a dyn EventStore, index: &'a SqliteIndex, log: &'a DaemonLog) -> Self {
        Self { events, index, log }
    }
}

impl TurnSessionStore for DaemonSessionStore<'_> {
    fn read_from(
        &self,
        session: SessionId,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError> {
        self.events.read_from(session, from, limit)
    }

    fn record_turn_end(
        &self,
        session: SessionId,
        turn: TurnId,
        seq: u64,
        created_at: Timestamp,
    ) -> Result<(), StorageError> {
        let _ = super::record_session_row(self.index, self.log, session, turn, seq, created_at);
        Ok(())
    }
}
