//! The durable event-append adapter (spec 44.2 §3.3).

use std::sync::Mutex;

use rsia_core::StorageError;
use rsia_protocol::{SessionEvent, SessionId, TurnContextId};
use rsia_runtime::{AppendedEvent, TurnEventSink};

use crate::session_events::SessionEventWriter;
use crate::sync::lock;
use crate::turn::journal::TurnJournal;

/// Appends one turn's events through the process writer and one journal.
pub struct DaemonEventSink<'a> {
    writer: &'a SessionEventWriter,
    journal: Mutex<Option<TurnJournal<'a>>>,
}

impl<'a> DaemonEventSink<'a> {
    /// A sink that binds its journal on [`TurnEventSink::start`].
    #[must_use]
    pub fn new(writer: &'a SessionEventWriter) -> Self {
        Self {
            writer,
            journal: Mutex::new(None),
        }
    }
}

impl TurnEventSink for DaemonEventSink<'_> {
    fn start(&self, session_id: SessionId, turn_context_id: TurnContextId, next_seq: u64) {
        *lock(&self.journal) = Some(TurnJournal::resume_after(
            self.writer,
            session_id,
            Some(turn_context_id),
            next_seq,
        ));
    }

    fn resync(&self, next_seq: u64) {
        if let Some(journal) = lock(&self.journal).as_mut() {
            journal.resync(next_seq);
        }
    }

    fn append(&self, event: SessionEvent) -> Result<AppendedEvent, StorageError> {
        let mut guard = lock(&self.journal);
        // The engine calls `start` after reading the tail and before its first
        // append; a missing journal means that contract was violated.
        let journal = guard.as_mut().expect("event sink append follows start");
        let appended = journal.append(event)?;
        Ok(AppendedEvent {
            seq: appended.seq,
            created_at: appended.created_at,
            event_id: appended.event_id,
        })
    }
}
