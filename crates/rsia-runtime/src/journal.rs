//! One turn's handle on the durable event sink.

use crate::{AppendedEvent, TurnEventSink};
use rsia_core::StorageError;
use rsia_protocol::{SessionEvent, SessionId, TurnContextId};

/// Appends one turn's events and tracks the last durable sequence.
pub struct Journal<'a> {
    sink: &'a dyn TurnEventSink,
    last_seq: u64,
}

impl<'a> Journal<'a> {
    /// Bind the sink to this turn and resume after `next_seq`.
    #[must_use]
    pub fn resume_after(
        sink: &'a dyn TurnEventSink,
        session_id: SessionId,
        turn_context_id: TurnContextId,
        next_seq: u64,
    ) -> Self {
        sink.start(session_id, turn_context_id, next_seq);
        Self {
            sink,
            last_seq: next_seq.saturating_sub(1),
        }
    }

    /// The last durable sequence this journal observed.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.last_seq
    }

    /// Continue after a tail re-read by another component.
    pub fn resync(&mut self, next_seq: u64) {
        self.last_seq = next_seq.saturating_sub(1);
    }

    /// Append one event.
    ///
    /// # Errors
    ///
    /// Returns the sink error; nothing was committed.
    pub fn append(&mut self, event: SessionEvent) -> Result<AppendedEvent, StorageError> {
        let appended = self.sink.append(event)?;
        self.last_seq = appended.seq;
        Ok(appended)
    }
}
