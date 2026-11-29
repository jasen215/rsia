//! The append side of one turn's session log (spec 38 §3).
//!
//! A turn writes its events through one [`TurnJournal`]. The journal owns the
//! session and the frozen `turn_context_id`; the process-wide
//! [`SessionEventWriter`] owns the next `seq` and the clock, so every call site
//! appends without deciding any of them and two events of the same turn cannot
//! disagree about their context or their ordering.

use rsia_core::StorageError;
use rsia_protocol::{SessionEvent, SessionId, TurnContextId};
pub use rsia_runtime::AppendedEvent;

use crate::session_events::SessionEventWriter;

/// One turn's handle on a session's event log.
pub struct TurnJournal<'a> {
    writer: &'a SessionEventWriter,
    session_id: SessionId,
    turn_context_id: Option<TurnContextId>,
}

impl<'a> TurnJournal<'a> {
    /// Locate the log tail of `session_id` and continue after it.
    ///
    /// The read goes through the writer's shared paged-tail helper, so a long
    /// session never asks storage for an unbounded result and every reader stops
    /// on the same condition.
    ///
    /// # Errors
    ///
    /// Returns the store's error when a page cannot be read.
    pub fn load_after(
        writer: &'a SessionEventWriter,
        session_id: SessionId,
        turn_context_id: Option<TurnContextId>,
    ) -> Result<Self, StorageError> {
        let next_seq = writer.load_tail(session_id)?;
        Ok(Self::resume_after(
            writer,
            session_id,
            turn_context_id,
            next_seq,
        ))
    }

    /// Continue a log the caller has already read up to `next_seq`.
    ///
    /// Use this when the caller's own read established the tail, so the same
    /// log is not scanned twice before a model call.
    #[must_use]
    pub fn resume_after(
        writer: &'a SessionEventWriter,
        session_id: SessionId,
        turn_context_id: Option<TurnContextId>,
        next_seq: u64,
    ) -> Self {
        writer.observe_tail(session_id, next_seq);
        Self {
            writer,
            session_id,
            turn_context_id,
        }
    }

    /// The tail this session's writer has cached. A warning names it without
    /// appending anything.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.writer.last_seq(self.session_id)
    }

    /// Continue from a tail another reader re-read after this journal was
    /// opened.
    ///
    /// A compaction re-reads the log before committing; an intervening append
    /// moves the tail past the journal's cached counter, so the writer must
    /// continue after the fresh event instead of reusing a taken `seq`.
    pub(crate) fn resync(&mut self, next_seq: u64) {
        self.writer.observe_tail(self.session_id, next_seq);
    }

    /// Append one event, stamping its identity, sequence, and context.
    ///
    /// The journal advances its own counter only after the store accepted the
    /// event, so a failed append leaves the next `seq` unchanged.
    ///
    /// # Errors
    ///
    /// Returns the store's error; nothing was committed.
    pub fn append(&mut self, event: SessionEvent) -> Result<AppendedEvent, StorageError> {
        self.writer
            .append(self.session_id, self.turn_context_id, event)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_core::EventStore;
    use rsia_core::turn::Clock;
    use rsia_protocol::{Event, SessionId, Timestamp};

    use super::*;

    struct EmptyStore;

    impl EventStore for EmptyStore {
        fn append(&self, event: Event) -> Result<u64, StorageError> {
            Ok(event.seq)
        }

        fn read_from(
            &self,
            _session: SessionId,
            _seq: u64,
            _limit: usize,
        ) -> Result<Vec<Event>, StorageError> {
            Ok(Vec::new())
        }
    }

    struct FixedClock;

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(1)
        }
    }

    #[test]
    fn resync_only_advances_the_writer_counter() {
        let writer = SessionEventWriter::new(Arc::new(EmptyStore), Arc::new(FixedClock));
        let mut journal = TurnJournal::resume_after(&writer, SessionId::new(), None, 5);

        // A stale re-read must never move the counter backwards, because the
        // next append would then reuse a taken seq.
        journal.resync(2);
        assert_eq!(journal.last_seq(), 4);
        journal.resync(7);
        assert_eq!(journal.last_seq(), 6);
    }
}
