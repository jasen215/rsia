//! The process-wide entry point for appending to a session log (spec 38 §3).
//!
//! One [`SessionEventWriter`] is shared by every turn, the `turn.start` handler,
//! and the compaction service, so a session log has exactly one writer in a
//! process and the `seq` it mints is contiguous even when callers append from
//! several threads.
//!
//! The cache maps a session to the next free `seq`. The map mutex is only held
//! long enough to clone the per-session slot out; every store call happens under
//! that slot's own mutex, so two sessions never wait on each other's fsync.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use rsia_core::turn::Clock;
use rsia_core::{EventStore, StorageError};
use rsia_protocol::{Event, EventId, SessionEvent, SessionId, TurnContextId};

use crate::announce::EventAnnouncer;
use crate::sync::lock;
use crate::turn::{AppendedEvent, read_pages};

/// The next free `seq` of one session, or `None` before it was established.
type Tail = Arc<Mutex<Option<u64>>>;

/// The one append path every durable session event passes through.
pub struct SessionEventWriter {
    events: Arc<dyn EventStore>,
    clock: Arc<dyn Clock>,
    announcer: Option<Arc<dyn EventAnnouncer>>,
    tails: Mutex<BTreeMap<SessionId, Tail>>,
}

impl SessionEventWriter {
    /// A writer over `events`, stamping every append with `clock`.
    #[must_use]
    pub fn new(events: Arc<dyn EventStore>, clock: Arc<dyn Clock>) -> Self {
        Self::with_announcer(events, clock, None)
    }

    /// A writer that announces every committed event to `announcer`.
    ///
    /// The announcement happens while the session's append lock is still held,
    /// so notifications leave in `seq` order. The announcer must not block.
    #[must_use]
    pub fn with_announcer(
        events: Arc<dyn EventStore>,
        clock: Arc<dyn Clock>,
        announcer: Option<Arc<dyn EventAnnouncer>>,
    ) -> Self {
        Self {
            events,
            clock,
            announcer,
            tails: Mutex::new(BTreeMap::new()),
        }
    }

    /// The per-session slot, cloned out before its own lock is taken.
    ///
    /// The map mutex is released at the end of this call, so no store call is
    /// ever made while it is held.
    fn slot(&self, session: SessionId) -> Tail {
        let mut tails = lock(&self.tails);
        Arc::clone(tails.entry(session).or_default())
    }

    /// Append one event to `session`'s log and return the stamp it received.
    ///
    /// The per-session mutex covers the whole call: the tail read on a cache
    /// miss, the sequence mint, and the store append. The counter advances only
    /// after the store accepted the event, so a failed append reuses the same
    /// `seq`.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the tail cannot be read or the event
    /// cannot be written; nothing was committed.
    pub fn append(
        &self,
        session: SessionId,
        turn_context_id: Option<TurnContextId>,
        event: SessionEvent,
    ) -> Result<AppendedEvent, StorageError> {
        let tail = self.slot(session);
        let mut next = lock(&tail);
        let seq = match *next {
            Some(cached) => cached,
            None => {
                let loaded = self.read_tail(session)?;
                *next = Some(loaded);
                loaded
            }
        };

        let created_at = self.clock.now();
        let event_id = EventId::new();
        let event = Event {
            id: event_id,
            session_id: session,
            seq,
            event,
            causation_id: None,
            correlation_id: None,
            turn_context_id,
            created_at,
        };
        self.events.append(event.clone())?;
        *next = Some(seq.saturating_add(1));
        if let Some(announcer) = &self.announcer {
            announcer.announce(&event);
        }
        Ok(AppendedEvent {
            seq,
            created_at,
            event_id,
        })
    }

    /// Record `next_seq` as the session's tail, never moving it backwards.
    ///
    /// A reader that re-read the log after this writer cached a tail may see a
    /// stale value; taking the maximum keeps a later append from reusing a
    /// taken `seq`.
    pub fn observe_tail(&self, session: SessionId, next_seq: u64) {
        let tail = self.slot(session);
        let mut cached = lock(&tail);
        *cached = Some(cached.map_or(next_seq, |existing| existing.max(next_seq)));
    }

    /// The sequence of the last event this writer wrote or observed, or zero.
    ///
    /// This is a cached observation, so it neither reads the log nor inserts a
    /// cache slot for a session this process never touched.
    #[must_use]
    pub fn last_seq(&self, session: SessionId) -> u64 {
        let tail = lock(&self.tails).get(&session).cloned();
        let Some(tail) = tail else {
            return 0;
        };
        let cached = *lock(&tail);
        cached.map_or(0, |next_seq| next_seq.saturating_sub(1))
    }

    /// Locate the session's log tail and return the next free `seq`.
    ///
    /// The read follows the shared paged-log rule, so the only stop condition is
    /// an empty page. The result also updates the cache, but never moves it
    /// backwards.
    ///
    /// The value is a tail observation, not a reservation: a concurrent append
    /// may claim a higher sequence before this returns, and every append re-reads
    /// the cache under the per-session lock.
    ///
    /// # Errors
    ///
    /// Returns the store's error when a page cannot be read.
    pub fn load_tail(&self, session: SessionId) -> Result<u64, StorageError> {
        // Every append and every `observe_tail` updates this slot, and the
        // writer is the process's only writer, so a cached value is at least
        // as new as a fresh scan. Scan only a cold slot.
        let tail = self.slot(session);
        if let Some(next_seq) = *lock(&tail) {
            return Ok(next_seq);
        }
        let loaded = self.read_tail(session)?;
        let mut cached = lock(&tail);
        let next_seq = cached.map_or(loaded, |existing| existing.max(loaded));
        *cached = Some(next_seq);
        Ok(next_seq)
    }

    /// The next free `seq` according to the store alone.
    fn read_tail(&self, session: SessionId) -> Result<u64, StorageError> {
        let mut next_seq = 1;
        read_pages(self.events.as_ref(), session, |page| {
            if let Some(last) = page.last() {
                next_seq = last.seq.saturating_add(1);
            }
        })?;
        Ok(next_seq)
    }
}
