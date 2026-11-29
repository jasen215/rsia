//! Close the turns a previous process left open (spec 38 §3, AC-5).
//!
//! A turn is open when its `turn.start` has no later `turn.end` with the same
//! id. Startup recovery appends exactly one failed `turn.end` to each open
//! turn, stamped with the context the `turn.start` carried, and updates the
//! `sessions` row from it. It never deletes a user message or a context row,
//! and a second run sees the appended `turn.end` and does nothing.

use rsia_core::StorageError;
use rsia_core::turn::Clock;
use rsia_protocol::{
    ErrorCode, Event, EventId, MessageId, MessageRole, SessionEvent, SessionId, Timestamp,
    TurnContextId, TurnEndReason, TurnId,
};
use rsia_storage::{JsonlEventStore, SqliteIndex};

use crate::log::DaemonLog;

use super::read_pages;

/// How many times one `turn.end` append is retried against a moving tail.
const APPEND_ATTEMPTS: usize = 3;

/// A turn that recovery closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveredTurn {
    /// The session whose log received the `turn.end`.
    pub session_id: SessionId,
    /// The turn the appended event closes.
    pub turn_id: TurnId,
    /// The sequence the appended `turn.end` took.
    pub seq: u64,
}

/// One `turn.start` recovery has not seen closed.
struct OpenTurn {
    turn_id: TurnId,
    turn_context_id: Option<TurnContextId>,
    /// The last assistant message written inside the turn, if any.
    output_message_id: Option<MessageId>,
}

/// Append a failed `turn.end` to every turn still open on disk.
///
/// Sessions are visited in a fixed order so two runs over the same tree append
/// in the same order. Each appended event is reported durable by the store
/// before the `sessions` row is updated; a row update that fails or finds no
/// row is logged and left for the next session-row import, never rolled back.
///
/// # Errors
///
/// Returns [`StorageError`] when a session list, a log read, or a `turn.end`
/// append fails. A failure stops the walk so startup reports the step instead
/// of serving with a partially closed set of logs; the next startup sees the
/// turns already closed and appends only the rest.
pub fn recover_running_turns(
    events: &JsonlEventStore,
    index: &SqliteIndex,
    clock: &dyn Clock,
    log: &DaemonLog,
) -> Result<Vec<RecoveredTurn>, StorageError> {
    let mut sessions = events.sessions_on_disk()?;
    sessions.sort_unstable();
    let mut recovered = Vec::new();
    for session in sessions {
        recovered.extend(recover_session(events, index, clock, log, session)?);
    }
    Ok(recovered)
}

/// Close the open turns of one session and report them in log order.
fn recover_session(
    events: &JsonlEventStore,
    index: &SqliteIndex,
    clock: &dyn Clock,
    log: &DaemonLog,
    session: SessionId,
) -> Result<Vec<RecoveredTurn>, StorageError> {
    let mut open: Vec<OpenTurn> = Vec::new();
    // The turn named by the last `context.built`, used to attribute assistant
    // messages when more than one turn is open.
    let mut anchor: Option<TurnId> = None;
    let mut last_seq = 0;
    read_pages(events, session, |page| {
        for event in page {
            last_seq = last_seq.max(event.seq);
            match &event.event {
                SessionEvent::TurnStart { turn_id, .. } => open.push(OpenTurn {
                    turn_id: *turn_id,
                    turn_context_id: event.turn_context_id,
                    output_message_id: None,
                }),
                SessionEvent::TurnEnd { turn_id, .. } => {
                    open.retain(|turn| turn.turn_id != *turn_id);
                    if anchor == Some(*turn_id) {
                        anchor = None;
                    }
                }
                SessionEvent::ContextBuilt { turn_id, .. } => {
                    if open.iter().any(|turn| turn.turn_id == *turn_id) {
                        anchor = Some(*turn_id);
                    }
                }
                // An assistant message belongs to the turn named by the last
                // `context.built` when that turn is still open. A log without
                // a matching `context.built` falls back to the most recently
                // opened turn, which is where a sequential writer put it.
                // Either way the last assistant message wins.
                SessionEvent::Message(message) if message.role == MessageRole::Assistant => {
                    let position =
                        anchor.and_then(|id| open.iter().position(|turn| turn.turn_id == id));
                    let target = match position {
                        Some(position) => open.get_mut(position),
                        None => open.last_mut(),
                    };
                    if let Some(turn) = target {
                        turn.output_message_id = Some(message.id);
                    }
                }
                _ => {}
            }
        }
    })?;

    let mut recovered = Vec::with_capacity(open.len());
    for turn in open {
        last_seq = last_seq.saturating_add(1);
        let created_at = clock.now();
        let seq = append_turn_end(events, session, &turn, last_seq, created_at)?;
        last_seq = seq;
        let _ = super::record_session_row(index, log, session, turn.turn_id, seq, created_at);
        recovered.push(RecoveredTurn {
            session_id: session,
            turn_id: turn.turn_id,
            seq,
        });
    }
    Ok(recovered)
}

/// Append one recovery `turn.end`, following the store's true tail.
///
/// `read_pages` returns known events only, while the store counts unknown
/// variants from a newer writer when it derives the next `seq`. A log whose
/// tail is such a variant therefore gaps on the first attempt; the store's
/// `last_seq` names the real tail, so recovery retries there. The retry is
/// bounded so a tail that keeps moving still fails the step instead of looping.
fn append_turn_end(
    events: &JsonlEventStore,
    session: SessionId,
    turn: &OpenTurn,
    start_seq: u64,
    created_at: Timestamp,
) -> Result<u64, StorageError> {
    let id = EventId::new();
    let mut seq = start_seq;
    for attempt in 0..APPEND_ATTEMPTS {
        let result = events.append(Event {
            id,
            session_id: session,
            seq,
            event: SessionEvent::TurnEnd {
                turn_id: turn.turn_id,
                reason: TurnEndReason::Failed,
                output_message_id: turn.output_message_id,
                finish_reason: None,
                usage: None,
                error_code: Some(ErrorCode::InternalError),
                abort_cause: None,
            },
            causation_id: None,
            correlation_id: None,
            turn_context_id: turn.turn_context_id,
            created_at,
        });
        match result {
            Ok(accepted) => return Ok(accepted),
            Err(StorageError::EventLogGap { last_seq, .. }) if attempt + 1 < APPEND_ATTEMPTS => {
                seq = last_seq.saturating_add(1);
            }
            Err(error) => return Err(error),
        }
    }
    unreachable!("the last append attempt always returns")
}
