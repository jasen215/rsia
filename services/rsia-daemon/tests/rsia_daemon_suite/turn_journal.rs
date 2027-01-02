#![allow(dead_code, unused_imports)]
//! The turn journal continues the session log and stamps every event it
//! appends (spec 38 §3).
//!
//! `load_after` finds the tail of a session log of any length, so a turn that
//! starts after thousands of events still appends the next `seq`. `append`
//! stamps one fresh identifier, one clock reading, and the turn's frozen
//! context, and advances its own counter only after the store accepted the
//! event.

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::turn::Clock;
use rsia_daemon::SessionEventWriter;
use rsia_daemon::turn::TurnJournal;
use rsia_protocol::{
    ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent, SessionId,
    SessionMessage, Timestamp, TurnContextId, TurnEndReason, TurnId,
};
use rsia_storage::JsonlEventStore;
use tempfile::TempDir;

const CLOCK_MILLIS: i64 = 1_760_000_000_000;

/// A clock frozen at one instant.
#[derive(Debug, Clone, Copy)]
struct FixedClock;

impl Clock for FixedClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(CLOCK_MILLIS)
    }
}

fn store(root: &TempDir) -> JsonlEventStore {
    JsonlEventStore::open(root.path().join("sessions"))
}

fn message_event(session: SessionId, seq: u64, message_id: MessageId) -> Event {
    let message = SessionMessage::new(
        message_id,
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "hello".into(),
        }],
        MessageSource {
            producer: "client".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(1),
    )
    .expect("valid message");
    Event {
        id: EventId::new(),
        session_id: session,
        seq,
        event: SessionEvent::Message(message),
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(1),
    }
}

fn turn_end(turn_id: TurnId) -> SessionEvent {
    SessionEvent::TurnEnd {
        turn_id,
        reason: TurnEndReason::Completed,
        output_message_id: None,
        finish_reason: None,
        usage: None,
        error_code: None,
        abort_cause: None,
    }
}

#[test]
fn appends_continue_the_log_and_stamp_one_turn_context() {
    let root = TempDir::new().expect("temp dir");
    let store: Arc<dyn EventStore> = Arc::new(store(&root));
    let session = SessionId::new();
    let context = TurnContextId::new();
    let message_id = MessageId::new();
    store
        .append(message_event(session, 1, message_id))
        .expect("seed message");

    let writer = SessionEventWriter::new(Arc::clone(&store), Arc::new(FixedClock));
    let mut journal = TurnJournal::load_after(&writer, session, Some(context)).expect("load");

    let first = journal
        .append(SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: message_id,
        })
        .expect("append turn.start");
    let second = journal
        .append(turn_end(TurnId::new()))
        .expect("append turn.end");

    assert_eq!(first.seq, 2);
    assert_eq!(second.seq, 3);
    assert!(first.event_id < second.event_id, "event ids increase");
    assert_eq!(first.created_at, Timestamp::from_millis(CLOCK_MILLIS));
    assert_eq!(second.created_at, Timestamp::from_millis(CLOCK_MILLIS));

    let events = store.read_from(session, 0, 10).expect("read");
    assert_eq!(events.len(), 3);
    for event in &events[1..] {
        assert_eq!(event.turn_context_id, Some(context));
        assert_eq!(event.created_at, Timestamp::from_millis(CLOCK_MILLIS));
    }
}

#[test]
fn loading_paginates_past_the_read_limit() {
    let root = TempDir::new().expect("temp dir");
    let store: Arc<dyn EventStore> = Arc::new(store(&root));
    let session = SessionId::new();
    // The fixture is one segment written in one pass: five thousand
    // `store.append` calls would fsync five thousand times to prove the same
    // pagination behavior.
    let session_dir = root.path().join("sessions").join(session.to_string());
    std::fs::create_dir_all(&session_dir).expect("session dir");
    let mut lines = String::new();
    for seq in 1..=5000 {
        let event = Event {
            id: EventId::new(),
            session_id: session,
            seq,
            event: turn_end(TurnId::new()),
            causation_id: None,
            correlation_id: None,
            turn_context_id: None,
            created_at: Timestamp::from_millis(seq as i64),
        };
        lines.push_str(&serde_json::to_string(&event).expect("serialize"));
        lines.push('\n');
    }
    std::fs::write(session_dir.join("events-000001.jsonl"), lines).expect("segment");

    let writer = SessionEventWriter::new(Arc::clone(&store), Arc::new(FixedClock));
    let mut journal = TurnJournal::load_after(&writer, session, None).expect("load");
    let appended = journal.append(turn_end(TurnId::new())).expect("append");

    assert_eq!(appended.seq, 5001);
    let tail = store.read_from(session, 5001, 1).expect("read tail");
    assert_eq!(tail.len(), 1);
    assert_eq!(tail[0].seq, 5001);
}
