//! Exact event sequence assertions.

use crate::support;

use rsia_protocol::{
    Event, EventId, EventKind, MessageId, SessionEvent, SessionId, Timestamp, TurnEndReason, TurnId,
};
use rsia_storage::JsonlEventStore;
use rsia_testkit::{TempDataDir, assert_event_sequence};

fn event(session: SessionId, seq: u64, kind: EventKind) -> Event {
    let event = match kind {
        EventKind::TurnStart => SessionEvent::TurnStart {
            turn_id: TurnId::new(),
            input_message_id: MessageId::new(),
        },
        EventKind::TurnEnd => SessionEvent::TurnEnd {
            turn_id: TurnId::new(),
            reason: TurnEndReason::Completed,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code: None,
            abort_cause: None,
        },
        EventKind::Reset => SessionEvent::Reset {
            reason: "test".to_string(),
        },
        other => panic!("test helper does not build {other:?}"),
    };
    Event::new(
        EventId::new(),
        session,
        seq,
        event,
        None,
        None,
        Timestamp::from_millis(0),
    )
    .expect("valid event")
}

fn store_with(kinds: &[EventKind]) -> (TempDataDir, JsonlEventStore, SessionId) {
    let data = TempDataDir::new("rsia-testkit-events-");
    let store = JsonlEventStore::open(data.root().join("sessions"));
    let session = SessionId::new();
    for (index, kind) in kinds.iter().enumerate() {
        let seq = u64::try_from(index).expect("small") + 1;
        store.append(event(session, seq, *kind)).expect("append");
    }
    (data, store, session)
}

#[test]
fn exact_sequence_passes() {
    let (_data, store, session) = store_with(&[EventKind::TurnStart, EventKind::TurnEnd]);
    assert_event_sequence!(&store, session, [EventKind::TurnStart, EventKind::TurnEnd]);
}

#[test]
fn extra_event_fails_with_index_and_seq() {
    let (_data, store, session) =
        store_with(&[EventKind::TurnStart, EventKind::TurnEnd, EventKind::Reset]);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_event_sequence!(&store, session, [EventKind::TurnStart, EventKind::TurnEnd]);
    }))
    .expect_err("extra event must fail");
    let text = support::panic_text(panic);
    assert!(text.contains("index 2"), "{text}");
    assert!(text.contains("seq 3"), "{text}");
}

#[test]
fn missing_event_fails_with_index() {
    let (_data, store, session) = store_with(&[EventKind::TurnStart]);
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        assert_event_sequence!(&store, session, [EventKind::TurnStart, EventKind::TurnEnd]);
    }))
    .expect_err("missing event must fail");
    assert!(support::panic_text(panic).contains("missing event at index 1"));
}
