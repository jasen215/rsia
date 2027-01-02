#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    Accept, AgentId, EventId, NotificationEnvelope, NotificationInbox, NotificationScope,
    SessionId, Timestamp,
};
use serde_json::json;

const GOLDEN: &str = include_str!("../contract/notifications/envelope.json");
const AGENT_GOLDEN: &str = include_str!("../contract/notifications/agent.json");
const DAEMON_GOLDEN: &str = include_str!("../contract/notifications/daemon.json");

fn session() -> SessionId {
    SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
}

fn event() -> EventId {
    EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()
}

fn envelope_at(seq: u64, event: EventId) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "turn.started",
        "1.0",
        event,
        session(),
        seq,
        Timestamp::from_millis(1_793_232_000_000),
        json!({"turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1D"}),
    )
}

fn envelope(seq: u64) -> NotificationEnvelope {
    envelope_at(seq, event())
}

// p15 AC-6 requires one golden per scope. p24 registers no agent-scoped
// notification, so this fixture pins the envelope shape only; the catalog
// validator rejects `agent.status` because it is not a registered method.
fn agent_envelope() -> NotificationEnvelope {
    NotificationEnvelope::agent(
        "agent.status",
        "1.0",
        EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").unwrap(),
        AgentId::parse("agent-a").unwrap(),
        Timestamp::from_millis(1_793_232_000_000),
        json!({"code": "slow", "message": "slow disk"}),
    )
}

fn daemon_envelope() -> NotificationEnvelope {
    NotificationEnvelope::daemon(
        "daemon.warning",
        "1.0",
        event(),
        Timestamp::from_millis(1_793_232_000_000),
        json!({"code": "slow", "message": "slow disk"}),
    )
}

#[test]
fn envelope_golden_is_byte_stable_and_round_trips() {
    let note = envelope(1).to_notification();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&note).unwrap()),
        GOLDEN
    );
    assert_eq!(
        NotificationEnvelope::from_notification(&note).unwrap(),
        envelope(1)
    );
}

#[test]
fn every_scope_has_a_byte_stable_golden() {
    let agent = agent_envelope().to_notification();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&agent).unwrap()),
        AGENT_GOLDEN
    );
    assert_eq!(
        NotificationEnvelope::from_notification(&agent).unwrap(),
        agent_envelope()
    );
    let daemon = daemon_envelope().to_notification();
    assert_eq!(
        format!("{}\n", serde_json::to_string(&daemon).unwrap()),
        DAEMON_GOLDEN
    );
    assert_eq!(
        NotificationEnvelope::from_notification(&daemon).unwrap(),
        daemon_envelope()
    );
}

#[test]
fn envelope_requires_a_positive_seq_and_the_metadata() {
    let mut note = envelope(1).to_notification();
    note.params["seq"] = json!(0);
    assert_eq!(
        NotificationEnvelope::from_notification(&note)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );
    let mut note = envelope(1).to_notification();
    note.params.as_object_mut().unwrap().remove("event_id");
    assert_eq!(
        NotificationEnvelope::from_notification(&note)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );
}

#[test]
fn scope_decides_which_metadata_is_required() {
    let mut note = envelope(1).to_notification();
    note.params.as_object_mut().unwrap().remove("scope");
    assert_eq!(
        NotificationEnvelope::from_notification(&note)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );

    let mut note = envelope(1).to_notification();
    note.params.as_object_mut().unwrap().remove("seq");
    assert_eq!(
        NotificationEnvelope::from_notification(&note)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );

    let mut daemon = daemon_envelope().to_notification();
    daemon.params["seq"] = json!(1);
    assert_eq!(
        NotificationEnvelope::from_notification(&daemon)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );

    let mut agent = agent_envelope().to_notification();
    agent.params.as_object_mut().unwrap().remove("agent_id");
    assert_eq!(
        NotificationEnvelope::from_notification(&agent)
            .unwrap_err()
            .code,
        rsia_protocol::ErrorCode::Validation_
    );
}

#[test]
fn duplicate_event_id_is_dropped() {
    let mut inbox = NotificationInbox::new();
    assert_eq!(inbox.accept(&envelope(1)), Accept::Accepted);
    assert_eq!(inbox.accept(&envelope(1)), Accept::Duplicate);
    assert_eq!(inbox.last_seq(session()), Some(1));
}

#[test]
fn duplicate_event_id_wins_over_seq() {
    let mut inbox = NotificationInbox::new();
    inbox.accept(&envelope(1));
    assert_eq!(inbox.accept(&envelope(9)), Accept::Duplicate);
    assert_eq!(inbox.last_seq(session()), Some(1));
}

#[test]
fn new_event_with_a_lower_seq_is_accepted_once_and_reported_out_of_order() {
    let later = EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1G").unwrap();
    let mut inbox = NotificationInbox::new();
    inbox.accept(&envelope(3));
    assert_eq!(inbox.accept(&envelope_at(2, later)), Accept::OutOfOrder);
    assert_eq!(inbox.accept(&envelope_at(2, later)), Accept::Duplicate);
    assert_eq!(inbox.last_seq(session()), Some(2));
}

#[test]
fn non_session_notifications_do_not_advance_last_seq() {
    let mut inbox = NotificationInbox::new();
    assert_eq!(inbox.accept(&daemon_envelope()), Accept::Accepted);
    assert_eq!(inbox.accept(&agent_envelope()), Accept::Accepted);
    assert_eq!(inbox.last_seq(session()), None);
    assert_eq!(daemon_envelope().scope, NotificationScope::Daemon);
}

mod stream_scope {
    use rsia_protocol::methods::validate_notification;
    use rsia_protocol::{
        Accept, EventId, MAX_STREAM_MESSAGES_PER_SESSION, MessageId, Notification,
        NotificationEnvelope, NotificationInbox, NotificationScope, SessionId, Timestamp, TurnId,
        TurnUsage,
    };
    use serde_json::json;

    const DELTA: &str = include_str!("../contract/notifications/catalog/message.delta.json");

    fn session() -> SessionId {
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
    }

    fn stream(event: EventId, message: MessageId, revision: u32) -> NotificationEnvelope {
        NotificationEnvelope::stream(
            "message.delta",
            "1.0",
            event,
            session(),
            TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1T").unwrap(),
            message,
            revision,
            Timestamp::from_millis(1_793_232_000_000),
            json!({"turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1T", "message_id": message, "revision": revision, "offset": 0, "text": "hi"}),
        )
    }

    #[test]
    fn a_stream_frame_requires_all_four_metadata_fields() {
        let base = stream(EventId::new(), MessageId::new(), 0).to_notification();
        for field in ["turn_id", "message_id", "revision"] {
            let mut frame = base.clone();
            frame.params.as_object_mut().unwrap().remove(field);
            assert_eq!(
                NotificationEnvelope::from_notification(&frame)
                    .unwrap_err()
                    .code,
                rsia_protocol::ErrorCode::Validation_,
                "{field}"
            );
        }
        let mut frame = base;
        frame.params.as_object_mut().unwrap().remove("session_id");
        assert!(NotificationEnvelope::from_notification(&frame).is_err());
    }

    #[test]
    fn a_stream_frame_rejects_seq_and_agent_id() {
        let mut frame = stream(EventId::new(), MessageId::new(), 0).to_notification();
        frame.params["seq"] = json!(1);
        assert!(NotificationEnvelope::from_notification(&frame).is_err());
        let mut frame = stream(EventId::new(), MessageId::new(), 0).to_notification();
        frame.params["agent_id"] = json!("01JCE7Y8Z6QK4M2N8V3T5B9X1A");
        assert!(NotificationEnvelope::from_notification(&frame).is_err());
    }

    #[test]
    fn the_delta_golden_is_a_stream_frame_with_revision_and_offset() {
        let frame = Notification::parse(DELTA.trim_end()).unwrap();
        let (envelope, spec) = validate_notification(&frame).unwrap();
        assert_eq!(envelope.scope, NotificationScope::Stream);
        assert_eq!(spec.name, "message.delta");
        assert_eq!(envelope.seq, None);
        assert!(envelope.turn_id.is_some());
        assert!(envelope.message_id.is_some());
        assert!(envelope.revision.is_some());
        assert!(envelope.payload.get("offset").is_some());
        assert_eq!(
            format!("{}\n", serde_json::to_string(&frame).unwrap()),
            DELTA
        );
    }

    #[test]
    fn termination_notifications_carry_a_turn_usage() {
        for name in ["message.completed", "turn.finished"] {
            let raw = std::fs::read_to_string(format!(
                "{}/tests/contract/notifications/catalog/{name}.json",
                env!("CARGO_MANIFEST_DIR")
            ))
            .unwrap();
            let frame = Notification::parse(raw.trim_end()).unwrap();
            let (envelope, _) = validate_notification(&frame).unwrap();
            let usage: TurnUsage =
                serde_json::from_value(envelope.payload["usage"].clone()).unwrap();
            assert_eq!(usage.budget.tokens_out, 4, "{name}");
            assert!(!usage.estimated, "{name}");
        }
    }

    #[test]
    fn the_revision_window_is_bounded_per_session() {
        let mut inbox = NotificationInbox::new();
        let first = MessageId::new();
        assert_eq!(
            inbox.accept(&stream(EventId::new(), first, 0)),
            Accept::Accepted
        );
        for _ in 0..MAX_STREAM_MESSAGES_PER_SESSION {
            let message = MessageId::new();
            assert_eq!(
                inbox.accept(&stream(EventId::new(), message, 0)),
                Accept::Accepted
            );
        }
        // The oldest message fell out of the window, so its replay is no
        // longer recognised as a duplicate.
        assert_eq!(
            inbox.accept(&stream(EventId::new(), first, 0)),
            Accept::Accepted
        );
        assert_eq!(inbox.last_seq(session()), None);
    }

    #[test]
    fn duplicate_revisions_collapse_and_a_higher_revision_is_accepted() {
        let message = MessageId::new();
        let mut inbox = NotificationInbox::new();
        assert_eq!(
            inbox.accept(&stream(EventId::new(), message, 0)),
            Accept::Accepted
        );
        assert_eq!(
            inbox.accept(&stream(EventId::new(), message, 0)),
            Accept::Duplicate
        );
        assert_eq!(
            inbox.accept(&stream(EventId::new(), message, 1)),
            Accept::Accepted
        );
        assert_eq!(
            inbox.accept(&stream(EventId::new(), message, 0)),
            Accept::Duplicate
        );
        assert_eq!(inbox.last_seq(session()), None);
    }
}
