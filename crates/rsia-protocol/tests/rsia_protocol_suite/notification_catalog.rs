#![allow(dead_code, unused_imports)]
use rsia_protocol::methods::{NotificationSource, NotificationSpec, validate_notification};
use rsia_protocol::{CUSTOM_KIND_WHITELIST, EventKind, Notification, NotificationScope};

const CATALOG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/tests/contract/notifications/catalog"
);

fn fixture(name: &str) -> String {
    std::fs::read_to_string(format!("{CATALOG}/{name}.json")).unwrap()
}

#[test]
fn notification_names_match_the_spec_table_in_order() {
    let expected = [
        "turn.started",
        "message.created",
        "message.delta",
        "message.completed",
        "tool.call",
        "tool.result",
        "turn.finished",
        "session.warning",
        "approval.requested",
        "approval.decided",
        "todo.updated",
        "notice.appended",
        "compaction.created",
        "event.appended",
        "attachment.opened",
        "attachment.closed",
        "daemon.warning",
        "security.state_changed",
        "cron.changed",
        "session.model",
        "session.effort",
        "shell.user_finished",
    ];
    assert_eq!(NotificationSpec::names(), expected);
}

#[test]
fn only_approval_notifications_are_control_frames() {
    assert!(
        NotificationSpec::find("approval.requested")
            .unwrap()
            .is_control_frame()
    );
    assert!(
        NotificationSpec::find("approval.decided")
            .unwrap()
            .is_control_frame()
    );
    assert!(
        !NotificationSpec::find("message.created")
            .unwrap()
            .is_control_frame()
    );
}

#[test]
fn ac4_every_fixture_has_the_scope_fields() {
    for spec in NotificationSpec::ALL {
        let raw = fixture(spec.name);
        let frame = Notification::parse(raw.trim_end()).unwrap();
        assert_eq!(
            serde_json::to_string(&frame).unwrap(),
            raw.trim_end(),
            "{}",
            spec.name
        );
        let (envelope, found) = validate_notification(&frame).unwrap();
        assert_eq!(found.name, spec.name);
        assert_eq!(envelope.scope, spec.scope);
        if spec.scope == NotificationScope::Session {
            assert!(envelope.session_id.is_some());
            assert!(envelope.seq.unwrap() > 0);
        } else if spec.scope == NotificationScope::Stream {
            assert!(envelope.session_id.is_some());
            assert!(envelope.turn_id.is_some());
            assert!(envelope.message_id.is_some());
            assert!(envelope.revision.is_some());
            assert!(envelope.seq.is_none());
        }
    }
}

#[test]
fn ac10_every_session_source_is_an_event_or_whitelisted_custom_kind() {
    for spec in NotificationSpec::ALL {
        match spec.source {
            NotificationSource::Event(kind) => {
                assert!(EventKind::from_wire(kind).is_some(), "{}", spec.name)
            }
            NotificationSource::Custom(kind) => {
                assert!(CUSTOM_KIND_WHITELIST.contains(&kind), "{}", spec.name)
            }
            NotificationSource::Derived(kind) => {
                assert!(
                    matches!(
                        (spec.name, kind),
                        ("session.warning", "usage") | ("message.delta", "stream")
                    ),
                    "{} -> {kind}",
                    spec.name
                )
            }
            NotificationSource::DaemonLog => {
                assert!(matches!(spec.scope, NotificationScope::Daemon))
            }
            NotificationSource::EventAny => {
                assert_eq!(spec.scope, NotificationScope::Session);
                assert_eq!(spec.required_payload, &["kind"], "{}", spec.name);
            }
            NotificationSource::CustomAny => {
                assert_eq!(spec.scope, NotificationScope::Session);
                assert_eq!(spec.name, "notice.appended");
            }
            NotificationSource::LiveOnly => {
                // A live-only notification is either anchored to a session or
                // daemon-scoped; it is never a session event replay.
                assert!(
                    matches!(
                        spec.scope,
                        NotificationScope::Session | NotificationScope::Daemon
                    ),
                    "{}",
                    spec.name
                )
            }
        }
    }
}

#[test]
fn live_only_notifications_are_marked_and_message_created_is_role_gated() {
    for name in [
        "message.completed",
        "tool.call",
        "tool.result",
        "approval.requested",
        "approval.decided",
        "attachment.opened",
        "attachment.closed",
    ] {
        let spec = NotificationSpec::find(name).expect(name);
        assert!(
            matches!(spec.source, NotificationSource::LiveOnly),
            "{name}"
        );
    }
    let created = NotificationSpec::find("message.created").unwrap();
    assert_eq!(created.required_payload, &["message_id", "role"]);
    assert_eq!(
        created.optional_payload,
        &[
            "content",
            "tool_call_id",
            "is_error",
            "result",
            "producer",
            "form"
        ]
    );
    let event = NotificationSpec::find("event.appended").unwrap();
    assert!(matches!(event.source, NotificationSource::EventAny));
    let notice = NotificationSpec::find("notice.appended").unwrap();
    assert!(matches!(notice.source, NotificationSource::CustomAny));
}

#[test]
fn payload_keys_are_present_and_unknown_notifications_are_not_found() {
    for spec in NotificationSpec::ALL {
        let raw = fixture(spec.name);
        let frame = Notification::parse(raw.trim_end()).unwrap();
        let (envelope, _) = validate_notification(&frame).unwrap();
        for key in spec.required_payload {
            assert!(envelope.payload.get(*key).is_some(), "{} {key}", spec.name);
        }
    }
    assert!(NotificationSpec::find("turn.paused").is_none());
}

#[test]
fn a_turn_finished_carries_an_optional_abort_cause_key() {
    let spec = NotificationSpec::find("turn.finished").expect("catalog row");
    assert_eq!(
        spec.optional_payload,
        &[
            "output_message_id",
            "finish_reason",
            "error_code",
            "abort_cause"
        ]
    );
}

#[test]
fn session_warning_carries_the_budget_fields_as_optional_keys() {
    let spec = NotificationSpec::find("session.warning").expect("catalog row");
    assert_eq!(spec.required_payload, &["code", "message"]);
    assert_eq!(
        spec.optional_payload,
        &["dimension", "used", "limit", "threshold_percent"]
    );
    assert!(matches!(spec.source, NotificationSource::Derived("usage")));
}

#[test]
fn todo_updated_carries_todos_only_when_the_count_agrees() {
    let spec = NotificationSpec::find("todo.updated").expect("catalog row");
    assert_eq!(
        spec.required_payload,
        &["version", "fingerprint", "item_count"]
    );
    assert_eq!(spec.optional_payload, &["todos"]);

    let raw = fixture("todo.updated");
    let frame = Notification::parse(raw.trim_end()).unwrap();
    let (envelope, _) = validate_notification(&frame).unwrap();
    let todos = envelope.payload["todos"].as_array().expect("todos array");
    assert_eq!(
        Some(todos.len()),
        envelope.payload["item_count"].as_u64().map(|n| n as usize)
    );
}
