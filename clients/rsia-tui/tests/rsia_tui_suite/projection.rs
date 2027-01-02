#![allow(dead_code, unused_imports)]
//! Projection, watermark, and replay detection (spec 60).

use crate::support;

use rsia_client::ReplayWindow;
use rsia_protocol::{EventId, MessageId, NotificationEnvelope, SessionId, Timestamp, TurnId};
use rsia_tui::{Projection, Step, TuiState};
use rsia_ui_model::{UiBlock, UiNodeKind};
use serde_json::{Value, json};

fn page_with_last_seq(last_seq: u64) -> TuiState {
    let mut state = support::view();
    state.page.last_seq = last_seq;
    state
}

fn session_event(seq: u64, method: &str, payload: Value) -> NotificationEnvelope {
    NotificationEnvelope::session(
        method,
        "2026-11-05",
        EventId::new(),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id"),
        seq,
        Timestamp::from_millis(0),
        payload,
    )
}

fn todo_payload() -> Value {
    json!({
        "todos": [],
        "version": 1,
        "fingerprint": "fixture",
        "item_count": 0,
    })
}

#[test]
fn a_forward_seq_hole_after_reconnect_is_not_a_replay() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(5);
    let step = projection.apply(&mut state, &session_event(9, "turn.started", json!({})));
    assert_eq!(step, Step::Applied);
    assert_eq!(state.page.last_seq, 9);
}

#[test]
fn a_reconnect_never_reloads_the_page() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(5);
    assert_eq!(
        projection.apply(&mut state, &session_event(3, "turn.started", json!({}))),
        Step::Applied
    );
    assert_eq!(
        projection.apply(&mut state, &session_event(4, "turn.started", json!({}))),
        Step::Applied
    );
    assert_eq!(
        state.page.last_seq, 5,
        "a lower seq never moves the watermark backwards"
    );
}

#[test]
fn a_replay_from_one_clears_the_page_before_applying() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(40);
    state.page.nodes.push(rsia_ui_model::UiNode {
        id: rsia_ui_model::UiNodeId("message:old".into()),
        seq: 40,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::Notice {
            level: rsia_ui_model::NoticeLevel::Info,
            text: "old".into(),
        },
    });
    projection.begin_rebuild(&mut state);
    assert!(state.page.nodes.is_empty());
    assert_eq!(state.page.last_seq, 0);

    let msg = MessageId::new();
    let replayed = session_event(
        2,
        "message.created",
        json!({
            "message_id": msg,
            "role": "user",
            "content": [{"type": "text", "text": "hello"}],
            "producer": "rsia-tui"
        }),
    );
    assert_eq!(projection.apply(&mut state, &replayed), Step::Applied);
    assert_eq!(state.page.nodes.len(), 1);
    assert_eq!(state.page.nodes[0].id.0, format!("message:{msg}"));
    assert_eq!(state.page.nodes[0].seq, 2);
}

#[test]
fn facts_only_events_advance_the_watermark() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    assert_eq!(
        projection.apply(
            &mut state,
            &session_event(6, "todo.updated", todo_payload())
        ),
        Step::Applied
    );
    assert_eq!(state.page.last_seq, 6);
}

#[test]
fn attachment_opened_reports_replay_progress_and_finishes() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    projection.apply(
        &mut state,
        &session_event(
            4,
            "attachment.opened",
            json!({
                "attachment_id": "a", "replayed_through": 9, "last_seq": 12
            }),
        ),
    );
    assert!(projection.replay_active());
    projection.apply(&mut state, &session_event(12, "turn.started", json!({})));
    assert!(!projection.replay_active());
}

#[test]
fn an_attached_status_does_not_change_the_projection() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(5);
    assert_eq!(
        projection.apply(&mut state, &session_event(3, "turn.started", json!({}))),
        Step::Applied
    );
}

#[test]
fn a_cancelled_replay_is_inactive_and_emits_no_finish() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    projection.apply(
        &mut state,
        &session_event(
            4,
            "attachment.opened",
            json!({ "attachment_id": "a", "replayed_through": 9, "last_seq": 12 }),
        ),
    );
    projection.cancel_replay();
    assert!(!projection.replay_active());
    assert_eq!(
        projection.apply(&mut state, &session_event(12, "turn.started", json!({}))),
        Step::Applied
    );
}

#[test]
fn stream_deltas_reach_the_mapper_without_moving_the_watermark() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(5);
    let message_id = MessageId::new();
    let envelope = NotificationEnvelope::stream(
        "message.delta",
        "2026-11-05",
        EventId::new(),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id"),
        TurnId::new(),
        message_id,
        1,
        Timestamp::from_millis(0),
        json!({ "offset": 0, "text": "hello" }),
    );

    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(
        state.page.last_seq, 5,
        "stream frames never move the watermark"
    );
    let node = state
        .page
        .nodes
        .iter()
        .find(|node| node.id.0 == format!("message:{message_id}"))
        .expect("assistant node");
    match &node.kind {
        UiNodeKind::AssistantMessage {
            blocks, streaming, ..
        } => {
            assert!(*streaming);
            assert_eq!(blocks, &vec![UiBlock::Text("hello".to_string())]);
        }
        other => panic!("unexpected node: {other:?}"),
    }
}

#[test]
fn a_stream_delta_never_moves_the_watermark() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(5);
    let envelope = NotificationEnvelope::stream(
        "message.delta",
        "2026-11-05",
        EventId::new(),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id"),
        TurnId::new(),
        MessageId::new(),
        1,
        Timestamp::from_millis(0),
        json!({ "offset": 0, "text": "hi" }),
    );

    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(state.page.last_seq, 5);
    assert_eq!(
        projection.apply(&mut state, &session_event(3, "turn.started", json!({}))),
        Step::Applied
    );
    assert_eq!(state.page.last_seq, 5);
}

#[test]
fn a_client_replay_window_finishes_at_its_target() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    projection.set_replay_window(Some(ReplayWindow {
        from_seq: 5,
        replayed_through: 9,
        snapshot_tail: 12,
    }));
    projection.set_replay_window(None);

    let progress = projection.progress().expect("progress");
    assert_eq!(progress.through, Some(9), "`None` never clears the target");
    assert_eq!(progress.snapshot_tail, Some(12));
    assert_eq!(
        projection.apply(&mut state, &session_event(9, "turn.started", json!({}))),
        Step::ReplayFinished
    );
    assert!(!projection.replay_active());
}

#[test]
fn a_replay_window_before_begin_full_replay_is_ignored() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.set_replay_window(Some(ReplayWindow {
        from_seq: 5,
        replayed_through: 9,
        snapshot_tail: 12,
    }));

    assert!(projection.progress().is_none());
    assert!(!projection.replay_active());
    assert_eq!(
        projection.apply(&mut state, &session_event(9, "turn.started", json!({}))),
        Step::Applied
    );
}

#[test]
fn a_zero_replay_window_finishes_an_armed_replay() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    assert!(projection.replay_active());

    projection.set_replay_window(Some(ReplayWindow {
        from_seq: 1,
        replayed_through: 0,
        snapshot_tail: 0,
    }));

    assert!(
        !projection.replay_active(),
        "an attach that replayed nothing must not stay active"
    );
    assert_eq!(projection.progress().expect("progress").through, Some(0));
    // Later live events are ordinary applied events, not replay progress.
    assert_eq!(
        projection.apply(&mut state, &session_event(2, "turn.started", json!({}))),
        Step::Applied
    );
}

#[test]
fn reached_reports_a_late_window_already_covered() {
    let mut projection = Projection::new();
    projection.begin_full_replay();
    projection.set_replay_window(Some(ReplayWindow {
        from_seq: 5,
        replayed_through: 9,
        snapshot_tail: 12,
    }));

    assert!(!projection.reached(8));
    assert!(projection.reached(9));
    assert!(projection.reached(12));

    projection.finish_replay();
    assert!(
        !projection.replay_active(),
        "a late window must not strand the loop"
    );
}

#[test]
fn a_target_frame_that_needs_a_page_still_requests_it() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    projection.apply(
        &mut state,
        &session_event(
            4,
            "attachment.opened",
            json!({ "attachment_id": "a", "replayed_through": 9, "last_seq": 12 }),
        ),
    );
    // A `todo.updated` without its complete `todos` array maps to `NeedsPage`.
    assert_eq!(
        projection.apply(&mut state, &session_event(9, "todo.updated", json!({}))),
        Step::NeedsPage
    );
    assert!(!projection.replay_active());
}

#[test]
fn an_attachment_at_its_own_target_finishes_the_replay() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    assert_eq!(
        projection.apply(
            &mut state,
            &session_event(
                12,
                "attachment.opened",
                json!({ "attachment_id": "a", "replayed_through": 9, "last_seq": 12 }),
            ),
        ),
        Step::Ignored
    );
    assert!(!projection.replay_active());
}

#[test]
fn replay_finishes_exactly_once_at_its_target() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(1);
    projection.begin_full_replay();
    projection.apply(
        &mut state,
        &session_event(
            4,
            "attachment.opened",
            json!({ "attachment_id": "a", "replayed_through": 9, "last_seq": 12 }),
        ),
    );
    assert_eq!(
        projection.apply(&mut state, &session_event(9, "turn.started", json!({}))),
        Step::ReplayFinished
    );
    assert!(!projection.replay_active());
    assert_eq!(
        projection.apply(&mut state, &session_event(10, "turn.started", json!({}))),
        Step::Applied
    );
}

#[test]
fn session_model_notifications_update_the_local_override() {
    let mut state = page_with_last_seq(0);
    let mut projection = Projection::new();
    let envelope = session_event(
        3,
        "session.model",
        json!({"provider_id": "p", "model": "m2"}),
    );
    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(
        state.session_model.pair(),
        Some(&("p".to_string(), "m2".to_string()))
    );

    let reset = session_event(4, "session.model", json!({"reset": true}));
    assert_eq!(projection.apply(&mut state, &reset), Step::Applied);
    assert_eq!(state.session_model.pair(), None);
    assert_eq!(state.page.last_seq, 4);
}

#[test]
fn a_partial_session_model_event_changes_nothing() {
    let mut state = page_with_last_seq(0);
    state.session_model.set("p".into(), "m2".into());
    let mut projection = Projection::new();
    let envelope = session_event(3, "session.model", json!({"provider_id": "p"}));
    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(
        state.session_model.pair(),
        Some(&("p".to_string(), "m2".to_string()))
    );
}

#[test]
fn a_full_rebuild_clears_the_override_first() {
    let mut state = page_with_last_seq(5);
    state.session_model.set("p".into(), "m2".into());
    Projection::new().begin_rebuild(&mut state);
    assert_eq!(state.session_model.pair(), None);
}

#[test]
fn session_effort_notifications_update_the_local_level() {
    let mut state = page_with_last_seq(0);
    let mut projection = Projection::new();
    let envelope = session_event(3, "session.effort", json!({"effort": "high"}));
    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(state.session_effort.level(), Some("high"));

    let reset = session_event(4, "session.effort", json!({"reset": true}));
    assert_eq!(projection.apply(&mut state, &reset), Step::Applied);
    assert_eq!(state.session_effort.level(), None);
}

#[test]
fn a_partial_session_effort_event_changes_nothing() {
    let mut state = page_with_last_seq(0);
    state.session_effort.set("high");
    let mut projection = Projection::new();
    let envelope = session_event(3, "session.effort", json!({}));
    assert_eq!(projection.apply(&mut state, &envelope), Step::Applied);
    assert_eq!(state.session_effort.level(), Some("high"));
}

#[test]
fn a_full_rebuild_clears_the_effort_override() {
    let mut state = page_with_last_seq(5);
    state.session_effort.set("high");
    Projection::new().begin_rebuild(&mut state);
    assert_eq!(state.session_effort.level(), None);
}

#[test]
fn a_rebuild_from_one_resets_the_scroll_offset() {
    let mut projection = Projection::new();
    let mut state = page_with_last_seq(40);
    state.transcript_scroll = 9;

    projection.begin_rebuild(&mut state);

    assert_eq!(
        state.transcript_scroll, 0,
        "a page rebuilt from 1 starts at its newest output"
    );
}
