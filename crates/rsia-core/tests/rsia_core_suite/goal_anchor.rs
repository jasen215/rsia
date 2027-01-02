#![allow(dead_code, unused_imports)]
use rsia_core::context::goal::{PIN_FRAME, PinRender, branch_history, derive_goal, history_pin};
use rsia_protocol::{
    ContentBlock, ContextForm, Event, EventId, MessageId, MessageRole, MessageSource, SessionEvent,
    SessionId, SessionMessage, Timestamp,
};

fn event(
    seq: u64,
    role: MessageRole,
    producer: &str,
    form: Option<ContextForm>,
    text: &str,
) -> Event {
    let message = SessionMessage::new(
        MessageId::new(),
        role,
        vec![ContentBlock::Text {
            text: text.to_owned(),
        }],
        MessageSource {
            producer: producer.into(),
            form,
        },
        None,
        false,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap();
    Event::new(
        EventId::new(),
        SessionId::new(),
        seq,
        SessionEvent::Message(message),
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap()
}

fn user(seq: u64, text: &str) -> Event {
    event(seq, MessageRole::User, "client", None, text)
}

fn assistant(seq: u64, text: &str) -> Event {
    event(seq, MessageRole::Assistant, "client", None, text)
}

fn snapshot(seq: u64, text: &str) -> Event {
    event(
        seq,
        MessageRole::User,
        "kernel:snapshot",
        Some(ContextForm::Snapshot),
        text,
    )
}

fn rewind(seq: u64, to: EventId) -> Event {
    Event::new(
        EventId::new(),
        SessionId::new(),
        seq,
        SessionEvent::Rewind { to_event_id: to },
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap()
}

fn marker(seq: u64) -> Event {
    Event::new(
        EventId::new(),
        SessionId::new(),
        seq,
        SessionEvent::Custom {
            kind: "test.marker".into(),
            payload: serde_json::json!({}),
            display: false,
        },
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap()
}

fn branch(seq: u64, cut: EventId) -> Event {
    Event::new(
        EventId::new(),
        SessionId::new(),
        seq,
        SessionEvent::Branch {
            parent_session_id: SessionId::new(),
            fork_event_id: None,
            inherited_cut: Some(cut),
        },
        None,
        None,
        Timestamp::from_millis(seq as i64),
    )
    .unwrap()
}

#[test]
fn the_first_substantive_user_message_is_the_goal() {
    let events = vec![
        user(1, "hello"),
        snapshot(2, "runtime facts"),
        user(3, "analyze the project tech stack"),
        assistant(4, "ok"),
        user(5, "continue"),
        user(6, "implement the goal anchor"),
    ];
    let goal = derive_goal(&events).unwrap();
    assert_eq!(goal.goal_seq, 3);
    assert_eq!(goal.current_task_seq, 6);
    assert_eq!(goal.pin_goal_seq, Some(3));
    assert!(goal.goal_excerpt.contains("tech stack"));
    assert_eq!(goal.current_task_excerpt, "implement the goal anchor");
}

#[test]
fn a_rewind_past_the_goal_picks_the_new_first_substantive_message() {
    let mut events = vec![marker(1), user(2, "old goal"), user(3, "new goal")];
    let target = events[0].id;
    events.push(rewind(4, target));
    events.push(user(5, "after"));
    let goal = derive_goal(&events).unwrap();
    assert_eq!(goal.goal_text, "after");
    assert_eq!(goal.goal_seq, 5);
}

#[test]
fn a_branch_cut_hides_earlier_goals() {
    let mut events = vec![user(1, "old goal"), user(2, "new goal")];
    let cut = events[1].id;
    events.push(branch(3, cut));
    let goal = derive_goal(&events).unwrap();
    assert_eq!(goal.goal_text, "new goal");
    assert_eq!(goal.goal_seq, 2);
}

#[test]
fn a_snapshot_message_is_never_the_goal() {
    let events = vec![snapshot(1, "runtime facts"), user(2, "real goal")];
    let goal = derive_goal(&events).unwrap();
    assert_eq!(goal.goal_text, "real goal");
}

#[test]
fn an_oversized_goal_is_not_pinned() {
    let goal = derive_goal(&[user(1, &"x".repeat(16 * 1024 + 1))]).unwrap();
    assert_eq!(goal.pin_goal_seq, None);
    assert!(goal.goal_truncated);
    assert!(goal.goal_excerpt.ends_with(" [truncated]"));
}

#[test]
fn a_visible_goal_pin_reinserts_the_original_message() {
    let goal = derive_goal(&[user(1, "the goal")]).unwrap();
    let pin = history_pin(&goal);
    assert_eq!(pin.render, PinRender::Framed);
    assert_eq!(pin.seq, 1);
    assert_eq!(pin.original.id, goal.goal_message.id);
    let frame = pin.frame.as_ref().unwrap();
    assert!(frame.content.iter().any(|block| matches!(
        block,
        ContentBlock::Text { text } if text == PIN_FRAME
    )));
    assert_eq!(frame.source.producer, "kernel:pin");
    assert!(
        pin.excerpt
            .as_ref()
            .unwrap()
            .content
            .iter()
            .any(|block| matches!(
                block,
                ContentBlock::Text { text } if text.contains("the goal")
            ))
    );
}

#[test]
fn branch_history_has_no_compaction_shadowing() {
    let events = vec![user(1, "kept by branch history"), user(2, "also kept")];
    assert_eq!(branch_history(&events).len(), 2);
}
