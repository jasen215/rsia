#![allow(dead_code, unused_imports)]
use std::collections::BTreeMap;

use rsia_core::config::ReasoningFormat;
use rsia_core::context::prefix::{
    PrefixChangeReason, PrefixRequest, PrefixState, PrefixTracker, diagnostic_event, warning_event,
};
use rsia_core::context::wire::map_messages;
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};

fn message(role: MessageRole, content: Vec<ContentBlock>) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        content,
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .unwrap()
}

fn observe(
    tracker: &PrefixTracker,
    route: &str,
    system: &str,
    tools: &str,
    messages: &[SessionMessage],
    now_ms: u64,
) -> rsia_core::context::prefix::PrefixObservation {
    let wire = map_messages(messages, ReasoningFormat::OpenRouter, &BTreeMap::new());
    tracker.observe(PrefixRequest {
        route,
        system_prompt_hash: system,
        tool_policy_hash: tools,
        wire_messages: &wire,
        history_wire_messages: &wire,
        first_seq: 1,
        last_seq: messages.len() as u64,
        history_entry_count: messages.len(),
        now_ms,
        explicit_reason: PrefixChangeReason::Unknown,
    })
}

#[test]
fn a_second_call_that_appends_is_extended() {
    let tracker = PrefixTracker::detached();
    let first = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    let second = {
        let mut messages = first.clone();
        messages.push(message(
            MessageRole::User,
            vec![ContentBlock::Text { text: "b".into() }],
        ));
        messages
    };
    let one = observe(&tracker, "r", "s", "t", &first, 0);
    assert_eq!(one.history.state, PrefixState::Unknown);
    assert!(!one.emit_diagnostic);
    let two = observe(&tracker, "r", "s", "t", &second, 1_000);
    assert_eq!(two.history.state, PrefixState::Extended);
    assert!(!two.emit_diagnostic);
}

#[test]
fn an_invisible_reasoning_change_is_still_extended() {
    let tracker = PrefixTracker::detached();
    let base = vec![message(
        MessageRole::Assistant,
        vec![ContentBlock::Text {
            text: "answer".into(),
        }],
    )];
    let mut changed = base.clone();
    changed[0].content.push(ContentBlock::Reasoning {
        text: "internal monologue".into(),
        signature: None,
    });
    observe(&tracker, "r", "s", "t", &base, 0);
    let next = observe(&tracker, "r", "s", "t", &changed, 1_000);
    assert_eq!(next.history.state, PrefixState::Extended);
}

#[test]
fn an_invisible_image_or_file_change_is_still_extended() {
    let tracker = PrefixTracker::detached();
    let base = vec![message(
        MessageRole::User,
        vec![ContentBlock::Image {
            mime: "image/png".into(),
            blob: rsia_protocol::BlobRef::parse(&"a".repeat(64)).unwrap(),
        }],
    )];
    let mut changed = base.clone();
    changed[0].content[0] = ContentBlock::Image {
        mime: "image/png".into(),
        blob: rsia_protocol::BlobRef::parse(&"b".repeat(64)).unwrap(),
    };
    observe(&tracker, "r", "s", "t", &base, 0);
    let next = observe(&tracker, "r", "s", "t", &changed, 1_000);
    assert_eq!(next.history.state, PrefixState::Extended);
}

#[test]
fn a_route_or_tool_change_is_changed_with_its_reason() {
    let tracker = PrefixTracker::detached();
    let messages = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    observe(&tracker, "r1", "s", "t1", &messages, 0);
    let route = observe(&tracker, "r2", "s", "t1", &messages, 1_000);
    assert_eq!(route.history.state, PrefixState::Changed);
    assert_eq!(route.reason, Some(PrefixChangeReason::RouteChanged));

    let tracker = PrefixTracker::detached();
    observe(&tracker, "r1", "s", "t1", &messages, 0);
    let tools = observe(&tracker, "r1", "s", "t2", &messages, 1_000);
    assert_eq!(tools.reason, Some(PrefixChangeReason::ToolsChanged));
    let event = diagnostic_event(&tools).expect("a changed prefix writes an event");
    let json = serde_json::to_value(&event).unwrap();
    assert_eq!(json["custom"]["kind"], "context.prefix_changed");
    assert_eq!(json["custom"]["payload"]["reason"], "tools_changed");
    assert_eq!(json["custom"]["payload"]["tools_changed"], true);
}

#[test]
fn three_unknown_changes_emit_one_warning_and_known_changes_reset() {
    let tracker = PrefixTracker::detached();
    let a = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    let b = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "b".into() }],
    )];
    observe(&tracker, "r", "s", "t", &b, 0);
    let first = observe(&tracker, "r", "s", "t", &a, 1_000);
    let second = observe(&tracker, "r", "s", "t", &b, 2_000);
    assert!(!first.emit_warning);
    assert!(!second.emit_warning);
    let route = observe(&tracker, "r2", "s", "t", &a, 3_000);
    assert_eq!(route.reason, Some(PrefixChangeReason::RouteChanged));
    // The route change reset the counter, so three fresh unknown changes are
    // needed before the warning fires on this same tracker.
    let after_first = observe(&tracker, "r2", "s", "t", &b, 4_000);
    let after_second = observe(&tracker, "r2", "s", "t", &a, 5_000);
    let third = observe(&tracker, "r2", "s", "t", &b, 6_000);
    assert!(!after_first.emit_warning);
    assert!(!after_second.emit_warning);
    assert!(third.emit_warning);
    let warning = warning_event(&third).expect("the third change warns");
    let json = serde_json::to_value(&warning).unwrap();
    assert_eq!(json["custom"]["kind"], "context.prefix_changed_warning");
}

#[test]
fn the_same_range_and_reason_is_deduplicated_for_sixty_seconds() {
    let tracker = PrefixTracker::detached();
    let a = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    let b = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "b".into() }],
    )];
    observe(&tracker, "r", "s", "t", &b, 0);
    let first = observe(&tracker, "r", "s", "t", &a, 1_000);
    assert!(first.emit_diagnostic);
    let _repeat = observe(&tracker, "r", "s", "t", &b, 2_000);
    let same = observe(&tracker, "r", "s", "t", &a, 3_000);
    assert!(!same.emit_diagnostic);
    let later = observe(&tracker, "r2", "s", "t", &a, 70_000);
    assert!(later.emit_diagnostic);
}

#[test]
fn a_reset_makes_the_next_call_unknown_without_a_diagnostic() {
    let tracker = PrefixTracker::detached();
    let a = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    let b = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "b".into() }],
    )];
    observe(&tracker, "r", "s", "t", &a, 0);
    let changed = observe(&tracker, "r", "s", "t", &b, 1_000);
    assert_eq!(changed.history.state, PrefixState::Changed);
    tracker.reset();
    let after = observe(&tracker, "r", "s", "t", &a, 2_000);
    assert_eq!(after.history.state, PrefixState::Unknown);
    assert!(!after.emit_diagnostic);
}

#[test]
fn a_system_change_is_attributed_and_a_route_change_does_not_warn() {
    let tracker = PrefixTracker::detached();
    let messages = vec![message(
        MessageRole::User,
        vec![ContentBlock::Text { text: "a".into() }],
    )];
    observe(&tracker, "r", "s1", "t", &messages, 0);
    let system = observe(&tracker, "r", "s2", "t", &messages, 1_000);
    assert_eq!(system.reason, Some(PrefixChangeReason::SystemChanged));
    assert!(system.system_changed);
    assert!(!system.route_changed);

    let fresh = PrefixTracker::detached();
    observe(&fresh, "r1", "s", "t", &messages, 0);
    let route = observe(&fresh, "r2", "s", "t", &messages, 1_000);
    assert_eq!(route.reason, Some(PrefixChangeReason::RouteChanged));
    assert!(!route.emit_warning);
}
