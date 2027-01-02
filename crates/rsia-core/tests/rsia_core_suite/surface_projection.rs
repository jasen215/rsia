#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_core::surface::{ProjectionError, project};
use rsia_protocol::{MessageRole, PROVIDER_RETRY_KIND, SessionEvent};
use support::{
    approval, assistant, custom, event, header, memory, message, permission, plan, system, text,
    user,
};

#[test]
fn messages_appear_in_seq_order() {
    let events = vec![
        user(1, "one"),
        assistant(2, vec![text("two")]),
        user(3, "three"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 3);
    assert_eq!(surface.projected_from_seq, 0);
    assert!(surface.messages.iter().all(|m| !m.content.is_empty()));
}

#[test]
fn custom_and_non_message_events_do_not_enter_the_surface() {
    let events = vec![
        header(1, 1),
        custom(2, false),
        custom(3, true),
        permission(4),
        memory(5),
        approval(6),
        plan(7),
        user(8, "hi"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].role, MessageRole::User);
}

#[test]
fn a_provider_retry_notice_stays_out_of_the_surface() {
    let events = vec![
        user(1, "hi"),
        event(
            2,
            SessionEvent::Custom {
                kind: PROVIDER_RETRY_KIND.into(),
                payload: serde_json::json!({
                    "attempts": 1,
                    "message": "provider scheduled 1 retry"
                }),
                display: true,
            },
        ),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].role, MessageRole::User);
}

#[test]
fn empty_assistant_and_system_are_dropped() {
    let events = vec![
        user(1, "a"),
        assistant(2, vec![]),
        message(3, MessageRole::System, vec![], None),
        user(4, "b"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 2);
    assert_eq!(surface.messages[0].content, vec![text("a")]);
    assert_eq!(surface.messages[1].content, vec![text("b")]);
}

#[test]
fn empty_user_is_kept() {
    let surface = project(&[message(1, MessageRole::User, vec![], None)]).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert!(surface.messages[0].content.is_empty());
}

#[test]
fn an_empty_text_block_is_not_empty_content() {
    let events = vec![user(1, "a"), assistant(2, vec![text("")]), user(3, "b")];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 3);
    assert_eq!(surface.messages[1].role, MessageRole::Assistant);
}

#[test]
fn system_messages_are_kept_at_their_position() {
    let events = vec![user(1, "a"), system(2, "prompt two"), user(3, "b")];
    let surface = project(&events).unwrap();
    let roles: Vec<MessageRole> = surface.messages.iter().map(|m| m.role).collect();
    assert_eq!(
        roles,
        vec![MessageRole::User, MessageRole::System, MessageRole::User]
    );
}

#[test]
fn projected_from_seq_is_zero_without_a_cut() {
    let surface = project(&[user(7, "a")]).unwrap();
    assert_eq!(surface.projected_from_seq, 0);
    assert!(surface.shadowed.is_empty());
}

#[test]
fn empty_log_is_the_empty_hash() {
    let surface = project(&[]).unwrap();
    assert!(surface.messages.is_empty());
    assert_eq!(
        surface.projection_hash,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
}

#[test]
fn non_monotonic_seq_is_rejected() {
    let error = project(&[user(2, "a"), user(2, "b")]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::NonMonotonicSeq {
            previous: 2,
            seq: 2
        }
    );
    let error = project(&[user(5, "a"), user(3, "b")]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::NonMonotonicSeq {
            previous: 5,
            seq: 3
        }
    );
}

#[test]
fn unsupported_format_is_rejected() {
    let error = project(&[header(1, 3)]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::UnsupportedFormat { found: 3, max: 2 }
    );
    assert!(project(&[header(1, 1), user(2, "a")]).is_ok());
    assert!(project(&[header(1, 2), user(2, "a")]).is_ok());
}

use support::{call_id, tool_call, tool_result};

#[test]
fn tool_message_pairs_with_the_preceding_call() {
    let events = vec![
        user(1, "go"),
        tool_call(2, call_id(), "bash"),
        tool_result(3, call_id()),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 3);
    assert_eq!(surface.messages[2].role, MessageRole::Tool);
}

#[test]
fn orphan_tool_message_is_rejected() {
    let error = project(&[user(1, "go"), tool_result(2, call_id())]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::OrphanToolMessage {
            tool_call_id: call_id()
        }
    );
}

#[test]
fn tool_message_before_its_call_is_orphan() {
    let error = project(&[tool_result(1, call_id()), tool_call(2, call_id(), "bash")]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::OrphanToolMessage {
            tool_call_id: call_id()
        }
    );
}

#[test]
fn dangling_tool_call_is_kept_without_error() {
    let surface = project(&[tool_call(1, call_id(), "bash")]).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].role, MessageRole::Assistant);
}

#[test]
fn empty_tool_message_is_kept() {
    let empty = message(3, MessageRole::Tool, vec![], Some(call_id()));
    let surface = project(&[tool_call(1, call_id(), "bash"), empty]).unwrap();
    assert_eq!(surface.messages.len(), 2);
    assert!(surface.messages[1].content.is_empty());
}
