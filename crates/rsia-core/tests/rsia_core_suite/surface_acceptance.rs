#![allow(dead_code, unused_imports)]
//! One test per acceptance criterion in spec 18 §7.

use crate::support;

use rsia_core::surface::{ProjectionError, project};
use rsia_protocol::{ContextForm, MessageRole, MessageSource};
use support::{assistant, compaction, custom, header, reset, text, tool_call, tool_result, user};

#[test]
fn ac1_projection_is_pure() {
    let events = vec![
        user(1, "a"),
        assistant(2, vec![text("b")]),
        header(3, 1),
        user(4, "c"),
        reset(5),
        user(6, "d"),
    ];
    let once = project(&events).unwrap();
    let twice = project(&events).unwrap();
    assert_eq!(once, twice);
    assert_eq!(once.projection_hash, twice.projection_hash);
}

#[test]
fn ac2_reset_hides_earlier_messages() {
    let surface = project(&[header(1, 1), user(2, "before"), reset(3), user(4, "after")]).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("after")]);
}

#[test]
fn ac3_compaction_hides_shadowed_and_keeps_after_the_boundary() {
    let first = user(1, "a");
    let second = user(2, "b");
    let surface = project(&[
        first.clone(),
        second.clone(),
        compaction(3, vec![first.id, second.id], None),
        user(4, "c"),
    ])
    .unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("c")]);
}

#[test]
fn ac4_display_false_events_are_filtered() {
    let surface = project(&[
        header(1, 1),
        custom(2, false),
        custom(3, true),
        user(4, "visible"),
    ])
    .unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("visible")]);
}

#[test]
fn ac5_orphan_tool_message_is_rejected() {
    let id = rsia_protocol::ToolCallId::new();
    let error = project(&[user(1, "go"), tool_result(2, id)]).unwrap_err();
    assert_eq!(
        error,
        ProjectionError::OrphanToolMessage { tool_call_id: id }
    );
}

#[test]
fn ac6_projection_never_synthesizes_a_system_message() {
    let surface = project(&[header(1, 1), user(2, "hi")]).unwrap();
    assert!(
        surface
            .messages
            .iter()
            .all(|m| m.role != MessageRole::System)
    );
    assert_eq!(surface.messages[0].role, MessageRole::User);
}

#[test]
fn ac7_snapshots_append_without_shadowing() {
    let first = snapshot(1, "snapshot one");
    let second = snapshot(2, "snapshot two");
    let only_first = project(std::slice::from_ref(&first)).unwrap();
    let both = project(&[first, second]).unwrap();
    assert_eq!(both.messages.len(), 2);
    assert_eq!(both.messages[0], only_first.messages[0]);
    assert_ne!(both.projection_hash, only_first.projection_hash);
    assert_eq!(both.projected_from_seq, 0);
}

#[test]
fn ac8_middle_system_messages_keep_earlier_bytes() {
    let first = user(1, "a");
    let alone = project(std::slice::from_ref(&first)).unwrap();
    let with_middle = project(&[first, support::system(2, "middle"), user(3, "b")]).unwrap();
    assert_eq!(with_middle.messages[0], alone.messages[0]);
    let roles: Vec<MessageRole> = with_middle.messages.iter().map(|m| m.role).collect();
    assert_eq!(
        roles,
        vec![MessageRole::User, MessageRole::System, MessageRole::User]
    );
    assert_eq!(with_middle.messages[1].content, vec![text("middle")]);
}

#[test]
fn ac9_boundary_authority_is_the_first_kept_event() {
    let first = user(1, "a");
    let second = user(2, "b");
    let error = project(&[
        first.clone(),
        second,
        compaction(3, vec![first.id], Some(rsia_protocol::EventId::new())),
    ])
    .unwrap_err();
    assert_eq!(
        error,
        ProjectionError::BadCompactionBoundary {
            seq: 3,
            reason: "first_kept_event_id is not in the log",
        }
    );
}

#[test]
fn ac10_cut_conjunction_ignores_old_compactions() {
    let events = vec![
        compaction(1, vec![], None),
        user(2, "cut away"),
        reset(3),
        user(4, "after"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("after")]);
    assert_eq!(surface.projected_from_seq, 3);
}

#[test]
fn ac11_a_kept_tool_without_its_call_is_rejected() {
    let prompt = user(1, "go");
    let id = rsia_protocol::ToolCallId::new();
    let call = tool_call(2, id, "bash");
    let result = tool_result(3, id);
    let error = project(&[
        prompt.clone(),
        call.clone(),
        result.clone(),
        compaction(4, vec![prompt.id, call.id], Some(result.id)),
    ])
    .unwrap_err();
    assert!(matches!(
        error,
        ProjectionError::BadCompactionBoundary {
            reason: "the cut splits a tool call from its result",
            ..
        }
    ));
}

#[test]
fn ac12_empty_assistant_does_not_change_the_hash() {
    let without = project(&[user(1, "a"), user(2, "b")]).unwrap();
    let with = project(&[user(1, "a"), assistant(2, vec![]), user(3, "b")]).unwrap();
    assert_eq!(with.messages.len(), 2);
    assert!(
        with.messages
            .iter()
            .all(|m| m.role != MessageRole::Assistant)
    );
    assert_eq!(with.projection_hash, without.projection_hash);
}

fn snapshot(seq: u64, value: &str) -> rsia_protocol::Event {
    support::message_with_source(
        seq,
        MessageRole::User,
        vec![text(value)],
        MessageSource {
            producer: "context".into(),
            form: Some(ContextForm::Snapshot),
        },
        None,
    )
}
