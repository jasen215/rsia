#![allow(dead_code, unused_imports)]
//! Cut-boundary projection tests: Reset, Branch, Compaction.

use crate::support;

use rsia_core::surface::{ProjectionError, project};
use support::{
    assistant, branch, call_id, compaction, header, reset, text, tool_call, tool_result, user,
};

fn reason(error: ProjectionError) -> &'static str {
    match error {
        ProjectionError::BadCompactionBoundary { reason, .. } => reason,
        other => panic!("expected a boundary error, got {other:?}"),
    }
}

#[test]
fn reset_hides_earlier_messages() {
    let events = vec![header(1, 1), user(2, "before"), reset(3), user(4, "after")];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("after")]);
    assert_eq!(surface.projected_from_seq, 3);
}

#[test]
fn branch_inherited_cut_hides_earlier_messages() {
    let early = user(1, "before");
    let inherited = user(2, "inherited");
    let cut = inherited.id;
    let events = vec![
        early,
        inherited,
        header(3, 1),
        branch(4, Some(cut)),
        user(5, "after"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 2);
    assert_eq!(surface.messages[0].content, vec![text("inherited")]);
    assert_eq!(surface.messages[1].content, vec![text("after")]);
    assert_eq!(surface.projected_from_seq, 2);
}

#[test]
fn branch_without_a_cut_changes_nothing() {
    let events = vec![user(1, "a"), branch(2, None), user(3, "b")];
    assert_eq!(project(&events).unwrap().messages.len(), 2);
}

#[test]
fn unknown_branch_cut_is_rejected() {
    let error =
        project(&[header(1, 1), branch(2, Some(rsia_protocol::EventId::new()))]).unwrap_err();
    assert_eq!(reason(error), "branch inherited_cut is not in the log");
}

#[test]
fn reset_that_splits_a_tool_pair_is_rejected() {
    let events = vec![
        tool_call(1, call_id(), "bash"),
        reset(2),
        tool_result(3, call_id()),
    ];
    let error = project(&events).unwrap_err();
    assert_eq!(reason(error), "the cut splits a tool call from its result");
}

#[test]
fn a_dangling_call_cut_by_reset_is_not_an_error() {
    let events = vec![tool_call(1, call_id(), "bash"), reset(2), user(3, "after")];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
}

#[test]
fn compaction_hides_the_shadowed_messages() {
    let first = user(1, "a");
    let second = assistant(2, vec![text("b")]);
    let shadowed = vec![first.id, second.id];
    let events = vec![
        first,
        second,
        compaction(3, shadowed.clone(), None),
        user(4, "c"),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("c")]);
    assert_eq!(surface.shadowed, shadowed);
    assert_eq!(surface.projected_from_seq, 4);
}

#[test]
fn compaction_boundary_comes_from_first_kept_event_id() {
    let first = user(1, "a");
    let second = user(2, "b");
    let kept = user(3, "c");
    let (first_id, second_id, kept_id) = (first.id, second.id, kept.id);
    let surface = project(&[
        first,
        second,
        kept,
        compaction(4, vec![first_id, second_id], Some(kept_id)),
        user(5, "d"),
    ])
    .unwrap();
    assert_eq!(surface.messages.len(), 2);
    assert_eq!(surface.messages[0].content, vec![text("c")]);
    assert_eq!(surface.projected_from_seq, 3);
}

#[test]
fn compaction_without_first_kept_cuts_after_itself() {
    let first = user(1, "a");
    let first_id = first.id;
    let surface = project(&[first, compaction(2, vec![first_id], None), user(3, "b")]).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.projected_from_seq, 3);
}

#[test]
fn shadowed_set_must_match_the_hidden_messages() {
    let first = user(1, "a");
    let second = user(2, "b");
    let first_id = first.id;
    let error = project(&[first, second, compaction(3, vec![first_id], None)]).unwrap_err();
    assert_eq!(
        reason(error),
        "shadowed_event_ids does not match the hidden messages"
    );
}

#[test]
fn first_kept_event_missing_from_the_log_is_rejected() {
    let error = project(&[
        user(1, "a"),
        compaction(2, vec![], Some(rsia_protocol::EventId::new())),
    ])
    .unwrap_err();
    assert_eq!(reason(error), "first_kept_event_id is not in the log");
}

#[test]
fn first_kept_earlier_than_the_cut_is_rejected() {
    let first = user(1, "a");
    let first_id = first.id;
    let events = vec![
        first,
        compaction(2, vec![first_id], None),
        compaction(3, vec![], Some(first_id)),
    ];
    let error = project(&events).unwrap_err();
    assert_eq!(reason(error), "first_kept_event_id is earlier than the cut");
}

#[test]
fn compaction_before_the_cut_is_ignored_even_with_bogus_ids() {
    // A forward first_kept boundary is the only way a later compaction can sit
    // strictly before the current cut; that compaction must be skipped before
    // any validation, so its bogus ids never surface.
    let first = user(1, "a");
    let second = user(2, "b");
    let kept = user(5, "e");
    let shadowed = vec![first.id, second.id];
    let events = vec![
        first,
        second,
        compaction(3, shadowed.clone(), Some(kept.id)),
        compaction(
            4,
            vec![rsia_protocol::EventId::new()],
            Some(rsia_protocol::EventId::new()),
        ),
        kept,
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.shadowed, shadowed);
}

#[test]
fn kept_tool_without_its_shadowed_call_is_rejected() {
    let prompt = user(1, "go");
    let call = tool_call(2, call_id(), "bash");
    let result = tool_result(3, call_id());
    let (prompt_id, call_id_value, result_id) = (prompt.id, call.id, result.id);
    let events = vec![
        prompt,
        call,
        result,
        compaction(4, vec![prompt_id, call_id_value], Some(result_id)),
    ];
    let error = project(&events).unwrap_err();
    assert_eq!(reason(error), "the cut splits a tool call from its result");
}

#[test]
fn compaction_summary_is_not_injected() {
    let first = user(1, "a");
    let first_id = first.id;
    let surface = project(&[first, compaction(2, vec![first_id], None)]).unwrap();
    assert!(surface.messages.is_empty());
}

#[test]
fn shadowed_lists_every_applied_compaction_in_order() {
    let first = user(1, "a");
    let second = user(3, "b");
    let (first_id, second_id) = (first.id, second.id);
    let events = vec![
        first,
        compaction(2, vec![first_id], None),
        second,
        compaction(4, vec![second_id], None),
    ];
    let surface = project(&events).unwrap();
    assert_eq!(surface.shadowed, vec![first_id, second_id]);
    assert!(surface.messages.is_empty());
    assert_eq!(surface.projected_from_seq, 5);
}

#[test]
fn compaction_at_the_max_seq_is_rejected_without_panicking() {
    let first = user(1, "a");
    let first_id = first.id;
    let error = project(&[first, compaction(u64::MAX, vec![first_id], None)]).unwrap_err();
    assert!(matches!(
        error,
        ProjectionError::BadCompactionBoundary {
            seq: u64::MAX,
            reason: "compaction seq cannot advance past u64::MAX",
        }
    ));
}

#[test]
fn a_tool_pair_hidden_by_a_forward_boundary_is_not_an_orphan() {
    // A forward first_kept event pushes the cut past events that are scanned
    // later. The whole call/result pair sits inside the hidden range, so the
    // pair is consistent and the shadowed result must not be treated as an
    // orphan.
    let call = tool_call(1, call_id(), "bash");
    let result = tool_result(3, call_id());
    let kept = user(5, "after");
    let (call_id_value, result_id, kept_id) = (call.id, result.id, kept.id);
    let surface = project(&[
        call,
        compaction(2, vec![call_id_value, result_id], Some(kept_id)),
        result,
        kept,
    ])
    .unwrap();
    assert_eq!(surface.messages.len(), 1);
    assert_eq!(surface.messages[0].content, vec![text("after")]);
    assert_eq!(surface.projected_from_seq, 5);
}
