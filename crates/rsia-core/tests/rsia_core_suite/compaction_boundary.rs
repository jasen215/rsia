#![allow(dead_code, unused_imports)]
//! Safe compaction boundary selection tests (spec 65 §4).

use crate::support;

use rsia_core::context::compaction::{BoundaryError, CompactionPolicy, select_boundary};
use rsia_core::context::cost::history_message_cost;
use rsia_core::surface::project;
use rsia_protocol::{Event, EventId, MessageRole, SessionEvent};
use support::{
    assistant, branch, call_id, compaction, header, reset, system, text, tool_call, tool_result,
    user,
};

/// Every fixture message costs 129 tokens: 500 ASCII chars (125) plus the
/// 4-token message overhead. A 20-pair log therefore costs 5_160 tokens.
fn pairs(n: usize) -> Vec<Event> {
    let mut events = vec![header(1, 1)];
    push_pairs(&mut events, n, 2);
    events
}

/// Appends `n` user/assistant pairs starting at `start`, returning the next
/// free seq.
fn push_pairs(events: &mut Vec<Event>, n: usize, start: u64) -> u64 {
    let body = "x".repeat(500);
    let mut seq = start;
    for _ in 0..n {
        events.push(user(seq, &body));
        events.push(assistant(seq + 1, vec![text(&body)]));
        seq += 2;
    }
    seq
}

fn policy() -> CompactionPolicy {
    CompactionPolicy {
        trigger_ratio: 0.85,
        target_ratio: 0.60,
        context_window: None,
        keep_recent_tokens: 4096,
        min_keep_messages: 4,
        min_savings_tokens: 1024,
        ..CompactionPolicy::default()
    }
}

fn message_cost(event: &Event) -> usize {
    match &event.event {
        SessionEvent::Message(message) => history_message_cost(message),
        _ => 0,
    }
}

#[test]
fn a_cheap_target_does_not_replace_the_real_estimate() {
    // The cheap hidden-cost arithmetic says the first candidate is under the
    // target, but the real build reports no gain until the scan advances.
    let events = pairs(20);
    let surface = project(&events).unwrap();
    let mut seen = 0;
    let mut estimate = |_shadowed: &[EventId], _first_kept: EventId| {
        seen += 1;
        if seen == 1 { Some(10_000) } else { Some(4_000) }
    };
    let plan = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();
    assert!(seen > 1, "the scan continued past the first candidate");
    assert!(plan.tokens_after <= 6_000);
}

/// The visible messages that a plan keeps: message events not shadowed.
fn kept_suffix<'a>(events: &'a [Event], shadowed: &[EventId]) -> Vec<&'a Event> {
    events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::Message(_)))
        .filter(|event| !shadowed.contains(&event.id))
        .collect()
}

#[test]
fn the_cut_moves_forward_until_the_target_is_reached() {
    let events = pairs(20);
    let surface = project(&events).unwrap();
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    assert_eq!(plan.shadowed.len(), 8);
    assert_eq!(plan.tokens_after, 6_000);
    assert_eq!(plan.first_kept, Some(events[1 + 8].id));
    assert!(plan.boundary_moved);
}

#[test]
fn at_least_min_keep_messages_and_keep_recent_tokens_survive() {
    // The target needs 13 shadowed messages, but only 8 leaves a suffix of
    // 4_096 tokens or more, so the keep rules clamp the cut.
    let events = pairs(20);
    let surface = project(&events).unwrap();
    let policy = CompactionPolicy {
        target_ratio: 0.35,
        ..policy()
    };
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy,
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    let kept = kept_suffix(&events, &plan.shadowed);
    assert!(kept.len() >= policy.min_keep_messages, "kept {kept:?}");
    let kept_cost: usize = kept.iter().map(|event| message_cost(event)).sum();
    assert!(
        kept_cost as u64 >= policy.keep_recent_tokens,
        "kept cost {kept_cost}"
    );
    // The target is unreachable, so the largest valid cut wins.
    assert_eq!(plan.first_kept, Some(events[1 + 8].id));
    assert_eq!(plan.tokens_after, 6_000);
}

#[test]
fn a_candidate_that_splits_a_tool_pair_is_rejected() {
    let id = call_id();
    let events = vec![
        header(1, 1),
        user(2, "q"),
        tool_call(3, id, "bash"),
        tool_result(4, id),
        user(5, "why"),
        assistant(6, vec![text("a")]),
        user(7, "next"),
        assistant(8, vec![text("b")]),
    ];
    let surface = project(&events).unwrap();
    let policy = CompactionPolicy {
        trigger_ratio: 1.0,
        target_ratio: 0.60,
        keep_recent_tokens: 0,
        min_keep_messages: 2,
        min_savings_tokens: 100,
        ..CompactionPolicy::default()
    };
    // Without the closure check, index 2 (first kept = the tool result) would
    // reach the target at 600; it must be skipped in favour of index 3.
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(1_000 - 200 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy,
        1_000,
        1_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    let call_event = &events[2];
    let result_event = &events[3];
    assert_eq!(plan.first_kept, Some(events[4].id));
    assert_eq!(plan.shadowed.len(), 3);
    assert_eq!(plan.tokens_after, 400);
    // The pair is either wholly shadowed or wholly kept, never split.
    assert_eq!(
        plan.shadowed.contains(&call_event.id),
        plan.shadowed.contains(&result_event.id)
    );
    assert!(plan.shadowed.contains(&call_event.id));

    // The returned boundary is a boundary `project` accepts.
    let mut probe_log = events.clone();
    probe_log.push(compaction_probe(9, &plan));
    assert!(project(&probe_log).is_ok());
}

#[test]
fn a_cut_before_the_last_user_message_is_never_selected() {
    let events = vec![
        header(1, 1),
        user(2, "a"),
        assistant(3, vec![text("b")]),
        user(4, "c"),
        assistant(5, vec![text("d")]),
        assistant(6, vec![text("e")]),
    ];
    let surface = project(&events).unwrap();
    let policy = CompactionPolicy {
        trigger_ratio: 1.0,
        target_ratio: 0.60,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 100,
        ..CompactionPolicy::default()
    };
    // Indices 3 and 4 sit after the last User message; index 4 would reach the
    // target at 600, but neither may be selected, so the cut stops at index 2.
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(1_000 - 100 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy,
        1_000,
        1_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    let last_user = &events[3];
    assert_eq!(
        match &last_user.event {
            SessionEvent::Message(message) => message.role,
            _ => unreachable!(),
        },
        MessageRole::User
    );
    assert_eq!(plan.first_kept, Some(last_user.id));
    assert!(!plan.shadowed.contains(&last_user.id));
    assert!(!plan.shadowed.contains(&events[4].id));
    assert_eq!(plan.shadowed.len(), 2);
    assert_eq!(plan.tokens_after, 800);
}

#[test]
fn below_min_savings_or_above_the_threshold_is_no_gain() {
    let events = pairs(20);
    let surface = project(&events).unwrap();

    // Never drops below the trigger threshold.
    let mut over_threshold = |_shadowed: &[EventId], _first_kept: EventId| Some(9_000);
    let error = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut over_threshold,
    )
    .unwrap_err();
    assert_eq!(error, BoundaryError::NoGain);

    // Saves 1_023 tokens, one short of the 1_024 minimum, while staying under
    // a 100%-of-total threshold.
    let policy = CompactionPolicy {
        trigger_ratio: 1.0,
        ..policy()
    };
    let mut short_savings = |_shadowed: &[EventId], _first_kept: EventId| Some(8_977);
    let error = select_boundary(
        &events,
        &surface,
        &policy,
        10_000,
        10_000,
        0,
        None,
        &mut short_savings,
    )
    .unwrap_err();
    assert_eq!(error, BoundaryError::NoGain);
}

#[test]
fn no_candidate_with_a_whole_recent_tail_is_no_safe_boundary() {
    let events = pairs(20);
    let surface = project(&events).unwrap();
    let policy = CompactionPolicy {
        keep_recent_tokens: 1_000_000,
        ..policy()
    };
    let mut estimate = |_shadowed: &[EventId], _first_kept: EventId| Some(0);

    let error = select_boundary(
        &events,
        &surface,
        &policy,
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap_err();
    assert_eq!(error, BoundaryError::NoSafeBoundary);
}

#[test]
fn a_prior_cut_only_shadows_events_at_or_after_it() {
    let old_first = user(2, "old question");
    let old_second = assistant(3, vec![text("old answer")]);
    let mut events = vec![
        header(1, 1),
        old_first.clone(),
        old_second.clone(),
        compaction(4, vec![old_first.id, old_second.id], None),
    ];
    let next = push_pairs(&mut events, 20, 5);
    assert_eq!(next, 45);

    let surface = project(&events).unwrap();
    assert_eq!(surface.projected_from_seq, 5);
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    let seq_of: std::collections::HashMap<EventId, u64> =
        events.iter().map(|event| (event.id, event.seq)).collect();
    assert_eq!(plan.shadowed.len(), 8);
    assert!(
        plan.shadowed.iter().all(|id| seq_of[id] >= 5),
        "the plan must not re-shadow already-hidden events"
    );
    assert!(!plan.shadowed.contains(&old_first.id));
    assert!(!plan.shadowed.contains(&old_second.id));
    assert_eq!(plan.first_kept, Some(events[4 + 8].id));
    assert!(seq_of[&plan.first_kept.unwrap()] > 5);
    assert_eq!(plan.tokens_after, 6_000);
    assert!(plan.boundary_moved);
}

#[test]
fn a_reset_at_the_current_cut_does_not_block_compaction() {
    let mut events = vec![header(1, 1), user(2, "old question"), reset(3)];
    push_pairs(&mut events, 20, 4);

    let surface = project(&events).unwrap();
    assert_eq!(surface.projected_from_seq, 3);
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    let seq_of: std::collections::HashMap<EventId, u64> =
        events.iter().map(|event| (event.id, event.seq)).collect();
    assert_eq!(plan.shadowed.len(), 8);
    assert!(plan.shadowed.iter().all(|id| seq_of[id] >= 3));
    assert_eq!(plan.first_kept, Some(events[3 + 8].id));
    assert_eq!(plan.tokens_after, 6_000);
}

#[test]
fn a_branch_inside_the_candidate_range_is_never_crossed() {
    let events = vec![
        header(1, 1),
        user(2, "a"),
        assistant(3, vec![text("b")]),
        user(4, "c"),
        branch(5, None),
        user(6, "d"),
        assistant(7, vec![text("e")]),
        user(8, "f"),
        assistant(9, vec![text("g")]),
    ];
    let surface = project(&events).unwrap();
    let policy = CompactionPolicy {
        trigger_ratio: 1.0,
        target_ratio: 0.60,
        keep_recent_tokens: 0,
        min_keep_messages: 1,
        min_savings_tokens: 100,
        ..CompactionPolicy::default()
    };
    // Index 4 (first kept at seq 7) would reach the target at 600 but crosses
    // the Branch at seq 5, so the cut stops at index 2 (seq 4).
    let mut estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(1_000 - 100 * shadowed.len() as u64);

    let plan = select_boundary(
        &events,
        &surface,
        &policy,
        1_000,
        1_000,
        0,
        None,
        &mut estimate,
    )
    .unwrap();

    assert_eq!(plan.first_kept, Some(events[3].id));
    assert_eq!(plan.shadowed.len(), 2);
    assert_eq!(plan.tokens_after, 800);
    assert!(
        events
            .iter()
            .position(|event| event.id == plan.first_kept.unwrap())
            .unwrap()
            < 4,
        "the cut must stay before the Branch at index 4"
    );
}

fn compaction_probe(seq: u64, plan: &rsia_core::context::compaction::BoundaryPlan) -> Event {
    support::compaction(seq, plan.shadowed.clone(), plan.first_kept)
}

/// The seq of the first user message: the subagent TaskEnvelope.
fn first_user_seq(events: &[Event]) -> u64 {
    events
        .iter()
        .find(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.role == MessageRole::User
            )
        })
        .map(|event| event.seq)
        .expect("a first user message")
}

/// The event whose id is `plan.first_kept`.
fn first_kept<'a>(
    events: &'a [Event],
    plan: &rsia_core::context::compaction::BoundaryPlan,
) -> &'a Event {
    events
        .iter()
        .find(|event| Some(event.id) == plan.first_kept)
        .expect("every plan names its first kept event")
}

#[test]
fn a_pinned_first_user_message_is_never_shadowed() {
    // The first user message is the TaskEnvelope. A system preamble precedes
    // it, so folding everything up to the envelope is a valid, profitable cut.
    let mut events = vec![header(1, 1), system(2, "operating preamble")];
    push_pairs(&mut events, 20, 3);
    let surface = project(&events).unwrap();
    let pinned = first_user_seq(&events);
    assert_eq!(pinned, 3, "the envelope is the first user message");
    let mut estimate = |_shadowed: &[EventId], _first_kept: EventId| Some(100);

    let plan = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        Some(pinned),
        &mut estimate,
    )
    .expect("a cut that stops at the pin is still profitable");

    let envelope = events.iter().find(|event| event.seq == pinned).unwrap();
    assert!(
        !plan.shadowed.contains(&envelope.id),
        "the pinned envelope must never be shadowed"
    );
    assert_eq!(
        first_kept(&events, &plan).seq,
        pinned,
        "the cut may only stop at or before the pin"
    );
}

#[test]
fn without_a_pin_the_same_input_may_shadow_it() {
    // The same input, one parameter apart: unpinned, the profitable cut folds
    // the first user message; pinned, no cut that far is selectable at all.
    let events = pairs(20);
    let surface = project(&events).unwrap();
    let pinned = first_user_seq(&events);
    let envelope = events.iter().find(|event| event.seq == pinned).unwrap();

    let mut unpinned_estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);
    let unpinned = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        None,
        &mut unpinned_estimate,
    )
    .expect("the unpinned input still finds a boundary");
    assert!(
        unpinned.shadowed.contains(&envelope.id),
        "without a pin the first user message is folded"
    );

    let mut pinned_estimate =
        |shadowed: &[EventId], _first_kept: EventId| Some(10_000 - 500 * shadowed.len() as u64);
    let pinned_result = select_boundary(
        &events,
        &surface,
        &policy(),
        10_000,
        10_000,
        0,
        Some(pinned),
        &mut pinned_estimate,
    );
    assert_eq!(
        pinned_result,
        Err(BoundaryError::NoSafeBoundary),
        "no cut may land past the pinned envelope"
    );
}
