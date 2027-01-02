#![allow(dead_code, unused_imports)]
//! The `GoalRound` snapshot segment (spec 144 §3.7).

use rsia_core::context::contributors::GoalRoundContributor;
use rsia_core::context::goal_round::render_goal_round;
use rsia_core::context::render::render_snapshot;
use rsia_core::goal::{goal_updated_payload, project_goal};
use rsia_extension::{
    BudgetClass, ContextContributor, ContextRequest, Segment, SegmentChannel, SegmentKind,
};
use rsia_protocol::{
    Event, EventId, Goal, GoalId, GoalStatus, PresetId, SessionEvent, SessionId, Timestamp, TurnId,
    WorkspaceId,
};

fn request() -> ContextRequest {
    ContextRequest::new(
        SessionId::new(),
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )
}

#[test]
fn goal_round_is_a_snapshot_kind_at_940() {
    assert_eq!(SegmentKind::GoalRound.channel(), SegmentChannel::Snapshot);
    assert_eq!(SegmentKind::GoalRound.order(), 940);
}

#[test]
fn goal_round_renders_without_any_todo_item() {
    let segments = vec![
        Segment::new(
            SegmentKind::ActiveTodos,
            "active_todos",
            "",
            70,
            BudgetClass::Compressible,
            true,
        ),
        Segment::new(
            SegmentKind::GoalRound,
            "goal_round",
            "objective: \"ship it\"",
            65,
            BudgetClass::Compressible,
            true,
        ),
    ];
    let text = render_snapshot(&segments);
    assert!(text.contains("# Goal round\n\nobjective: \"ship it\""));
    assert!(
        !text.contains("# Active todos"),
        "an empty todo list emits no segment"
    );
}

#[test]
fn goal_round_sorts_before_active_todos() {
    let segments = vec![
        Segment::new(
            SegmentKind::ActiveTodos,
            "active_todos",
            "- [pending] a",
            70,
            BudgetClass::Compressible,
            true,
        ),
        Segment::new(
            SegmentKind::GoalRound,
            "goal_round",
            "goal body",
            65,
            BudgetClass::Compressible,
            true,
        ),
    ];
    let text = render_snapshot(&segments);
    assert!(text.find("# Goal round").unwrap() < text.find("# Active todos").unwrap());
}

#[test]
fn an_absent_goal_round_contributes_no_segment() {
    let contributor = GoalRoundContributor::new(None);
    let segments = contributor
        .contribute(&request())
        .expect("the goal round contributor cannot fail");
    assert!(segments.is_empty(), "no round means no segment");
}

#[test]
fn a_present_goal_round_contributes_one_compressible_segment() {
    let contributor = GoalRoundContributor::new(Some("goal body".to_owned()));
    assert_eq!(contributor.priority(), 65);

    let segments = contributor
        .contribute(&request())
        .expect("the goal round contributor cannot fail");
    assert_eq!(segments.len(), 1);
    let segment = &segments[0];
    assert_eq!(segment.kind, SegmentKind::GoalRound);
    assert_eq!(segment.kind.order(), 940);
    assert_eq!(segment.priority, 65);
    assert_eq!(segment.budget_class, BudgetClass::Compressible);
}

fn goal_event(seq: u64, session: SessionId, rounds_started: u32) -> Event {
    let goal = Goal {
        goal_id: GoalId::new(),
        revision: u64::from(rounds_started) + 1,
        objective: "ship it".into(),
        status: GoalStatus::Active,
        max_rounds: 8,
        rounds_started,
        token_budget: None,
        tokens_used: 0,
        created_at: 1,
        updated_at: 1,
        blocked_reason: None,
        completion_evidence: None,
    };
    Event {
        id: EventId::new(),
        session_id: session,
        seq,
        created_at: Timestamp::from_millis(1),
        event: SessionEvent::Custom {
            kind: "goal.updated".into(),
            payload: goal_updated_payload(&goal),
            display: false,
        },
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
    }
}

/// Renders one snapshot exactly the way a model call does after a compaction:
/// the summary segment and a GoalRound body rebuilt from the event log.
fn compacted_snapshot(events: &[Event], summary: &str) -> String {
    let goal = project_goal(events).expect("the log holds a goal");
    let body = render_goal_round(&goal, 3, 2_048).expect("the body fits the budget");
    let segments = vec![
        Segment::new(
            SegmentKind::CompactionSummary,
            "compaction_summary",
            summary,
            20,
            BudgetClass::Compressible,
            true,
        ),
        Segment::new(
            SegmentKind::GoalRound,
            "goal_round",
            body,
            65,
            BudgetClass::Compressible,
            true,
        ),
    ];
    render_snapshot(&segments)
}

#[test]
fn a_compacted_snapshot_renders_the_current_round_and_shadows_the_old_one() {
    let session = SessionId::new();
    let mut events = vec![goal_event(1, session, 1)];
    let summary = "the session so far";

    let first = compacted_snapshot(&events, summary);
    assert!(first.contains("rounds: 1/8 used, 7 remaining"), "{first}");
    assert!(first.contains(summary), "the summary stays in the snapshot");

    events.push(goal_event(2, session, 2));
    let second = compacted_snapshot(&events, summary);
    assert!(second.contains("rounds: 2/8 used, 6 remaining"), "{second}");
    assert!(
        !second.contains("rounds: 1/8 used"),
        "the old round is not replayed from history"
    );
    assert!(second.contains(summary), "the summary still stays");
}
