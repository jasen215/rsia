#![allow(dead_code, unused_imports)]
use rsia_core::goal::{
    Admission, AdmissionSkip, GOAL_ROUND_MESSAGE, GOAL_ROUND_PRODUCER, GoalUpdate, commit_round,
    decide_admission, decode_goal_update, goal_cleared_payload, goal_updated_payload,
    next_round_ticket, project_goal, settle_round,
};
use rsia_protocol::{
    Event, EventId, Goal, GoalId, GoalStatus, SessionEvent, SessionId, TurnEndReason, TurnId,
};

fn event(seq: u64, session: SessionId, event: SessionEvent) -> Event {
    Event {
        id: EventId::new(),
        session_id: session,
        seq,
        created_at: rsia_protocol::Timestamp::from_millis(1),
        event,
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
    }
}

fn goal(status: GoalStatus) -> Goal {
    Goal {
        goal_id: GoalId::new(),
        revision: 1,
        objective: "one".into(),
        status,
        max_rounds: 8,
        rounds_started: 0,
        token_budget: None,
        tokens_used: 0,
        created_at: 1,
        updated_at: 1,
        blocked_reason: None,
        completion_evidence: None,
    }
}

fn custom(goal: &Goal) -> SessionEvent {
    SessionEvent::Custom {
        kind: "goal.updated".into(),
        payload: goal_updated_payload(goal),
        display: false,
    }
}

#[test]
fn the_last_goal_snapshot_wins_and_clear_is_absence() {
    let session = SessionId::new();
    let first = goal(GoalStatus::Active);
    let mut second = first.clone();
    second.revision = 2;
    second.rounds_started = 1;
    let events = vec![
        event(1, session, custom(&first)),
        event(2, session, custom(&second)),
    ];
    assert_eq!(project_goal(&events), Some(second));

    let mut cleared = events;
    cleared.push(event(
        3,
        session,
        SessionEvent::Custom {
            kind: "goal.updated".into(),
            payload: goal_cleared_payload(),
            display: false,
        },
    ));
    assert_eq!(project_goal(&cleared), None);
}

#[test]
fn a_mixed_session_stream_and_undecodable_payloads_are_rejected() {
    let session = SessionId::new();
    let other = SessionId::new();
    let goal = goal(GoalStatus::Active);
    let events = vec![
        event(1, other, custom(&goal)),
        event(
            2,
            session,
            SessionEvent::Custom {
                kind: "goal.updated".into(),
                payload: serde_json::json!({"status": 7}),
                display: false,
            },
        ),
    ];
    assert_eq!(project_goal(&events), None);
}

#[test]
fn the_round_trigger_is_kernel_owned() {
    assert_eq!(GOAL_ROUND_PRODUCER, "kernel:goal");
    assert_eq!(GOAL_ROUND_MESSAGE, "[auto] Continue the active goal.");
}

#[test]
fn cleared_is_recognized_before_goal_decoding() {
    assert_eq!(
        decode_goal_update(&goal_cleared_payload()),
        Some(GoalUpdate::Cleared)
    );
}

#[test]
fn admission_requires_enabled_active_idle_and_budget() {
    let active = goal(GoalStatus::Active);
    assert_eq!(
        decide_admission(Some(&active), true, false, false),
        Admission::Start { round: 1 }
    );
    assert_eq!(
        decide_admission(Some(&active), false, false, false),
        Admission::Skip(AdmissionSkip::Disabled)
    );
    assert_eq!(
        decide_admission(None, true, false, false),
        Admission::Skip(AdmissionSkip::NoGoal)
    );
    assert_eq!(
        decide_admission(Some(&active), true, true, false),
        Admission::Skip(AdmissionSkip::Busy)
    );
    assert_eq!(
        decide_admission(Some(&active), true, false, true),
        Admission::Skip(AdmissionSkip::QueuedInput)
    );
    let mut exhausted = active.clone();
    exhausted.rounds_started = exhausted.max_rounds;
    assert_eq!(
        decide_admission(Some(&exhausted), true, false, false),
        Admission::Skip(AdmissionSkip::RoundsExhausted)
    );
    let mut budget = active.clone();
    budget.token_budget = Some(10);
    budget.tokens_used = 10;
    assert_eq!(
        decide_admission(Some(&budget), true, false, false),
        Admission::Skip(AdmissionSkip::TokenBudgetExhausted)
    );
}

#[test]
fn a_stale_ticket_does_not_increment_the_round() {
    let goal = goal(GoalStatus::Active);
    let ticket = next_round_ticket(&goal, TurnId::new());
    let mut changed = goal.clone();
    changed.revision = 2;
    assert_eq!(commit_round(&changed, &ticket, 9), None);
    let committed = commit_round(&goal, &ticket, 9).expect("the ticket matches");
    assert_eq!(committed.rounds_started, 1);
    assert_eq!(committed.revision, 2);
    assert_eq!(committed.updated_at, 9);
}

#[test]
fn a_completed_round_continues_and_counts_usage() {
    let active = goal(GoalStatus::Active);
    let continued = settle_round(&active, TurnEndReason::Completed, 7, 9).expect("active settles");
    assert_eq!(continued.status, GoalStatus::Active);
    assert_eq!(continued.tokens_used, 7);
    assert_eq!(continued.revision, 2);
    assert_eq!(continued.updated_at, 9);

    for terminal in [GoalStatus::Blocked, GoalStatus::Paused] {
        assert_eq!(
            settle_round(&goal(terminal), TurnEndReason::Completed, 1, 2),
            None,
            "a terminal goal settles nothing"
        );
    }
}

#[test]
fn the_settlement_table_is_first_match_and_never_retries() {
    let active = goal(GoalStatus::Active);
    assert_eq!(
        settle_round(&active, TurnEndReason::Cancelled, 0, 2)
            .unwrap()
            .status,
        GoalStatus::Paused
    );
    let failed = settle_round(&active, TurnEndReason::Failed, 0, 2).unwrap();
    assert_eq!(failed.status, GoalStatus::Blocked);
    assert_eq!(failed.blocked_reason.as_deref(), Some("failed"));
    let forked = settle_round(&active, TurnEndReason::Forked, 0, 2).unwrap();
    assert_eq!(forked.blocked_reason.as_deref(), Some("forked"));
    let budget = settle_round(&active, TurnEndReason::BudgetExceeded, 0, 2).unwrap();
    assert_eq!(budget.blocked_reason.as_deref(), Some("budget"));

    let mut spent = active.clone();
    spent.max_rounds = 1;
    spent.rounds_started = 1;
    spent.token_budget = Some(5);
    spent.tokens_used = 5;
    let ended = settle_round(&spent, TurnEndReason::Completed, 1, 2).unwrap();
    assert_eq!(ended.status, GoalStatus::Blocked);
    assert_eq!(
        ended.blocked_reason.as_deref(),
        Some("budget"),
        "budget outranks the round limit"
    );

    let mut rounds = active.clone();
    rounds.max_rounds = 1;
    rounds.rounds_started = 1;
    let ended = settle_round(&rounds, TurnEndReason::Completed, 1, 2).unwrap();
    assert_eq!(ended.blocked_reason.as_deref(), Some("round_limit"));

    let complete = goal(GoalStatus::Complete);
    assert_eq!(
        settle_round(&complete, TurnEndReason::Completed, 1, 2),
        None
    );
}
