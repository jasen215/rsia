#![allow(dead_code, unused_imports)]
use rsia_core::config::GoalConfig;
use rsia_core::tools::goal::{
    GoalCreateArgs, GoalCreateError, GoalRejected, GoalRejectedReason, GoalToolFacts,
    GoalUpdateArgs, conflict_json, goal_create_spec, goal_read_spec, goal_update_spec,
    rejection_json, validate_create, validate_update,
};
use rsia_protocol::{Goal, GoalId, GoalStatus};

#[test]
fn overlong_evidence_and_blocked_reason_are_rejected_at_decode() {
    let evidence = serde_json::json!({
        "status": "complete",
        "evidence": "x".repeat(2_001),
    });
    assert!(
        serde_json::from_value::<GoalUpdateArgs>(evidence).is_err(),
        "evidence over 2000 characters is rejected"
    );
    let reason = serde_json::json!({
        "status": "blocked",
        "blocked_reason": "x".repeat(501),
    });
    assert!(
        serde_json::from_value::<GoalUpdateArgs>(reason).is_err(),
        "blocked_reason over 500 characters is rejected"
    );
    let at_cap = serde_json::json!({
        "status": "complete",
        "evidence": "x".repeat(2_000),
    });
    assert!(
        serde_json::from_value::<GoalUpdateArgs>(at_cap).is_ok(),
        "the cap itself is accepted"
    );
}

fn goal(status: GoalStatus) -> Goal {
    Goal {
        goal_id: GoalId::new(),
        revision: 1,
        objective: "ship".into(),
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

fn facts(input_is_user: bool, goal_round: bool) -> GoalToolFacts {
    GoalToolFacts {
        input_is_user,
        goal_round,
    }
}

#[test]
fn the_three_specs_carry_the_frozen_names_and_output_caps() {
    let create = goal_create_spec();
    assert_eq!(create.id.as_str(), "goal.create");
    assert_eq!(create.name, "goal_create");
    assert_eq!(create.max_output_bytes, 4096);
    assert_eq!(goal_read_spec().id.as_str(), "goal.read");
    assert_eq!(goal_read_spec().max_output_bytes, 8192);
    assert_eq!(goal_update_spec().id.as_str(), "goal.update");
    assert_eq!(goal_update_spec().max_output_bytes, 8192);
}

#[test]
fn goal_update_accepts_no_objective_and_lists_active() {
    let schema = goal_update_spec().schema;
    assert!(schema["properties"].get("objective").is_none());
    assert_eq!(
        schema["properties"]["status"]["enum"],
        serde_json::json!(["complete", "blocked", "paused", "active"])
    );
    assert_eq!(schema["additionalProperties"], false);
}

#[test]
fn create_conflicts_only_with_a_non_terminal_goal() {
    let args = GoalCreateArgs {
        objective: " new ".into(),
        max_rounds: None,
        token_budget: None,
    };
    assert_eq!(validate_create(None, &args), Ok("new".into()));
    for status in [GoalStatus::Active, GoalStatus::Paused, GoalStatus::Blocked] {
        assert!(matches!(
            validate_create(Some(&goal(status)), &args),
            Err(GoalCreateError::Conflict(_))
        ));
    }
    assert!(validate_create(Some(&goal(GoalStatus::Complete)), &args).is_ok());
    assert!(matches!(
        validate_create(
            None,
            &GoalCreateArgs {
                objective: "  ".into(),
                max_rounds: None,
                token_budget: None
            }
        ),
        Err(GoalCreateError::Rejected(_))
    ));
}

#[test]
fn complete_requires_non_blank_evidence() {
    let goal = goal(GoalStatus::Active);
    let config = GoalConfig::default();
    let args = GoalUpdateArgs {
        status: GoalStatus::Complete,
        evidence: Some(" ".into()),
        blocked_reason: None,
    };
    assert_eq!(
        validate_update(&goal, &args, facts(true, false), &config, 2)
            .unwrap_err()
            .reason,
        GoalRejectedReason::EvidenceRequired
    );
    let args = GoalUpdateArgs {
        status: GoalStatus::Complete,
        evidence: Some("tests pass".into()),
        blocked_reason: None,
    };
    let updated = validate_update(&goal, &args, facts(true, false), &config, 2).unwrap();
    assert_eq!(updated.status, GoalStatus::Complete);
    assert_eq!(updated.completion_evidence.as_deref(), Some("tests pass"));
    assert_eq!(updated.revision, 2);
}

#[test]
fn blocked_threshold_applies_only_in_a_goal_round() {
    let mut goal = goal(GoalStatus::Active);
    goal.rounds_started = 1;
    let config = GoalConfig::default(); // blocked_after_rounds = 3
    let args = GoalUpdateArgs {
        status: GoalStatus::Blocked,
        evidence: None,
        blocked_reason: Some("stuck".into()),
    };
    let rejected = validate_update(&goal, &args, facts(false, true), &config, 2).unwrap_err();
    assert_eq!(rejected.reason, GoalRejectedReason::BlockedTooEarly);
    assert_eq!(rejected.remaining, Some(2));
    assert!(
        validate_update(&goal, &args, facts(true, false), &config, 2).is_ok(),
        "a user turn is never threshold-checked"
    );
}

#[test]
fn paused_and_active_require_a_user_turn() {
    let current = goal(GoalStatus::Active);
    let config = GoalConfig::default();
    let paused = GoalUpdateArgs {
        status: GoalStatus::Paused,
        evidence: None,
        blocked_reason: None,
    };
    assert_eq!(
        validate_update(&current, &paused, facts(false, true), &config, 2)
            .unwrap_err()
            .reason,
        GoalRejectedReason::RequiresUserTurn
    );
    assert!(validate_update(&current, &paused, facts(true, false), &config, 2).is_ok());

    let mut paused_goal = current.clone();
    paused_goal.status = GoalStatus::Paused;
    let active = GoalUpdateArgs {
        status: GoalStatus::Active,
        evidence: None,
        blocked_reason: None,
    };
    assert!(validate_update(&paused_goal, &active, facts(true, false), &config, 2).is_ok());
    let terminal = GoalUpdateArgs {
        status: GoalStatus::Active,
        evidence: None,
        blocked_reason: None,
    };
    assert_eq!(
        validate_update(
            &goal(GoalStatus::Complete),
            &terminal,
            facts(true, false),
            &config,
            2
        )
        .unwrap_err()
        .reason,
        GoalRejectedReason::TerminalGoal
    );
    let mut exhausted = current;
    exhausted.rounds_started = exhausted.max_rounds;
    exhausted.status = GoalStatus::Blocked;
    assert_eq!(
        validate_update(&exhausted, &terminal, facts(true, false), &config, 2)
            .unwrap_err()
            .reason,
        GoalRejectedReason::RoundsExhausted
    );
}

#[test]
fn complete_is_terminal_for_every_other_target() {
    let config = GoalConfig::default();
    let complete = goal(GoalStatus::Complete);
    let blocked = GoalUpdateArgs {
        status: GoalStatus::Blocked,
        evidence: None,
        blocked_reason: Some("stuck".into()),
    };
    let paused = GoalUpdateArgs {
        status: GoalStatus::Paused,
        evidence: None,
        blocked_reason: None,
    };
    for args in [blocked, paused] {
        assert_eq!(
            validate_update(&complete, &args, facts(true, false), &config, 2)
                .unwrap_err()
                .reason,
            GoalRejectedReason::TerminalGoal
        );
    }
}

#[test]
fn create_args_reject_out_of_range_limits_at_decode() {
    for value in [
        serde_json::json!({"objective": "x", "max_rounds": 0}),
        serde_json::json!({"objective": "x", "max_rounds": 101}),
        serde_json::json!({"objective": "x", "max_rounds": 4_000_000_000_u64}),
        serde_json::json!({"objective": "x", "token_budget": 0}),
    ] {
        assert!(
            serde_json::from_value::<GoalCreateArgs>(value.clone()).is_err(),
            "{value} must fail decode"
        );
    }
    for value in [
        serde_json::json!({"objective": "x"}),
        serde_json::json!({"objective": "x", "max_rounds": 1}),
        serde_json::json!({"objective": "x", "max_rounds": 100}),
        serde_json::json!({"objective": "x", "token_budget": 1}),
    ] {
        assert!(
            serde_json::from_value::<GoalCreateArgs>(value.clone()).is_ok(),
            "{value} must decode"
        );
    }
}

#[test]
fn rejection_and_conflict_payloads_are_frozen() {
    let rejected = GoalRejected::new(GoalRejectedReason::BlockedTooEarly, Some(2));
    assert_eq!(
        rejection_json(&rejected),
        r#"{"error":"goal_rejected","reason":"blocked_too_early","remaining":2}"#
    );
    let no_remaining = GoalRejected::new(GoalRejectedReason::EvidenceRequired, None);
    assert_eq!(
        rejection_json(&no_remaining),
        r#"{"error":"goal_rejected","reason":"evidence_required"}"#
    );

    let payload: serde_json::Value =
        serde_json::from_str(&conflict_json(&goal(GoalStatus::Active))).unwrap();
    assert_eq!(payload["error"], "goal_conflict");
    assert_eq!(payload["current"]["objective"], "ship");
    assert_eq!(payload["current"]["status"], "active");
}
