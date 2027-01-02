#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    CUSTOM_KIND_WHITELIST, GOAL_UPDATED_KIND, Goal, GoalId, GoalStatus, Method, MethodKind,
};

fn goal() -> Goal {
    Goal {
        goal_id: GoalId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        revision: 1,
        objective: "ship the driver".into(),
        status: GoalStatus::Active,
        max_rounds: 8,
        rounds_started: 0,
        token_budget: None,
        tokens_used: 0,
        created_at: 1_760_000_000_000,
        updated_at: 1_760_000_000_000,
        blocked_reason: None,
        completion_evidence: None,
    }
}

#[test]
fn goal_serializes_with_snake_case_status_and_omits_absent_optionals() {
    let value = serde_json::to_value(goal()).unwrap();
    assert_eq!(value["status"], "active");
    assert!(value.get("token_budget").is_none());
    assert!(value.get("blocked_reason").is_none());
    assert_eq!(serde_json::from_value::<Goal>(value).unwrap(), goal());
}

#[test]
fn goal_updated_is_a_displayable_known_kind() {
    assert!(CUSTOM_KIND_WHITELIST.contains(&GOAL_UPDATED_KIND));
}

#[test]
fn the_two_goal_methods_are_in_the_frozen_table() {
    let get = Method::find("session.goal.get").expect("the get row exists");
    assert_eq!(get.kind, MethodKind::Query);
    assert_eq!(get.result_type, "Option<Goal>");
    let clear = Method::find("session.goal.clear").expect("the clear row exists");
    assert_eq!(clear.kind, MethodKind::Command);
    assert_eq!(clear.result_type, "Ack");
}
