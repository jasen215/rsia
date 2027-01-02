#![allow(dead_code, unused_imports)]
//! Session-level usage aggregation and the warning threshold (spec 59 §3).

use rsia_core::turn::{
    SessionBudgetDimension, SessionUsage, TURN_USAGE_SCHEMA, TurnUsageEnvelope, threshold_reached,
};
use rsia_protocol::{Budget, TurnUsage};

fn usage(
    tokens_in: u64,
    tokens_out: u64,
    tool_calls: u32,
    memory: u64,
    estimated: bool,
) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            tokens_out,
            tool_calls,
            sandbox_memory_bytes: memory,
            ..Budget::default()
        },
        cache_read_tokens: Some(1),
        cache_write_tokens: Some(2),
        reasoning_tokens: None,
        attempts: 0,
        estimated,
    }
}

#[test]
fn three_turns_fold_to_their_sum_and_count_completed() {
    let values = vec![
        usage(10, 1, 1, 100, false),
        usage(20, 2, 2, 300, true),
        usage(30, 3, 3, 200, false),
    ];
    let total = SessionUsage::from_turn_values(&values, false);
    assert_eq!(total.budget.tokens_in, 60);
    assert_eq!(total.budget.tokens_out, 6);
    assert_eq!(total.budget.tool_calls, 6);
    assert_eq!(total.completed_turns, 3);
    assert_eq!(total.estimated_turns, 1);
    assert_eq!(total.cache_read_tokens, Some(3));
    assert!(!total.degraded);
}

#[test]
fn sandbox_memory_folds_to_the_peak_not_the_total() {
    let values = vec![usage(0, 0, 0, 100, false), usage(0, 0, 0, 900, false)];
    let total = SessionUsage::from_turn_values(&values, false);
    assert_eq!(total.budget.sandbox_memory_bytes, 900);
}

#[test]
fn the_threshold_is_inclusive_and_does_not_overflow() {
    assert!(!threshold_reached(79, 100));
    assert!(threshold_reached(80, 100));
    assert!(threshold_reached(81, 100));
    assert!(!threshold_reached(0, 0), "zero limit means unlimited");
    assert!(threshold_reached(u64::MAX, u64::MAX));
}

#[test]
fn dimensions_map_to_their_budget_fields_and_wire_names() {
    assert_eq!(SessionBudgetDimension::TokensIn.as_str(), "tokens_in");
    assert_eq!(
        SessionBudgetDimension::SandboxMemoryBytes.as_str(),
        "sandbox_memory_bytes"
    );
    assert_eq!(
        SessionBudgetDimension::ALL.map(SessionBudgetDimension::as_str),
        [
            "tokens_in",
            "tokens_out",
            "wall_time_ms",
            "tool_calls",
            "network_bytes",
            "sandbox_fuel",
            "sandbox_memory_bytes",
            "cost_micros",
        ]
    );
    assert_eq!(
        SessionBudgetDimension::ALERTABLE.map(SessionBudgetDimension::as_str),
        ["tokens_in", "tokens_out", "wall_time_ms", "tool_calls"]
    );
    for dimension in SessionBudgetDimension::ALL {
        assert_eq!(
            dimension.alertable(),
            SessionBudgetDimension::ALERTABLE.contains(&dimension)
        );
    }
    let total = SessionUsage::from_turn_values([&usage(7, 8, 9, 10, false)], false);
    assert_eq!(SessionBudgetDimension::TokensIn.used(&total), 7);
    assert_eq!(SessionBudgetDimension::ToolCalls.used(&total), 9);
    let limits = Budget {
        tokens_in: 70,
        ..Budget::default()
    };
    assert_eq!(SessionBudgetDimension::TokensIn.limit(&limits), 70);
}

#[test]
fn plus_turn_adds_one_turn_for_the_checkpoint_view() {
    let committed = SessionUsage::from_turn_values([&usage(10, 1, 1, 500, false)], false);
    let view = committed.plus_turn(&usage(5, 2, 3, 100, true));
    assert_eq!(view.budget.tokens_in, 15);
    assert_eq!(view.budget.tool_calls, 4);
    assert_eq!(view.budget.sandbox_memory_bytes, 500);
    assert_eq!(view.completed_turns, 2);
    assert_eq!(view.estimated_turns, 1);
}

#[test]
fn the_envelope_uses_the_versioned_schema() {
    let wrapped = TurnUsageEnvelope::new(&usage(1, 2, 3, 4, false));
    assert_eq!(wrapped.schema, TURN_USAGE_SCHEMA);
    let json = serde_json::to_value(&wrapped).expect("encode");
    assert_eq!(json["schema"], "rsia.turn-usage/v2");
    assert_eq!(json["usage"]["budget"]["tokens_in"], 1);
}

fn usage_with_cache(
    tokens_in: u64,
    tokens_out: u64,
    read: Option<u64>,
    write: Option<u64>,
) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            tokens_out,
            ..Default::default()
        },
        cache_read_tokens: read,
        cache_write_tokens: write,
        reasoning_tokens: None,
        attempts: 0,
        estimated: false,
    }
}

#[test]
fn a_single_unknown_turn_makes_the_session_cache_unknown() {
    let known = usage_with_cache(10, 20, Some(3), Some(4));
    let unknown = usage_with_cache(10, 20, None, Some(4));
    let one = SessionUsage::default().plus_turn(&known);
    assert_eq!(one.cache_read_tokens, Some(3));
    assert_eq!(one.cache_write_tokens, Some(4));
    let two = one.plus_turn(&unknown);
    assert_eq!(two.cache_read_tokens, None);
    assert_eq!(two.cache_write_tokens, Some(8));
}
