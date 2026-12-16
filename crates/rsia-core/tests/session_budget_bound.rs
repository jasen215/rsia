#![allow(dead_code, unused_imports)]
//! p59.1 AC-10: one call may overshoot, but the overshoot is bounded.
//!
//! The Session budget is checked at the four turn checkpoints, never mid-stream
//! (spec 59.1 §3 "不做流中硬停"). The guarantee is therefore not "never exceed"
//! but "exceed by at most one call, then stop". These tests pin that bound so a
//! future change that quietly drops the post-call check is caught here.

use rsia_core::turn::{SessionUsage, session_limit_active};
use rsia_protocol::{Budget, TurnUsage};

fn turn(tokens_in: u64, tokens_out: u64) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in,
            tokens_out,
            ..Budget::default()
        },
        ..TurnUsage::default()
    }
}

#[test]
fn an_output_limit_leaves_the_remaining_output_for_the_next_request() {
    let limits = Budget {
        tokens_out: 100,
        ..Budget::default()
    };
    // Nothing used yet: the whole Session budget bounds one request.
    let fresh = SessionUsage::default();
    assert_eq!(fresh.output_cap(&limits, 65_536), 100);

    // 90 used, so the next request may ask for only the last 10.
    let spent = SessionUsage {
        budget: Budget {
            tokens_out: 90,
            ..Budget::default()
        },
        ..SessionUsage::default()
    };
    assert_eq!(spent.output_cap(&limits, 65_536), 10);
}

#[test]
fn the_model_ceiling_wins_when_it_is_below_the_session_remaining() {
    let limits = Budget {
        tokens_out: 100,
        ..Budget::default()
    };
    let fresh = SessionUsage::default();
    // AC-10: the bound is `min(session remaining, model ceiling)`, so the model
    // cap can only ever tighten a Session budget, never widen it.
    assert_eq!(fresh.output_cap(&limits, 4_096), 100);
    // And a model cap below the Session remaining is the binding one.
    assert_eq!(fresh.output_cap(&limits, 7), 7);
}

#[test]
fn an_exhausted_output_budget_asks_for_nothing() {
    let limits = Budget {
        tokens_out: 100,
        ..Budget::default()
    };
    let spent = SessionUsage {
        budget: Budget {
            tokens_out: 100,
            ..Budget::default()
        },
        ..SessionUsage::default()
    };
    // A zero cap is what stops the next call before the provider is reached.
    assert_eq!(spent.output_cap(&limits, 65_536), 0);
}

#[test]
fn a_zero_session_limit_keeps_the_model_ceiling_unbounded_by_the_session() {
    let fresh = SessionUsage::default();
    assert_eq!(fresh.output_cap(&Budget::default(), 65_536), 65_536);
}

#[test]
fn one_turn_over_the_input_limit_is_visible_at_the_next_checkpoint() {
    let limits = Budget {
        tokens_in: 100,
        ..Budget::default()
    };
    // A single call billed 250 input tokens against a 100 limit. The checkpoint
    // may only observe the overshoot after the fact, but it must observe it.
    let after_one_call: SessionUsage = SessionUsage::default().plus_turn(&turn(250, 0));
    assert_eq!(
        after_one_call.exceeded(&limits).map(|d| d.as_str()),
        Some("tokens_in")
    );

    // The bound is one call: had the turn stopped at the limit, the next
    // checkpoint would still see exactly the overshooted call, not a growing gap.
    let after_second_call = after_one_call.plus_turn(&turn(0, 0));
    assert_eq!(
        after_second_call.exceeded(&limits).map(|d| d.as_str()),
        Some("tokens_in")
    );
}

#[test]
fn a_budget_without_an_enforced_dimension_is_not_active() {
    // §4.3 rule 2: a dimension with no producer is never enforced, so
    // configuring only `cost_micros` must not arm the Session checkpoints.
    let unsupported = Budget {
        cost_micros: 1_000,
        ..Budget::default()
    };
    assert!(!session_limit_active(&unsupported));
    assert!(session_limit_active(&Budget {
        tokens_in: 1,
        ..Budget::default()
    }));
}
