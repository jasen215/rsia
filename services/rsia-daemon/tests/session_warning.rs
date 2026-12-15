#![allow(dead_code, unused_imports)]
//! p59 §3.5/§5 rule 7: threshold dedupe keyed by (session, dimension).

use rsia_core::turn::{BudgetWarning, SessionBudgetDimension};
use rsia_daemon::turn::SessionWarningTracker;
use rsia_protocol::SessionId;

#[test]
fn the_threshold_warns_once_per_dimension_and_limit() {
    let tracker = SessionWarningTracker::new();
    let session = SessionId::new();
    let dim = SessionBudgetDimension::TokensIn;
    assert_eq!(tracker.evaluate(session, dim, 100, 79), None);
    assert_eq!(
        tracker.evaluate(session, dim, 100, 80),
        Some(BudgetWarning {
            dimension: dim,
            used: 80,
            limit: 100,
            threshold_percent: 80
        })
    );
    assert_eq!(
        tracker.evaluate(session, dim, 100, 90),
        None,
        "same limit is deduped"
    );
}

#[test]
fn a_limit_change_reallows_a_warning_including_a_to_b_to_a() {
    let tracker = SessionWarningTracker::new();
    let session = SessionId::new();
    let dim = SessionBudgetDimension::ToolCalls;
    assert!(tracker.evaluate(session, dim, 100, 80).is_some());
    assert!(
        tracker.evaluate(session, dim, 200, 80).is_none(),
        "80 is below 80% of 200"
    );
    assert!(
        tracker.evaluate(session, dim, 100, 80).is_some(),
        "returning to A warns again"
    );
}

#[test]
fn zero_and_producer_less_dimensions_never_warn() {
    let tracker = SessionWarningTracker::new();
    let session = SessionId::new();
    assert_eq!(
        tracker.evaluate(session, SessionBudgetDimension::TokensOut, 0, 1_000),
        None
    );
    for dim in [
        SessionBudgetDimension::NetworkBytes,
        SessionBudgetDimension::SandboxFuel,
        SessionBudgetDimension::SandboxMemoryBytes,
        SessionBudgetDimension::CostMicros,
    ] {
        assert_eq!(tracker.evaluate(session, dim, 1, 1_000), None);
    }
}

#[test]
fn dropping_a_limit_clears_the_dedupe_marker() {
    let tracker = SessionWarningTracker::new();
    let session = SessionId::new();
    let dim = SessionBudgetDimension::WallTimeMs;
    assert!(tracker.evaluate(session, dim, 100, 80).is_some());
    assert_eq!(tracker.evaluate(session, dim, 0, 80), None);
    assert!(
        tracker.evaluate(session, dim, 100, 80).is_some(),
        "marker was cleared"
    );
}
