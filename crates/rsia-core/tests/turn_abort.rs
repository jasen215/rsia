#![allow(dead_code, unused_imports)]
//! Abort causes and the budget-dimension check (p39 turn cancel and budget
//! abort), free of any runtime.

use std::thread;

use rsia_core::turn::{AbortCause, AbortCell, BudgetDimension, exceeded_dimension};
use rsia_protocol::{Budget, TurnEndReason};

#[test]
fn rank_and_end_reason_match_the_spec_table() {
    assert_eq!(AbortCause::Estop.rank(), 3);
    assert_eq!(AbortCause::Shutdown.rank(), 2);
    assert_eq!(AbortCause::BudgetExceeded.rank(), 1);
    assert_eq!(AbortCause::UserCancel.rank(), 0);
    assert_eq!(
        AbortCause::BudgetExceeded.end_reason(),
        TurnEndReason::BudgetExceeded
    );
    assert_eq!(
        AbortCause::UserCancel.end_reason(),
        TurnEndReason::Cancelled
    );
    assert_eq!(AbortCause::Estop.end_reason(), TurnEndReason::Cancelled);
    assert_eq!(AbortCause::Shutdown.end_reason(), TurnEndReason::Cancelled);
}

#[test]
fn a_new_cell_has_no_cause_and_an_uncancelled_token() {
    let cell = AbortCell::new();
    assert_eq!(cell.cause(), None);
    assert!(!cell.token().is_cancelled());
}

#[test]
fn raise_is_monotonic_and_cancels_the_shared_token() {
    let cell = AbortCell::new();
    let clone = cell.clone();
    let token = cell.token();
    cell.raise(AbortCause::UserCancel);
    assert_eq!(cell.cause(), Some(AbortCause::UserCancel));
    assert!(token.is_cancelled());
    cell.raise(AbortCause::BudgetExceeded);
    assert_eq!(clone.cause(), Some(AbortCause::BudgetExceeded));
    cell.raise(AbortCause::UserCancel); // lower rank: ignored
    assert_eq!(cell.cause(), Some(AbortCause::BudgetExceeded));
    cell.raise(AbortCause::Estop);
    assert_eq!(cell.cause(), Some(AbortCause::Estop));
}

#[test]
fn concurrent_raises_converge_on_the_highest_rank() {
    let cell = AbortCell::new();
    let token = cell.token();

    let handles: Vec<_> = (0..8)
        .map(|i| {
            let cell = cell.clone();
            thread::spawn(move || {
                // Each thread raises every cause, shuffled by its index.
                let causes = [
                    AbortCause::UserCancel,
                    AbortCause::BudgetExceeded,
                    AbortCause::Shutdown,
                    AbortCause::Estop,
                ];
                for j in 0..causes.len() {
                    cell.raise(causes[(i + j) % causes.len()]);
                }
            })
        })
        .collect();

    for handle in handles {
        handle.join().unwrap();
    }

    assert_eq!(cell.cause(), Some(AbortCause::Estop));
    assert!(token.is_cancelled());
}

#[test]
fn exceeded_dimension_ignores_zero_and_uses_inclusive_comparison() {
    let zero = Budget::default();
    let limits = Budget {
        tokens_out: 10,
        tool_calls: 2,
        wall_time_ms: 1_000,
        ..Budget::default()
    };
    let used = Budget {
        tokens_out: 9,
        tool_calls: 1,
        wall_time_ms: 999,
        ..Budget::default()
    };
    assert_eq!(exceeded_dimension(&limits, &used), None);
    assert_eq!(
        exceeded_dimension(
            &zero,
            &Budget {
                tokens_out: u64::MAX,
                ..Budget::default()
            }
        ),
        None
    );
    assert_eq!(
        exceeded_dimension(
            &limits,
            &Budget {
                tool_calls: 2,
                ..used
            }
        ),
        Some(BudgetDimension::ToolCalls)
    );
    assert_eq!(
        exceeded_dimension(
            &limits,
            &Budget {
                wall_time_ms: 1_000,
                ..used
            }
        ),
        Some(BudgetDimension::WallTimeMs)
    );
    assert_eq!(
        exceeded_dimension(
            &limits,
            &Budget {
                tokens_out: 10,
                ..used
            }
        ),
        Some(BudgetDimension::TokensOut)
    );
}
