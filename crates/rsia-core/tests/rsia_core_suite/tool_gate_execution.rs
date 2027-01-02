#![allow(dead_code, unused_imports)]
//! p45 acceptance for the execution deadline, partial output, cancellation,
//! and late-result handling (spec 45 §5): an extension that ignores cancel
//! still times out at the deadline, cancellation during execution is not an
//! approval denial, and the approval wait counts against the turn wall clock.

use crate::support;

use std::task::Poll;
use std::time::Duration;

use rsia_core::tools::policy::{DispatchBudget, PolicyError, ToolGateOutcome};
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_extension::{Capability, Limits};
use rsia_protocol::{ApprovalPolicy, ErrorCode};
use support::gate_fixtures::{
    fake_deps, fake_slow_deps, invocation, invocation_with_caps, invocation_with_spec,
};
use support::policy::{gate_deps_with_budget, spec};
use support::poll_once;

#[test]
fn an_extension_that_ignores_cancel_still_times_out() {
    let deps = fake_slow_deps("partial output");
    let abort = AbortCell::new();
    let inv = invocation_with_spec(
        spec("shell.exec", 100, vec![Capability::ToolInvoke]),
        vec![Capability::ToolInvoke],
        ApprovalPolicy::Never,
    );
    let mut future = Box::pin(deps.call(inv, &abort));
    assert!(poll_once(&mut future).is_pending());
    deps.clock.advance(Duration::from_millis(100));
    let outcome = poll_once(&mut future);
    let Poll::Ready(ToolGateOutcome::Failed(failure)) = outcome else {
        panic!("must time out")
    };
    assert_eq!(failure.code, ErrorCode::ToolTimeout);
    assert_eq!(failure.details["partial_output"], "partial output");
    assert_eq!(deps.observer.late_drops(), 1);
}

#[test]
fn cancellation_during_execution_is_not_reported_as_approval_denied() {
    let deps = fake_slow_deps("");
    let abort = AbortCell::new();
    let mut future = Box::pin(deps.call(
        invocation_with_caps(
            "shell.exec",
            vec![Capability::ToolInvoke],
            vec![Capability::ToolInvoke],
            ApprovalPolicy::Never,
            serde_json::json!({}),
        ),
        &abort,
    ));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::UserCancel);
    assert_eq!(
        poll_once(&mut future),
        Poll::Ready(ToolGateOutcome::Aborted(AbortCause::UserCancel))
    );
}

#[test]
fn approval_wait_time_is_counted_against_the_turn_wall_clock() {
    let deps = fake_deps();
    let abort = AbortCell::new();
    let mut inv = invocation_with_caps(
        "fs.write",
        vec![Capability::FsWrite],
        vec![Capability::FsRead, Capability::FsWrite],
        ApprovalPolicy::Ask,
        serde_json::json!({"force_write": true}),
    );
    inv.turn_limits = Limits::new(100, 0);
    let mut future = Box::pin(deps.call(inv, &abort));
    assert!(poll_once(&mut future).is_pending());
    deps.clock.advance(Duration::from_millis(100));
    let Poll::Ready(ToolGateOutcome::Failed(failure)) = poll_once(&mut future) else {
        panic!("must deny")
    };
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "cancelled");
    assert_eq!(deps.dispatch.calls(), 0);
}

#[tokio::test]
async fn a_dispatch_budget_refusal_prevents_the_tool_from_running() {
    struct Refuse;
    impl DispatchBudget for Refuse {
        fn charge_tool_call(&self) -> Result<(), PolicyError> {
            Err(PolicyError::BudgetExceeded {
                message: "tool_calls".into(),
            })
        }
    }
    let deps = gate_deps_with_budget(Box::new(Refuse));
    let outcome = deps.invoke(
        invocation("fs.read", vec![], ApprovalPolicy::Never),
        &AbortCell::new(),
    );
    assert!(matches!(outcome, ToolGateOutcome::Failed(f) if f.code == ErrorCode::BudgetExceeded));
    assert_eq!(deps.dispatch.calls(), 0);
}
