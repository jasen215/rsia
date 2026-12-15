#![allow(dead_code, unused_imports)]
//! p45 acceptance for the fixed pre-approval order (spec 45 §5): estop, turn
//! budget, limits, capabilities, paths, preconditions, then approval.

mod support;

use rsia_core::context::turn_context::TurnContext;
use rsia_core::tools::policy::{PolicyError, ToolGateOutcome, ToolPolicyHook};
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_extension::{Capability, Limits, ToolCall};
use rsia_protocol::{ApprovalPolicy, ErrorCode};
use serde_json::json;
use support::gate_fixtures::{
    fake_deps, fake_deps_with_hook_calls, fake_deps_with_paths, fake_deps_with_precondition,
    invocation, invocation_with_caps,
};

/// A hook whose precondition refuses every call.
struct RefusingHook;

impl ToolPolicyHook for RefusingHook {
    fn policy_error(&self, _call: &ToolCall, _ctx: &TurnContext) -> Option<PolicyError> {
        Some(PolicyError::Forbidden {
            capability: Capability::FsWrite,
        })
    }
}

#[test]
fn a_hook_policy_error_refuses_before_an_approval_request() {
    let deps = fake_deps().with_hook(Box::new(RefusingHook));
    let outcome = deps.invoke(
        invocation("fs.write", vec![Capability::FsWrite], ApprovalPolicy::Ask),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["capability"], "fs_write");
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn missing_capability_is_forbidden_without_approval() {
    let deps = fake_deps();
    let outcome = deps.invoke(
        invocation("fs.write", vec![Capability::FsWrite], ApprovalPolicy::Ask),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["capability"], "fs_write");
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn a_forbidden_precondition_is_not_sent_to_approval() {
    let deps = fake_deps_with_precondition(Err(PolicyError::pre_execution(
        ErrorCode::CommandBlocked,
        "forbidden command".to_string(),
        json!({ "rule_id": "sudo" }),
    )));
    let outcome = deps.invoke(
        invocation_with_caps(
            "shell.exec",
            vec![Capability::ToolInvoke],
            vec![Capability::FsRead, Capability::ToolInvoke],
            ApprovalPolicy::Ask,
            json!({ "command": "x | y" }),
        ),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::CommandBlocked);
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn estop_beats_capability_and_never_prompts() {
    let abort = AbortCell::new();
    abort.raise(AbortCause::Estop);
    let deps = fake_deps();
    let outcome = deps.invoke(invocation("fs.write", vec![], ApprovalPolicy::Ask), &abort);
    assert_eq!(
        outcome,
        ToolGateOutcome::Failed(PolicyError::EstopActive.into_failure())
    );
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn an_exhausted_turn_is_budget_exceeded_before_approval() {
    let deps = fake_deps();
    let mut inv = invocation("fs.write", vec![Capability::FsWrite], ApprovalPolicy::Ask);
    inv.turn_limits = Limits::new(0, 0);
    let outcome = deps.invoke(inv, &AbortCell::new());
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::BudgetExceeded);
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn skill_manage_needs_fs_read_and_skips_paths_and_approval() {
    let deps = fake_deps_with_paths(vec![]);
    let outcome = deps.invoke(
        invocation(
            "skill.manage",
            vec![Capability::FsRead],
            ApprovalPolicy::Always,
        ),
        &AbortCell::new(),
    );
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn skill_manage_without_fs_read_is_forbidden() {
    let deps = fake_deps();
    let outcome = deps.invoke(
        invocation_with_caps(
            "skill.manage",
            vec![Capability::FsRead],
            vec![],
            ApprovalPolicy::Always,
            json!({"action": "load", "name": "x"}),
        ),
        &AbortCell::new(),
    );
    let ToolGateOutcome::Failed(failure) = outcome else {
        panic!("must fail")
    };
    assert_eq!(failure.code, ErrorCode::Forbidden);
    assert_eq!(failure.details["capability"], "fs_read");
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn always_exempt_skips_even_under_ask() {
    let deps = fake_deps();
    let outcome = deps.invoke(
        invocation(
            "skill.manage",
            vec![Capability::FsRead],
            ApprovalPolicy::Ask,
        ),
        &AbortCell::new(),
    );
    assert!(matches!(outcome, ToolGateOutcome::Executed(_)));
    assert_eq!(deps.sender.requests.lock().unwrap().len(), 0);
}

#[test]
fn the_gate_takes_one_snapshot_before_the_hook() {
    let deps = fake_deps_with_hook_calls(); // records snapshot reads and hook calls
    deps.invoke(
        invocation_with_caps(
            "shell.exec",
            vec![Capability::ToolInvoke],
            vec![Capability::FsRead, Capability::ToolInvoke],
            ApprovalPolicy::Ask,
            json!({ "command": "ls" }),
        ),
        &AbortCell::new(),
    );
    assert_eq!(deps.snapshot_reads(), 1);
    assert_eq!(deps.hook_fact_calls(), 1);
}
