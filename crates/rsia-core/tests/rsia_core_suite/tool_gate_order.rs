#![allow(dead_code, unused_imports)]
//! p45 acceptance for the fixed pre-approval order (spec 45 §5): estop, turn
//! budget, limits, capabilities, paths, preconditions, then approval.

use crate::support;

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

#[test]
fn skill_read_exemption_classifies_read_and_write_through_roots_guard() {
    let dir = tempfile::tempdir().expect("temp dir");
    let data = std::fs::canonicalize(dir.path()).expect("canonical temp dir");
    let skill_a = data.join("skills").join("a");
    let skill_b = data.join("skills").join("b");
    std::fs::create_dir_all(&skill_a).expect("skill a");
    std::fs::create_dir_all(&skill_b).expect("skill b");
    let skill_a_md = skill_a.join("SKILL.md");
    let skill_b_md = skill_b.join("SKILL.md");
    std::fs::write(&skill_a_md, b"# a\n").expect("a md");
    std::fs::write(&skill_b_md, b"# b\n").expect("b md");

    let deps = fake_deps().with_deny_set(
        rsia_core::tools::policy::PathDenySet::from_environment(&data, None)
            .with_allowed_data_read_dirs(&[skill_a]),
    );

    assert!(matches!(
        deps.invoke(
            invocation_with_caps(
                "fs.read",
                vec![Capability::FsRead],
                vec![Capability::FsRead],
                ApprovalPolicy::Never,
                json!({"path": skill_a_md.display().to_string()}),
            ),
            &AbortCell::new(),
        ),
        ToolGateOutcome::Executed(_)
    ));
    assert!(matches!(
        deps.invoke(
            invocation_with_caps(
                "fs.read",
                vec![Capability::FsRead],
                vec![Capability::FsRead],
                ApprovalPolicy::Never,
                json!({"path": skill_b_md.display().to_string()}),
            ),
            &AbortCell::new(),
        ),
        ToolGateOutcome::Failed(_)
    ));
    assert!(matches!(
        deps.invoke(
            invocation_with_caps(
                "fs.write",
                vec![Capability::FsWrite],
                vec![Capability::FsRead, Capability::FsWrite],
                ApprovalPolicy::Never,
                json!({"path": skill_a_md.display().to_string(), "content": "x"}),
            ),
            &AbortCell::new(),
        ),
        ToolGateOutcome::Failed(_)
    ));
}
