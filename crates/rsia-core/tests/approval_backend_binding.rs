#![allow(dead_code, unused_imports)]
//! Approvals are bound to the execution backend and the exact request.

mod support;

use rsia_core::tools::policy::approval_key;
use rsia_core::tools::shell::ExecutionBackend;
use rsia_extension::ToolId;
use rsia_protocol::ApprovalPolicy;
use serde_json::json;

use support::policy::{policy, turn_context};

#[test]
fn an_approval_for_one_backend_does_not_unlock_another() {
    let ctx = turn_context();
    let host = {
        let mut policy = policy(ApprovalPolicy::Ask, Vec::new());
        policy.execution = ExecutionBackend::Host;
        policy
    };
    let process = {
        let mut policy = policy(ApprovalPolicy::Ask, Vec::new());
        policy.execution = ExecutionBackend::Process;
        policy
    };
    let tool = ToolId::new("shell.exec").expect("tool id");
    let args = json!({"argv": ["true"]});
    assert_ne!(
        approval_key(&ctx, &host, &tool, &args),
        approval_key(&ctx, &process, &tool, &args)
    );
}

#[test]
fn a_changed_cwd_invalidates_a_remembered_approval() {
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, Vec::new());
    let tool = ToolId::new("shell.exec").expect("tool id");
    let first = json!({"command": "ls", "cwd": "/workspace/a"});
    let second = json!({"command": "ls", "cwd": "/workspace/b"});
    assert_ne!(
        approval_key(&ctx, &policy, &tool, &first),
        approval_key(&ctx, &policy, &tool, &second)
    );
}

#[test]
fn an_answer_after_the_turn_ends_is_kept_for_one_handoff() {
    use rsia_core::tools::policy::approval::{ApprovalOutcome, Responder};
    use rsia_protocol::ApprovalDecision;
    use support::policy::{fixture, pending_request};

    let (broker, _sender, session, agent) = fixture();
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, Vec::new());
    let tool = ToolId::new("shell.exec").expect("tool id");
    let args = json!({"argv": ["true"]});
    let key = approval_key(&ctx, &policy, &tool, &args);
    let mut request = pending_request(session, agent.clone());
    request.history.key = Some(key);
    let approval_id = request.approval_id;
    let turn_id = request.turn_id;
    broker.register(request).expect("a pending approval");

    broker.end_turn(turn_id);
    broker
        .respond(
            Responder {
                session_id: session,
                agent_id: agent,
            },
            approval_id,
            ApprovalDecision::Allow,
            false,
        )
        .expect("the answer is accepted");
    assert!(matches!(
        broker.take_followup(session, key),
        Some(ApprovalOutcome::Allowed { .. })
    ));
    assert!(
        broker.take_followup(session, key).is_none(),
        "a handoff is consumed once"
    );
}
