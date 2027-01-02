#![allow(dead_code, unused_imports)]
//! Approvals are bound to the execution backend and the exact request.

use crate::support;

use rsia_core::tools::policy::{ApprovalKey, approval_key};
use rsia_core::tools::shell::ExecutionBackend;
use rsia_extension::ToolId;
use rsia_protocol::{AgentId, ApprovalPolicy, SessionId, TurnId};
use serde_json::json;

use support::policy::{fixture, policy, register_followup, turn_context};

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

/// A broker with the session, agent, and approval key for one handoff.
fn handoff_fixture() -> (
    rsia_core::tools::policy::ApprovalBroker,
    SessionId,
    AgentId,
    ApprovalKey,
) {
    let (broker, _sender, session, agent) = fixture();
    let ctx = turn_context();
    let policy = policy(ApprovalPolicy::Ask, Vec::new());
    let tool = ToolId::new("shell.exec").expect("tool id");
    let args = json!({"argv": ["true"]});
    let key = approval_key(&ctx, &policy, &tool, &args);
    (broker, session, agent, key)
}

#[test]
fn an_answer_after_the_turn_ends_is_kept_for_one_handoff() {
    use rsia_core::tools::policy::approval::{ApprovalOutcome, Responder};
    use rsia_protocol::ApprovalDecision;

    let (broker, session, agent, key) = handoff_fixture();
    let approval_id = register_followup(&broker, session, agent.clone(), key, TurnId::new());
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
        Some(resolution) if matches!(resolution.outcome(), ApprovalOutcome::Allowed { .. })
    ));
    assert!(
        broker.take_followup(session, key).is_none(),
        "a handoff is consumed once"
    );
}

#[test]
fn a_deny_with_a_reason_after_the_turn_ends_keeps_its_reason() {
    use rsia_core::tools::policy::ApprovalDenyReason;
    use rsia_core::tools::policy::approval::{ApprovalOutcome, Responder};

    let (broker, session, agent, key) = handoff_fixture();
    let approval_id = register_followup(&broker, session, agent.clone(), key, TurnId::new());
    broker
        .respond_deny_with_reason(
            Responder {
                session_id: session,
                agent_id: agent,
            },
            approval_id,
            Some("do not delete dist".to_owned()),
        )
        .expect("the answer is accepted");
    let resolution = broker
        .take_followup(session, key)
        .expect("the handoff is kept");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), Some("do not delete dist"));
    assert!(
        broker.take_followup(session, key).is_none(),
        "a handoff is consumed once"
    );
}
