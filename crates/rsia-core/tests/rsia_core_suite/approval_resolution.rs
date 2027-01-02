#![allow(dead_code, unused_imports)]
//! Approval resolution: the frozen outcome plus the sanitized denial reason
//! (spec 304 §3).

use crate::support;

use std::sync::Arc;

use rsia_core::tools::policy::{
    ApprovalBroker, ApprovalDenyReason, ApprovalGrant, ApprovalOutcome, ApprovalResolution,
    MAX_PENDING_APPROVALS_PER_SESSION, Responder, RouteError,
};
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_protocol::{AgentId, ApprovalDecision, ApprovalId, SessionId};
use support::policy::{pending_request, wait_fixture};
use support::policy_clock::ManualClock;
use support::{block_on_poll_once, poll_once};

/// Waits for one pending request and answers it through `answer`.
fn wait_resolution(
    broker: &Arc<ApprovalBroker>,
    clock: &ManualClock,
    session: SessionId,
    agent: AgentId,
    answer: impl FnOnce(&ApprovalBroker, ApprovalId),
) -> ApprovalResolution {
    let request = pending_request(session, agent);
    let approval_id = request.approval_id;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    answer(broker, approval_id);
    block_on_poll_once(future)
}

#[test]
fn an_approval_resolution_keeps_outcome_and_reason_apart() {
    let expected = ApprovalOutcome::Allowed {
        grant: ApprovalGrant::default(),
    };
    let resolution = ApprovalResolution::plain(expected.clone());
    assert_eq!(resolution.user_reason(), None);
    assert_eq!(resolution.outcome(), &expected);
    let (outcome, reason) = resolution.into_parts();
    assert_eq!(outcome, expected);
    assert_eq!(reason, None);
}

#[test]
fn respond_deny_with_reason_sanitizes_and_stores_the_reason() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let broker = Arc::new(broker);
    let responder = Responder {
        session_id: session,
        agent_id: agent.clone(),
    };

    let resolution = wait_resolution(&broker, &clock, session, agent.clone(), |broker, id| {
        broker
            .respond_deny_with_reason(
                responder.clone(),
                id,
                Some(" delete\u{7} this\nfolder ".to_owned()),
            )
            .expect("the answer is accepted");
    });
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), Some("delete this folder"));

    let resolution = wait_resolution(&broker, &clock, session, agent.clone(), |broker, id| {
        broker
            .respond_deny_with_reason(responder.clone(), id, None)
            .expect("the answer is accepted");
    });
    assert_eq!(resolution.user_reason(), None);

    let resolution = wait_resolution(&broker, &clock, session, agent, |broker, id| {
        broker
            .respond(responder, id, ApprovalDecision::Deny, false)
            .expect("the answer is accepted");
    });
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), None);
}

#[test]
fn respond_deny_with_reason_redacts_and_truncates_a_long_reason() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let broker = Arc::new(broker);
    let responder = Responder {
        session_id: session,
        agent_id: agent.clone(),
    };

    let secret = "sk-abcdefghijklmnopqrstuvwxyz";
    let resolution = wait_resolution(&broker, &clock, session, agent.clone(), |broker, id| {
        broker
            .respond_deny_with_reason(
                responder.clone(),
                id,
                Some(format!("do not use {secret} here")),
            )
            .expect("the answer is accepted");
    });
    let reason = resolution.user_reason().expect("the reason survives");
    assert!(!reason.contains(secret), "secret leaked: {reason}");

    let resolution = wait_resolution(&broker, &clock, session, agent.clone(), |broker, id| {
        broker
            .respond_deny_with_reason(responder.clone(), id, Some("x".repeat(600)))
            .expect("the answer is accepted");
    });
    let reason = resolution
        .user_reason()
        .expect("a long reason is truncated");
    assert_eq!(reason.len(), rsia_core::tools::policy::DISPLAY_MAX_BYTES);
    assert!(reason.ends_with('…'));

    let resolution = wait_resolution(&broker, &clock, session, agent, |broker, id| {
        broker
            .respond_deny_with_reason(responder, id, Some(" \t\n\u{7}".to_owned()))
            .expect("the answer is accepted");
    });
    assert_eq!(resolution.user_reason(), None);
}

#[test]
fn non_user_paths_never_carry_a_reason() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 0;
    let resolution = block_on_poll_once(broker.request(request, &clock, &AbortCell::new()));
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Timeout)
    );
    assert_eq!(resolution.user_reason(), None);

    broker.router().clear_session(session);
    let resolution = block_on_poll_once(broker.request(
        pending_request(session, agent.clone()),
        &clock,
        &AbortCell::new(),
    ));
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::NoApprover)
    );
    assert_eq!(resolution.user_reason(), None);

    let (broker, sender, clock, session, agent) = wait_fixture();
    sender.fail_with(RouteError::SendFailed);
    let resolution = block_on_poll_once(broker.request(
        pending_request(session, agent.clone()),
        &clock,
        &AbortCell::new(),
    ));
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
    );
    assert_eq!(resolution.user_reason(), None);

    let (broker, _sender, clock, session, agent) = wait_fixture();
    for _ in 0..MAX_PENDING_APPROVALS_PER_SESSION {
        broker
            .register(pending_request(session, agent.clone()))
            .expect("a pending slot is free");
    }
    let resolution = block_on_poll_once(broker.request(
        pending_request(session, agent.clone()),
        &clock,
        &AbortCell::new(),
    ));
    assert_eq!(resolution.outcome(), &ApprovalOutcome::Conflict);
    assert_eq!(resolution.user_reason(), None);

    for (cause, expected) in [
        (
            AbortCause::UserCancel,
            ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled),
        ),
        (AbortCause::Estop, ApprovalOutcome::Estop),
    ] {
        let (broker, _sender, clock, session, agent) = wait_fixture();
        let abort = AbortCell::new();
        let mut future = Box::pin(broker.request(pending_request(session, agent), &clock, &abort));
        assert!(poll_once(&mut future).is_pending());
        abort.raise(cause);
        let resolution = block_on_poll_once(future);
        assert_eq!(resolution.outcome(), &expected);
        assert_eq!(resolution.user_reason(), None);
    }

    let (broker, _sender, clock, session, agent) = wait_fixture();
    let broker = Arc::new(broker);
    let responder = Responder {
        session_id: session,
        agent_id: agent.clone(),
    };
    let resolution = wait_resolution(&broker, &clock, session, agent.clone(), |broker, id| {
        broker
            .respond_grant(
                responder.clone(),
                id,
                ApprovalDecision::Deny,
                ApprovalGrant::default(),
            )
            .expect("the answer is accepted");
    });
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), None);

    let resolution = wait_resolution(&broker, &clock, session, agent, |broker, id| {
        broker
            .respond_denied(responder, id, ApprovalDenyReason::RouteFailed)
            .expect("the answer is accepted");
    });
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
    );
    assert_eq!(resolution.user_reason(), None);
}
