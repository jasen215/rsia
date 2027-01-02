#![allow(dead_code, unused_imports)]
//! p45 acceptance for the approval wait: deadline, routing failures, and
//! lifecycle (spec 45 §3, rules 11-15).

use crate::support;

use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use rsia_core::tools::policy::{
    ApprovalDenyReason, ApprovalOutcome, ApprovalRoute, PolicyClock, Responder, RouteError,
};
use rsia_core::turn::{AbortCause, AbortCell};
use rsia_protocol::{
    ApprovalDecidedBy, ApprovalDecision, BotId, ChannelId, ConversationKey, PeerId, TargetKind,
    ThreadId,
};
use support::policy::{pending_request, wait_fixture};
use support::{block_on_poll_once, poll_once};

#[test]
fn zero_timeout_refuses_without_sending_a_request() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 0;
    let outcome = block_on_poll_once(broker.request(request, &clock, &AbortCell::new()))
        .into_parts()
        .0;
    assert_eq!(
        outcome,
        ApprovalOutcome::Denied(ApprovalDenyReason::Timeout)
    );
    assert!(sender.requests.lock().unwrap().is_empty());
    assert!(sender.decided.lock().unwrap().is_empty());
}

#[test]
fn no_approver_denies_immediately_without_waiting() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    broker.router().clear_session(session);
    let outcome = block_on_poll_once(broker.request(
        pending_request(session, agent.clone()),
        &clock,
        &AbortCell::new(),
    ))
    .into_parts()
    .0;
    assert_eq!(
        outcome,
        ApprovalOutcome::Denied(ApprovalDenyReason::NoApprover)
    );
    assert!(sender.requests.lock().unwrap().is_empty());
}

#[test]
fn a_channel_route_reaches_the_sender_without_a_client_approver() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    // The route, not the attached client, decides whether a channel approval
    // can be sent.
    broker.router().clear_session(session);
    assert!(!broker.router().has_approver(session));
    let broker = Arc::new(broker);
    sender.wire(
        Arc::downgrade(&broker),
        Responder {
            session_id: session,
            agent_id: agent.clone(),
        },
    );
    sender.answer_next(ApprovalDecision::Deny, false);
    let key = ConversationKey {
        channel_id: ChannelId::new("feishu-main"),
        bot_id: BotId::new("rsia-bot"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group_1"),
        thread_id: Some(ThreadId::new("omt_thread_9")),
    };
    let mut request = pending_request(session, agent.clone());
    request.route = ApprovalRoute::channel(&key);

    let outcome = block_on_poll_once(broker.request(request, &clock, &AbortCell::new()))
        .into_parts()
        .0;

    assert_eq!(outcome, ApprovalOutcome::Denied(ApprovalDenyReason::Denied));
    let requests = sender.requests.lock().unwrap();
    assert_eq!(requests.len(), 1, "the channel route reached the sender");
    assert_eq!(requests[0].0, ApprovalRoute::channel(&key));
}

#[test]
fn a_route_failure_denies_with_route_failed() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    sender.fail_with(RouteError::SendFailed);
    let outcome = block_on_poll_once(broker.request(
        pending_request(session, agent.clone()),
        &clock,
        &AbortCell::new(),
    ))
    .into_parts()
    .0;
    assert_eq!(
        outcome,
        ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
    );
}

#[test]
fn approval_timeout_denies_with_timeout_at_the_deadline() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 100;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    clock.advance(Duration::from_millis(99));
    assert!(poll_once(&mut future).is_pending());
    clock.advance(Duration::from_millis(1));
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Denied(ApprovalDenyReason::Timeout))
    );
    assert_eq!(
        sender.decided.lock().unwrap()[0].1.decided_by,
        ApprovalDecidedBy::System
    );
}

#[test]
fn a_turn_deadline_expiring_first_ends_as_cancelled() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 60_000;
    request.turn_deadline = Some(clock.now().checked_add_millis(50).unwrap());
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    clock.advance(Duration::from_millis(50));
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled))
    );
}

#[test]
fn estop_during_the_wait_wins_over_the_deadline() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let abort = AbortCell::new();
    let mut future =
        Box::pin(broker.request(pending_request(session, agent.clone()), &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::Estop);
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Estop)
    );
}

#[test]
fn estop_during_wait_emits_system_deny() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = AbortCell::new();
    let mut future =
        Box::pin(broker.request(pending_request(session, agent.clone()), &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::Estop);
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Estop)
    );
    let decided = sender.decided.lock().unwrap();
    assert_eq!(decided.len(), 1);
    let (_, payload) = &decided[0];
    assert_eq!(payload.decision, ApprovalDecision::Deny);
    assert_eq!(payload.decided_by, ApprovalDecidedBy::System);
}

#[test]
fn the_caller_minted_id_and_history_are_what_the_broker_publishes() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    request.history.rule_ids = vec!["shell.risk.wrapper_unverified".into()];
    request.history.targets = vec!["/outside".into()];
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

    let responder = Responder {
        session_id: session,
        agent_id: agent,
    };
    let history = broker
        .pending_history(responder, approval_id)
        .expect("the approval is pending");
    assert_eq!(history.session_id, session);
    assert_eq!(
        history.rule_ids,
        vec!["shell.risk.wrapper_unverified".to_string()]
    );
    assert_eq!(history.targets, vec!["/outside".to_string()]);
    assert_eq!(
        sender.requests.lock().unwrap()[0].1.approval_id,
        approval_id
    );
}

#[test]
fn a_user_cancel_during_the_wait_is_cancelled() {
    let (broker, _sender, clock, session, agent) = wait_fixture();
    let abort = AbortCell::new();
    let mut future =
        Box::pin(broker.request(pending_request(session, agent.clone()), &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    abort.raise(AbortCause::UserCancel);
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled))
    );
}
