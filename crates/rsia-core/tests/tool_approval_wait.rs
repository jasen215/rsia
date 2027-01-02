#![allow(dead_code, unused_imports)]
//! p45 acceptance for the approval wait: deadline, routing failures, and
//! lifecycle (spec 45 §3, rules 11-15).

mod support;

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
    assert_eq!(
        payload
            .terminal_reason
            .as_ref()
            .map(|reason| reason.as_str()),
        Some("estop")
    );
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

/// The terminal word the broker attached to its single `approval.decided`.
fn decided_terminal_reason(sender: &support::policy::RecordingSender) -> Option<String> {
    let decided = sender.decided.lock().unwrap();
    assert_eq!(decided.len(), 1, "one decided event per approval");
    decided[0]
        .1
        .terminal_reason
        .as_ref()
        .map(|reason| reason.as_str().to_owned())
}

#[test]
fn a_user_denial_carries_the_denied_terminal_reason() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

    broker
        .respond_deny_with_reason(
            Responder {
                session_id: session,
                agent_id: agent,
            },
            approval_id,
            None,
        )
        .expect("the answer is recorded");
    assert_eq!(decided_terminal_reason(&sender).as_deref(), Some("denied"));
}

#[test]
fn an_allowed_answer_carries_no_terminal_reason() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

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
        .expect("the answer is recorded");
    assert_eq!(decided_terminal_reason(&sender), None);
    let decided = sender.decided.lock().unwrap();
    let json = serde_json::to_value(&decided[0].1).unwrap();
    assert!(json.get("terminal_reason").is_none());
}

#[test]
fn a_timeout_decided_carries_the_timeout_terminal_reason() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 100;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    clock.advance(Duration::from_millis(100));
    assert!(poll_once(&mut future).is_ready());
    assert_eq!(decided_terminal_reason(&sender).as_deref(), Some("timeout"));
}

#[test]
fn a_turn_deadline_cancel_abandons_without_a_decided_event() {
    // The turn deadline ends the wait inside the handoff window, so the entry
    // stays answerable and no terminal event is emitted (spec 268 §6.3).
    let (broker, sender, clock, session, agent) = wait_fixture();
    let mut request = pending_request(session, agent.clone());
    request.approval_timeout_ms = 60_000;
    request.turn_deadline = Some(clock.now().checked_add_millis(50).unwrap());
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    clock.advance(Duration::from_millis(50));
    assert!(poll_once(&mut future).is_ready());
    assert!(sender.decided.lock().unwrap().is_empty());
}

#[test]
fn a_session_cancel_carries_the_cancelled_terminal_reason() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = AbortCell::new();
    let mut future =
        Box::pin(broker.request(pending_request(session, agent.clone()), &clock, &abort));
    assert!(poll_once(&mut future).is_pending());
    broker.cancel_session(session, rsia_core::tools::policy::CancelCause::Cancelled);
    assert!(poll_once(&mut future).is_ready());
    assert_eq!(
        decided_terminal_reason(&sender).as_deref(),
        Some("cancelled")
    );
}

// --- spec 316.2 §3.2.3: claim, finish, and the frozen prompt ---

use rsia_core::tools::policy::{ApprovalFreeze, ApprovalGrant, ClaimError, approval_key};
use rsia_extension::ToolId;
use rsia_protocol::security::{
    ApprovalPrompt, ExecutionSurfaceId, PolicyEpoch, RequestDigest, SnapshotId,
};
use rsia_protocol::{ApprovalPolicy, SessionId};
use support::policy::{policy, turn_context};

fn fixture_freeze() -> ApprovalFreeze {
    ApprovalFreeze {
        prompt: ApprovalPrompt {
            request_id: rsia_protocol::security::RequestId::new(),
            request_digest: RequestDigest::parse(
                "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
            )
            .expect("fixture digest"),
            snapshot_id: SnapshotId::new(),
            policy_epoch: PolicyEpoch(3),
            surface: ExecutionSurfaceId("fs".to_owned()),
            bundle: Vec::new(),
            display_data: None,
            deadline: None,
        },
        policy_digest: RequestDigest::parse(
            "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210",
        )
        .expect("fixture digest"),
        grantable: true,
    }
}

fn owner(session: SessionId, agent: rsia_protocol::AgentId) -> Responder {
    Responder {
        session_id: session,
        agent_id: agent,
    }
}

#[test]
fn a_claim_takes_the_entry_out_of_pending() {
    let (broker, _sender, _clock, session, agent) = wait_fixture();
    let request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    broker.register(request).expect("the approval registers");
    assert_eq!(broker.pending_count(session), 1);

    let claimed = broker
        .claim(owner(session, agent.clone()), approval_id)
        .expect("the owner claims it");
    assert_eq!(claimed.approval_id(), approval_id);
    assert!(!claimed.abandoned());
    assert_eq!(broker.pending_count(session), 0);
    assert!(
        broker
            .pending_meta(owner(session, agent.clone()), approval_id)
            .is_none()
    );
    assert_eq!(
        broker
            .claim(owner(session, agent), approval_id)
            .expect_err("a claimed entry cannot be claimed twice"),
        ClaimError::NotFound
    );
}

#[test]
fn a_claim_by_a_non_owner_is_not_owned_and_keeps_the_entry() {
    let (broker, _sender, _clock, session, agent) = wait_fixture();
    let request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    broker.register(request).expect("the approval registers");

    let stranger = Responder {
        session_id: SessionId::new(),
        agent_id: agent.clone(),
    };
    assert_eq!(
        broker
            .claim(stranger, approval_id)
            .expect_err("a stranger cannot claim the entry"),
        ClaimError::NotOwned
    );
    assert_eq!(broker.pending_count(session), 1);
    assert!(broker.claim(owner(session, agent), approval_id).is_ok());
}

#[test]
fn a_finished_claim_resolves_once_and_sends_one_decided() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let request = pending_request(session, agent.clone());
    let approval_id = request.approval_id;
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

    let claimed = broker
        .claim(owner(session, agent), approval_id)
        .expect("the owner claims it");
    assert!(
        poll_once(&mut future).is_pending(),
        "a claim resolves nothing"
    );
    assert!(
        sender.decided.lock().unwrap().is_empty(),
        "a claim sends no event"
    );

    let responded = broker.finish(
        claimed,
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
        ApprovalDenyReason::Denied,
        None,
    );
    assert_eq!(responded.decision, ApprovalDecision::Allow);
    assert_eq!(
        poll_once(&mut future).map(|resolution| resolution.into_parts().0),
        Poll::Ready(ApprovalOutcome::Allowed {
            grant: ApprovalGrant::default()
        })
    );
    let decided = sender.decided.lock().unwrap();
    assert_eq!(decided.len(), 1);
    assert_eq!(decided[0].1.decided_by, ApprovalDecidedBy::User);
    assert_eq!(decided[0].1.decision, ApprovalDecision::Allow);
}

#[test]
fn a_finished_claim_on_an_abandoned_entry_records_a_followup() {
    let (broker, sender, _clock, session, agent) = wait_fixture();
    let key = approval_key(
        &turn_context(),
        &policy(ApprovalPolicy::Ask, vec![]),
        &ToolId::new("fs.write").expect("tool id"),
        &serde_json::json!({}),
    );
    let mut request = pending_request(session, agent.clone());
    request.history.key = Some(key);
    let turn_id = rsia_protocol::TurnId::new();
    request.turn_id = turn_id;
    let approval_id = request.approval_id;
    broker.register(request).expect("the approval registers");
    broker.end_turn(turn_id);

    let claimed = broker
        .claim(owner(session, agent), approval_id)
        .expect("the owner claims it");
    assert!(claimed.abandoned(), "the turn already ended");
    broker.finish(
        claimed,
        ApprovalDecision::Allow,
        ApprovalGrant::default(),
        ApprovalDenyReason::Denied,
        None,
    );
    let followup = broker
        .take_followup(session, key)
        .expect("the answer is kept for the next matching call");
    assert_eq!(
        followup.outcome(),
        &ApprovalOutcome::Allowed {
            grant: ApprovalGrant::default()
        }
    );
    assert!(
        broker.take_followup(session, key).is_none(),
        "a followup is consumed once"
    );
    assert_eq!(sender.decided.lock().unwrap().len(), 1);
}

#[test]
fn an_answered_approval_requested_carries_the_prompt_delta() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let freeze = fixture_freeze();
    let mut request = pending_request(session, agent.clone());
    request.approval = Some(freeze.clone());
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(request, &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

    let requests = sender.requests.lock().unwrap();
    let payload = &requests[0].1;
    assert_eq!(
        payload.request_digest.as_ref(),
        Some(&freeze.prompt.request_digest)
    );
    assert_eq!(payload.snapshot_id, Some(freeze.prompt.snapshot_id));
    assert_eq!(payload.policy_epoch, Some(freeze.prompt.policy_epoch));
    assert_eq!(payload.surface.as_ref(), Some(&freeze.prompt.surface));
}

#[test]
fn an_approval_without_a_frozen_prompt_keeps_the_legacy_payload_bytes() {
    let (broker, sender, clock, session, agent) = wait_fixture();
    let abort = AbortCell::new();
    let mut future = Box::pin(broker.request(pending_request(session, agent), &clock, &abort));
    assert!(poll_once(&mut future).is_pending());

    let requests = sender.requests.lock().unwrap();
    let json = serde_json::to_value(&requests[0].1).unwrap();
    for absent in ["request_digest", "snapshot_id", "policy_epoch", "surface"] {
        assert!(json.get(absent).is_none(), "{absent} must stay absent");
    }
}
