#![allow(dead_code, unused_imports)]
//! p45 acceptance for the approval router, the pending table, and response
//! ownership (spec 45 §3, rule 13).

use crate::support;

use rsia_core::tools::policy::{CancelCause, RegisterError, RespondError, Responder};
use rsia_protocol::{ApprovalDecidedBy, ApprovalDecision, SessionId};
use support::policy::{fixture, pending_child_request, pending_request};

#[test]
fn first_answer_wins_and_the_second_is_not_found() {
    let (broker, sender, session, agent) = fixture();
    let pending = broker
        .register(pending_request(session, agent.clone()))
        .unwrap();
    let id = pending.approval_id;

    let first = broker.respond(
        Responder {
            session_id: session,
            agent_id: agent.clone(),
        },
        id,
        ApprovalDecision::Allow,
        false,
    );
    assert!(first.is_ok());
    let second = broker.respond(
        Responder {
            session_id: session,
            agent_id: agent.clone(),
        },
        id,
        ApprovalDecision::Deny,
        false,
    );
    assert_eq!(second.unwrap_err(), RespondError::NotFound);
    assert!(sender.decided.lock().unwrap()[0].1.decision == ApprovalDecision::Allow);
}

#[test]
fn another_session_cannot_answer_and_the_original_stays_pending() {
    let (broker, _sender, session, agent) = fixture();
    let pending = broker
        .register(pending_request(session, agent.clone()))
        .unwrap();
    let error = broker.respond(
        Responder {
            session_id: SessionId::new(),
            agent_id: agent.clone(),
        },
        pending.approval_id,
        ApprovalDecision::Allow,
        false,
    );
    assert_eq!(error.unwrap_err(), RespondError::NotFound);
    assert!(
        broker
            .respond(
                Responder {
                    session_id: session,
                    agent_id: agent.clone(),
                },
                pending.approval_id,
                ApprovalDecision::Allow,
                false,
            )
            .is_ok()
    );
}

#[test]
fn a_sixth_pending_approval_is_a_conflict() {
    let (broker, _sender, session, agent) = fixture();
    for _ in 0..5 {
        broker
            .register(pending_request(session, agent.clone()))
            .unwrap();
    }
    assert_eq!(
        broker
            .register(pending_request(session, agent.clone()))
            .unwrap_err(),
        RegisterError::Conflict
    );
}

#[test]
fn cancel_session_denies_every_pending_and_emits_system_deny() {
    let (broker, sender, session, agent) = fixture();
    broker
        .register(pending_request(session, agent.clone()))
        .unwrap();
    broker
        .register(pending_request(session, agent.clone()))
        .unwrap();
    broker.cancel_session(session, CancelCause::Cancelled);
    assert_eq!(sender.decided.lock().unwrap().len(), 2);
    for (_, payload) in sender.decided.lock().unwrap().iter() {
        assert_eq!(payload.decision, ApprovalDecision::Deny);
        assert_eq!(payload.decided_by, ApprovalDecidedBy::System);
    }
    assert_eq!(broker.pending_count(session), 0);
}

#[test]
fn cancel_turn_and_cancel_all_remove_matching_entries() {
    let (broker, sender, session, agent) = fixture();
    let request = pending_request(session, agent.clone());
    let turn = request.turn_id;
    broker.register(request).unwrap();
    broker
        .register(pending_request(session, agent.clone()))
        .unwrap();
    // cancel_turn removes the one entry sharing that turn and emits one deny.
    broker.cancel_turn(turn, CancelCause::Cancelled);
    assert_eq!(broker.pending_count(session), 1);
    // cancel_all removes the remainder.
    broker.cancel_all(CancelCause::Estop);
    assert_eq!(broker.pending_count(session), 0);
    assert_eq!(sender.decided.lock().unwrap().len(), 2);
}

#[test]
fn the_root_can_answer_a_child_request_and_an_unrelated_session_cannot() {
    let (broker, _sender, root, agent) = fixture();
    let child = SessionId::new();
    let pending = broker
        .register(pending_child_request(child, root, agent.clone()))
        .unwrap();
    assert_eq!(
        broker.respond(
            Responder {
                session_id: SessionId::new(),
                agent_id: agent.clone(),
            },
            pending.approval_id,
            ApprovalDecision::Allow,
            false,
        ),
        Err(RespondError::NotFound)
    );
    assert!(
        broker
            .respond(
                Responder {
                    session_id: root,
                    agent_id: agent.clone(),
                },
                pending.approval_id,
                ApprovalDecision::Allow,
                false,
            )
            .is_ok()
    );
}

#[test]
fn cancelling_the_root_cancels_child_requests() {
    let (broker, sender, root, agent) = fixture();
    broker
        .register(pending_child_request(SessionId::new(), root, agent.clone()))
        .unwrap();
    broker.cancel_session(root, CancelCause::Cancelled);
    assert_eq!(sender.decided.lock().unwrap().len(), 1);
}
