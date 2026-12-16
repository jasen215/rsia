#![allow(dead_code, unused_imports)]
//! `client.capabilities` and `approval.respond` at the method layer (spec 45).
//!
//! The fixture lives in `support::method_fixture` and builds the same real data
//! root the daemon reads. `client.capabilities` records the connection's
//! accepted capabilities, and `approval.respond` answers a pending approval
//! only for the connection that owns the session and agent that asked.

#![cfg(unix)]

pub mod support;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_protocol::{ApprovalId, Capability, ErrorCode};
use serde_json::json;
use support::method_fixture::{Fixture, pending_request};

#[tokio::test]
async fn client_capabilities_records_approval_and_respond_needs_a_session() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap();
    assert!(conn.has_capability(Capability::Approval));
    assert!(
        fixture
            .approval_hub()
            .router()
            .has_approver(fixture.session)
    );

    // Without an attached session the answer is not found, not a parameter
    // error or a permission refusal.
    let no_session = ConnectionContext::new(2, fixture.outbound.clone());
    let error = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": ApprovalId::new(), "decision": "allow"}),
            &RequestMeta::default(),
            &no_session,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);

    // With a session but no pending approval, the answer is also not found.
    let error = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": ApprovalId::new(), "decision": "allow"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn another_session_cannot_answer_and_the_original_stays_pending() {
    let fixture = Fixture::new(vec![]);
    let hub = fixture.approval_hub();
    let session = fixture.session;
    let pending = hub
        .broker()
        .register(pending_request(session, fixture.agent.clone()))
        .expect("the pending approval registers");

    // A second session on the same agent answers: the broker rejects it as not
    // owning the asking session, and the original stays pending.
    let other_session = fixture.add_session();
    let other_conn = fixture.conn_for(other_session);
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &other_conn,
        )
        .await
        .unwrap();

    let error = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": pending.approval_id, "decision": "allow"}),
            &RequestMeta::default(),
            &other_conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
    assert_eq!(hub.broker().pending_count(session), 1);

    // The original session's connection answers and clears the pending entry.
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap();

    let ack = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": pending.approval_id, "decision": "allow"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the owning session answers");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    assert_eq!(hub.broker().pending_count(session), 0);
}

#[tokio::test]
async fn respond_without_approval_capability_is_not_found() {
    let fixture = Fixture::new(vec![]);
    let session = fixture.session;

    // A connection attached to the session that never sent
    // `client.capabilities` cannot answer, and reports `NotFound_` so a peer
    // cannot tell the capability gap from an unknown approval id.
    let conn = fixture.conn();
    assert!(!conn.has_capability(Capability::Approval));

    let error = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": ApprovalId::new(), "decision": "allow"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
    assert_eq!(fixture.approval_hub().broker().pending_count(session), 0);
}
