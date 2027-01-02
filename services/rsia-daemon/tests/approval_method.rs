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

    // With a session but no pending approval, the answer is a replay: the id
    // already left the pending table, so nothing is written and the client
    // learns the approval is over (spec 316.2 §3.2.3).
    let ack = fixture
        .approval_respond_handler()
        .handle(
            json!({"approval_id": ApprovalId::new(), "decision": "allow"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("an unknown approval id is a replay ack");
    assert_eq!(ack["accepted"], true);
    assert_eq!(ack["idempotent_replay"], true);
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

// --- spec 304: denial reason feedback -------------------------------------

use std::sync::Arc;

use rsia_core::tools::policy::{ApprovalDenyReason, ApprovalOutcome, ApprovalResolution};
use rsia_core::turn::AbortCell;
use rsia_protocol::{ApprovalKind, ApprovalStatus, SessionEvent};
use support::FrozenPolicyClock;
use tokio::time::{Duration, timeout};

async fn accepting_conn(fixture: &Fixture) -> ConnectionContext {
    let conn = fixture.conn();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    conn
}

/// Spawns one waiting request and returns its id and the waiter handle.
async fn wait_request(
    fixture: &Fixture,
    request: rsia_core::tools::policy::ApprovalRequest,
) -> (ApprovalId, tokio::task::JoinHandle<ApprovalResolution>) {
    let approval_id = request.approval_id;
    let broker = Arc::clone(fixture.approval_hub().broker());
    let abort = Arc::new(AbortCell::new());
    let handle = tokio::spawn(async move {
        let clock = FrozenPolicyClock;
        broker.request(request, &clock, abort.as_ref()).await
    });
    timeout(Duration::from_secs(5), async {
        loop {
            if fixture
                .approval_hub()
                .broker()
                .pending_count(fixture.session)
                > 0
            {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");
    (approval_id, handle)
}

fn approval_history_entries(
    fixture: &Fixture,
) -> Vec<(ApprovalId, ApprovalStatus, Option<String>)> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                reason,
                ..
            } => Some((approval_id, status, reason)),
            _ => None,
        })
        .collect()
}

async fn respond(
    fixture: &Fixture,
    conn: &ConnectionContext,
    body: serde_json::Value,
) -> serde_json::Value {
    fixture
        .approval_respond_handler()
        .handle(body, &RequestMeta::default(), conn)
        .await
        .expect("the answer is accepted")
}

#[tokio::test]
async fn a_tool_deny_reason_reaches_the_waiting_resolution() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let (approval_id, handle) = wait_request(&fixture, request).await;

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "deny", "reason": " only delete dist "}),
    )
    .await;
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));

    let resolution = handle.await.expect("the waiter did not panic");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), Some("only delete dist"));

    let history = approval_history_entries(&fixture);
    assert!(
        history.iter().any(|(id, status, reason)| {
            *id == approval_id
                && *status == ApprovalStatus::Denied
                && reason.as_deref() == Some("denied")
        }),
        "{history:?}"
    );

    let mut fixture = fixture;
    let notice = timeout(Duration::from_secs(5), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "approval.decided" {
                return notice;
            }
        }
    })
    .await
    .expect("a decided notification");
    let keys: Vec<&str> = notice.params["payload"]
        .as_object()
        .expect("a payload object")
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys.len(), 4, "{keys:?}");
    assert!(keys.contains(&"approval_id"));
    assert!(keys.contains(&"decision"));
    assert!(keys.contains(&"decided_by"));
    assert!(keys.contains(&"terminal_reason"));
    assert_eq!(notice.params["payload"]["terminal_reason"], "denied");
    assert!(!notice.params["payload"].to_string().contains("only delete"));
}

#[tokio::test]
async fn a_tool_deny_without_a_reason_stays_plain() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let (approval_id, handle) = wait_request(&fixture, request).await;

    respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "deny"}),
    )
    .await;

    let resolution = handle.await.expect("the waiter did not panic");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), None);
}

#[tokio::test]
async fn an_allow_ignores_a_reason() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let (approval_id, handle) = wait_request(&fixture, request).await;

    respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "allow", "reason": "just this once"}),
    )
    .await;

    let resolution = handle.await.expect("the waiter did not panic");
    assert!(matches!(
        resolution.outcome(),
        ApprovalOutcome::Allowed { .. }
    ));
    assert_eq!(resolution.user_reason(), None);
}

#[tokio::test]
async fn a_network_deny_ignores_a_reason() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let mut request = pending_request(fixture.session, fixture.agent.clone());
    request.kind = ApprovalKind::Network;
    let (approval_id, handle) = wait_request(&fixture, request).await;

    respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "deny", "reason": "do not call this host"}),
    )
    .await;

    let resolution = handle.await.expect("the waiter did not panic");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), None);
}

#[tokio::test]
async fn an_overlong_reason_is_truncated_not_rejected() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let (approval_id, handle) = wait_request(&fixture, request).await;

    let ack = respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "deny", "reason": "x".repeat(1000)}),
    )
    .await;
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));

    let resolution = handle.await.expect("the waiter did not panic");
    let reason = resolution.user_reason().expect("the reason survives");
    assert!(reason.len() <= rsia_core::tools::policy::DISPLAY_MAX_BYTES);
    assert_eq!(reason.len(), rsia_core::tools::policy::DISPLAY_MAX_BYTES);
    assert!(reason.ends_with('…'));
}

#[tokio::test]
async fn a_secret_in_the_reason_is_redacted_before_storage() {
    let fixture = Fixture::new(vec![]);
    let conn = accepting_conn(&fixture).await;
    let request = pending_request(fixture.session, fixture.agent.clone());
    let (approval_id, handle) = wait_request(&fixture, request).await;
    let secret = "sk-abcdefghijklmnopqrstuvwxyz";

    respond(
        &fixture,
        &conn,
        json!({"approval_id": approval_id, "decision": "deny", "reason": format!("never use {secret} here")}),
    )
    .await;

    let resolution = handle.await.expect("the waiter did not panic");
    let reason = resolution.user_reason().expect("the reason survives");
    assert!(!reason.contains(secret), "reason leaked: {reason}");

    let events = fixture.events();
    for event in events {
        let text = serde_json::to_string(&event.event).expect("serializable event");
        assert!(
            !text.contains(secret),
            "secret leaked into an event: {text}"
        );
        if let SessionEvent::Approval {
            approval_id: id,
            status,
            reason,
            ..
        } = event.event
            && id == approval_id
        {
            assert_eq!(status, ApprovalStatus::Denied);
            assert_eq!(reason.as_deref(), Some("denied"));
        }
    }
}
