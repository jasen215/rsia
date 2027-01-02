#![allow(dead_code, unused_imports)]
//! Approver registration lifecycle (spec 45.1).
//!
//! Registration tests use the real client order: `client.capabilities` first,
//! then `session.attach`. Never call `attach_session` before
//! `client_capabilities_handler` in these tests. That reversed order is how the
//! old fixture hid the missing attach registration, and it must not come back.

#![cfg(unix)]

use crate::support;

use rsia_daemon::ClientCapabilitiesHandler;
use rsia_daemon::Router;
use rsia_daemon::session::SessionDetachHandler;
use rsia_daemon::{ConnectionContext, Handler, NotificationQueue, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalId, AttachmentId, Capability, ContentBlock, ErrorCode, MessageRole, SessionEvent,
    SessionId, ToolCallId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use std::sync::Arc;
use support::method_fixture::{Fixture, pending_request, user_message};

#[tokio::test]
async fn capabilities_then_attach_registers_the_approver() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("capabilities accepted");
    assert!(
        !fixture.approvals.router().has_approver(fixture.session),
        "no session is bound yet"
    );

    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");
    assert!(fixture.approvals.router().has_approver(fixture.session));
}

#[tokio::test]
async fn attach_without_the_capability_does_not_register() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");
    assert!(!fixture.approvals.router().has_approver(fixture.session));
}

// The same closed-queue setup exists in `session_replay.rs`, where it asserts
// slot release. Here the assertion is ordering: registration must already have
// happened when replay delivery fails.
#[tokio::test]
async fn attach_registers_the_approver_before_replay_delivery() {
    let fixture = Fixture::new(vec![]);
    let (outbound, receiver) = NotificationQueue::channel();
    drop(receiver);
    let conn = ConnectionContext::new(1, outbound);
    conn.set_capabilities([Capability::Approval]);

    let handle = fixture
        .attach_session(&conn, 1)
        .await
        .expect("a detached replay still returns a handle");
    assert_eq!(handle.last_seq, 0);
    assert!(
        !fixture
            .runtime
            .attachment_hub
            .contains(handle.attachment_id)
    );
    assert!(
        fixture.approvals.router().has_approver(fixture.session),
        "registration precedes the replay-phase delivery"
    );
}

#[tokio::test]
async fn a_failed_attach_does_not_register() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);

    let unknown = SessionId::new();
    fixture
        .attach_session_to(unknown, &conn, 1)
        .await
        .expect_err("the session does not exist");
    assert!(!fixture.approvals.router().has_approver(unknown));

    let invalid = fixture
        .attach_session(&conn, 0)
        .await
        .expect_err("from_seq 0 is invalid");
    assert_eq!(invalid.code_enum(), ErrorCode::InvalidParams);
    assert!(!fixture.approvals.router().has_approver(fixture.session));
}

#[tokio::test]
async fn repeated_attach_keeps_one_approver() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("first attach");
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("second attach");
    assert_eq!(fixture.approvals.router().targets(fixture.session).len(), 1);
}

#[tokio::test]
async fn turn_start_registration_is_idempotent() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    }]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");

    let (params, _) = user_message("hello");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("turn.start is served");

    assert_eq!(
        fixture.approvals.router().targets(fixture.session).len(),
        1,
        "the turn.start repeat must not grow the set"
    );
    fixture.notification("turn.finished").await;
}

#[tokio::test]
async fn detach_keeps_the_approver_and_the_pending_answer() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);
    let handle = fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");

    let pending = fixture
        .approvals
        .broker()
        .register(pending_request(fixture.session, fixture.agent.clone()))
        .expect("the approval registers");

    SessionDetachHandler::new()
        .handle(
            json!({ "attachment_id": handle.attachment_id }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("detach is idempotent");
    assert!(fixture.approvals.router().has_approver(fixture.session));

    let ack = fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": pending.approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("a detached connection still answers");
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(fixture.approvals.broker().pending_count(fixture.session), 0);
}

#[tokio::test]
async fn detach_with_an_unknown_attachment_keeps_the_approver() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");

    SessionDetachHandler::new()
        .handle(
            json!({ "attachment_id": AttachmentId::new() }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("an unknown attachment is a no-op");
    assert!(fixture.approvals.router().has_approver(fixture.session));
}

#[tokio::test]
async fn closing_the_last_approver_cancels_pending_approvals() {
    let fixture = Fixture::new(vec![]);
    let first = fixture.conn_unattached();
    first.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&first, 1)
        .await
        .expect("first attach");

    let (second_tx, _second_rx) = NotificationQueue::channel();
    fixture.connections.register(2, second_tx.clone());
    let second = ConnectionContext::new(2, second_tx);
    second.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&second, 1)
        .await
        .expect("second attach");

    fixture
        .approvals
        .broker()
        .register(pending_request(fixture.session, fixture.agent.clone()))
        .expect("the approval registers");

    let router = Router::from_catalog(fixture.shared(true));
    router.connection_closed(2, Some(fixture.session));
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        1,
        "one approver still remains"
    );
    assert!(fixture.approvals.router().has_approver(fixture.session));

    router.connection_closed(1, Some(fixture.session));
    assert!(!fixture.approvals.router().has_approver(fixture.session));
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        0,
        "the last approver leaving cancels the pending approval"
    );
}

#[tokio::test]
async fn a_call_without_an_approver_is_logged_with_the_session_and_tool() {
    let target = "no-approver.txt";
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_write").expect("a non-empty tool id"),
        json!({ "path": target, "content": "forced\n", "force_write": true }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    fixture.set_preset_approval("never");
    std::fs::write(fixture.write_target(target), "before\n").expect("force_write target");

    // The pre-attached fixture connection declares no capability, so this
    // session has no approver. This is a refusal test, not a registration test.
    let conn = fixture.conn();
    let (params, _) = user_message("force write");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("turn.start is served");
    fixture.notification("turn.finished").await;

    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(fixture.runtime.log.path()).expect("daemon log");
    assert!(text.contains("approval.no_approver"), "{text}");
    assert!(
        text.contains(&format!("session={}", fixture.session)),
        "{text}"
    );
    assert!(text.contains("tool=fs.write"), "{text}");
    assert!(text.contains("reason=no_approver"), "{text}");
    let events = fixture.events();
    let turn = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::TurnStart { turn_id, .. } => Some(*turn_id),
            _ => None,
        })
        .expect("the turn started");
    let no_approver = text
        .lines()
        .find(|line| line.contains("approval.no_approver"))
        .expect("the no approver line");
    assert!(
        no_approver.ends_with(&format!(" turn={turn}")),
        "{no_approver}"
    );
    let denied = text
        .lines()
        .find(|line| {
            line.contains("approval.audit event=denied") && line.contains("reason=no_approver")
        })
        .expect("the denied audit line");
    assert!(denied.ends_with(&format!(" turn={turn}")), "{denied}");
    assert_eq!(
        fixture.approvals.broker().pending_count(fixture.session),
        0,
        "a refused call never enters the pending table"
    );

    let tool = events
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
            _ => None,
        })
        .expect("the denied call is journaled");
    assert!(tool.is_error);
    let result: String = tool
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(result.contains("approval_denied"), "{result}");
    assert!(result.contains("no_approver"), "{result}");
}

#[tokio::test]
async fn capabilities_after_attach_registers_the_approver() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");
    assert!(!fixture.approvals.router().has_approver(fixture.session));

    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("capabilities accepted");
    assert!(fixture.approvals.router().has_approver(fixture.session));
}

#[tokio::test]
async fn capability_before_attach_is_logged() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("capabilities accepted");

    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(fixture.runtime.log.path()).expect("daemon log");
    assert!(text.contains("approval.capability_before_attach"), "{text}");
    assert!(text.contains("conn=1"), "{text}");
    assert!(text.contains("capability arrived before attach"), "{text}");

    let errors = std::fs::read_to_string(fixture.runtime.log.errors_path()).expect("error log");
    assert!(
        !errors.contains("approval.capability_before_attach"),
        "the normal pre-attach handshake must not be an error: {errors}"
    );
}

#[tokio::test]
async fn repeated_capabilities_without_approval_keeps_the_approver() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    conn.set_capabilities([Capability::Approval]);
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");

    fixture
        .client_capabilities_handler()
        .handle(json!({"accepts": []}), &RequestMeta::default(), &conn)
        .await
        .expect("an empty set is accepted");

    assert!(conn.has_capability(Capability::Approval));
    assert!(fixture.approvals.router().has_approver(fixture.session));
}

#[tokio::test]
async fn capabilities_without_an_approval_hub_is_acknowledged() {
    let fixture = Fixture::new(vec![]);
    let conn = fixture.conn_unattached();
    let ack = ClientCapabilitiesHandler::new(None, Arc::clone(&fixture.runtime.log))
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("capabilities are still acknowledged");
    assert_eq!(ack["accepted"], json!(true));

    fixture.runtime.log.flush();
    let text = std::fs::read_to_string(fixture.runtime.log.path()).expect("daemon log");
    assert!(
        !text.contains("approval.capability_before_attach"),
        "no approval hub means no registration warning: {text}"
    );
}

#[tokio::test]
async fn real_handshake_order_routes_an_approval_request_to_the_connection() {
    let target = "approval.txt";
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_write").expect("a non-empty tool id"),
        json!({ "path": target, "content": "forced\n", "force_write": true }),
    );
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(vec![call]),
        ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        },
    ]);
    fixture.set_preset_approval("never");
    std::fs::write(fixture.write_target(target), "before\n").expect("force_write target");

    let conn = fixture.conn_unattached();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("capabilities accepted");
    fixture
        .attach_session(&conn, 1)
        .await
        .expect("attach succeeds");

    let (params, _) = user_message("force write");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("turn.start is served");

    let requested = fixture.notification("approval.requested").await;
    assert_eq!(requested.params["payload"]["tool_id"], json!("fs.write"));
    assert_eq!(fixture.approvals.broker().pending_count(fixture.session), 1);

    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "deny" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the denial is accepted");
    fixture.notification("turn.finished").await;
}
