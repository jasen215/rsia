#![allow(dead_code, unused_imports)]
//! Child approvals routed to the delegation root (spec 87.3 §4).
//!
//! A delegated child has no attached connection, so its approval request must
//! travel to the root session's approvers, anchored at the parent's
//! `task.delegated` event. Without an approver the child fails immediately
//! instead of waiting out the 60s timeout.

#![cfg(unix)]

use crate::support;

use std::time::Duration;

use rsia_daemon::{Handler, RequestMeta};
use rsia_protocol::{
    ApprovalId, SessionEvent, SessionId, TASK_DELEGATED_KIND, TaskId, ToolCallId, UlidId,
};
use serde_json::json;
use support::delegating::{DelegatingProvider, args, delegations, tool_result};
use support::method_fixture::{Fixture, user_message};
use tokio::time::timeout;

/// The `seq` of the parent's only `task.delegated` event.
fn delegated_seq(fixture: &Fixture) -> u64 {
    fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Custom { kind, .. } if kind == TASK_DELEGATED_KIND => Some(event.seq),
            _ => None,
        })
        .expect("the parent log records one task.delegated event")
}

/// The child session id of the parent's only delegation.
fn delegated_child(fixture: &Fixture) -> SessionId {
    let delegated = delegations(fixture);
    assert_eq!(delegated.len(), 1, "one delegation");
    serde_json::from_value(delegated[0]["child_session_id"].clone()).expect("a child session id")
}

#[tokio::test]
async fn a_child_approval_routes_to_the_parent_approver() {
    let call = ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("write:a.txt"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_preset_approval("always");

    let conn = fixture.conn_unattached();
    fixture
        .client_capabilities_handler()
        .handle(
            json!({"accepts": ["approval"]}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    fixture.attach_session(&conn, 1).await.expect("attach");

    let (params, _) = user_message("delegate the write");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("turn.start is served");

    let requested = fixture.notification("approval.requested").await;
    assert_eq!(requested.params["session_id"], json!(fixture.session));
    let child = delegated_child(&fixture);
    assert_eq!(
        requested.params["seq"].as_u64(),
        Some(delegated_seq(&fixture)),
        "the child approval is anchored at the parent's task.delegated"
    );
    assert_eq!(
        requested.params["payload"]["origin_session_id"],
        json!(child),
        "the payload names the asking child"
    );
    assert_eq!(
        requested.params["payload"]["task_id"],
        json!(TaskId::from_ulid(child.into_inner())),
        "the task id is derived from the child session"
    );

    let approval_id: ApprovalId =
        serde_json::from_value(requested.params["payload"]["approval_id"].clone())
            .expect("an approval id");
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "allow", "remember": false }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the approval is accepted");

    fixture.notification("turn.finished").await;
    assert_eq!(tool_result(&fixture, call)["status"], "completed");
}

#[tokio::test]
async fn a_child_approval_without_an_approver_fails_immediately() {
    let call = ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("write:a.txt"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_preset_approval("always");

    // No `Approval` capability, so the root has no approver to route to.
    let conn = fixture.conn();
    let (params, _) = user_message("delegate the write");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &conn)
        .await
        .expect("turn.start is served");

    // The 60s approval window must not be waited out: the turn finishes on the
    // synchronous no-approver refusal.
    let saw_request = timeout(Duration::from_secs(10), async {
        let mut saw_request = false;
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "approval.requested" {
                saw_request = true;
            }
            if notice.method == "turn.finished" {
                return saw_request;
            }
        }
    })
    .await
    .expect("the turn finished without waiting for the approval timeout");

    assert!(!saw_request, "no approval.requested without an approver");
    let child = delegated_child(&fixture);
    assert_eq!(
        fixture.approvals.broker().pending_count(child),
        0,
        "no approval is left pending for the child"
    );
}
