#![allow(dead_code, unused_imports)]
//! Approval notice routing across connections (spec 45 rule 14).
//!
//! The daemon's sender carries one session envelope per approver, anchored at
//! the notice's journal `seq` rather than minting an anchor of its own.

#![cfg(unix)]

pub mod support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::tools::policy::{
    ApprovalNotice, ApprovalRoute, ApprovalRouter, ApprovalSender, RouteError,
};
use rsia_daemon::{
    ConnectionSenders, DAEMON_PROTOCOL_VERSION, DaemonApprovalSender, DaemonLog, Handler,
    NotificationQueue, RequestMeta,
};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    ApprovalDecidedBy, ApprovalDecidedPayload, ApprovalDecision, ApprovalId, ApprovalKind,
    ApprovalRequestedPayload, BotId, ChannelId, ContentBlock, ConversationKey, ErrorCode,
    MessageRole, Notification, PeerId, SessionEvent, SessionId, TargetKind, ThreadId, Timestamp,
    ToolCallId, TurnId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::{Fixture, user_message};
use tokio::sync::mpsc;
use tokio::time::timeout;

fn payload() -> ApprovalRequestedPayload {
    ApprovalRequestedPayload {
        approval_id: ApprovalId::new(),
        kind: ApprovalKind::Tool,
        turn_id: TurnId::new(),
        summary: "write /work/a.txt".to_string(),
        deadline: Timestamp::from_millis(2),
        tool_id: Some("fs.write".to_string()),
        tool_call_id: Some(ToolCallId::new()),
        origin_session_id: None,
        task_id: None,
        suggestions: Vec::new(),
        can_remember: None,
        can_remember_session: None,
        display: None,
        execution: None,
        request_digest: None,
        snapshot_id: None,
        policy_epoch: None,
        surface: None,
    }
}

fn decided_payload() -> ApprovalDecidedPayload {
    ApprovalDecidedPayload {
        approval_id: ApprovalId::new(),
        decision: ApprovalDecision::Deny,
        decided_by: ApprovalDecidedBy::System,
        terminal_reason: None,
    }
}

fn log() -> Arc<DaemonLog> {
    let dir = tempfile::tempdir().expect("temporary log directory");
    let log = Arc::new(DaemonLog::open(dir.path()).expect("daemon log"));
    std::mem::forget(dir);
    log
}

#[tokio::test]
async fn two_approvers_receive_the_request_and_a_missing_target_fails() {
    let (a_tx, mut a_rx) = NotificationQueue::channel();
    let (b_tx, mut b_rx) = NotificationQueue::channel();
    let connections = Arc::new(ConnectionSenders::new());
    connections.register(1, a_tx);
    connections.register(2, b_tx);
    let router = Arc::new(ApprovalRouter::new());
    let session = SessionId::new();
    router.register_approver(session, 1);
    router.register_approver(session, 2);
    let sender = DaemonApprovalSender::new(
        Arc::clone(&connections),
        Arc::clone(&router),
        DAEMON_PROTOCOL_VERSION,
        log(),
    );
    let notice = ApprovalNotice {
        session_id: session,
        seq: 7,
        created_at: Timestamp::from_millis(1),
    };
    sender
        .send_requested(notice, &ApprovalRoute::Connection, &payload())
        .unwrap();
    for rx in [&mut a_rx, &mut b_rx] {
        let received = rx.recv().await.unwrap();
        assert_eq!(received.method, "approval.requested");
        assert_eq!(received.params["session_id"], serde_json::json!(session));
        assert_eq!(received.params["seq"], serde_json::json!(7));
        assert_eq!(received.params["created_at"], serde_json::json!(1));
    }
    // A connection route with no live approver for the session has nowhere to
    // deliver.
    let unapproached = ApprovalNotice {
        session_id: SessionId::new(),
        ..notice
    };
    assert_eq!(
        sender
            .send_requested(unapproached, &ApprovalRoute::Connection, &payload())
            .unwrap_err(),
        RouteError::NoApprover
    );
    // A registered approver whose queue is gone fails delivery.
    router.register_approver(session, 99);
    assert_eq!(
        sender
            .send_requested(notice, &ApprovalRoute::Connection, &payload())
            .unwrap_err(),
        RouteError::SendFailed
    );
}

#[tokio::test]
async fn a_connection_route_resolves_live_targets() {
    let (tx, mut rx) = NotificationQueue::channel();
    let connections = Arc::new(ConnectionSenders::new());
    connections.register(7, tx);
    let router = Arc::new(ApprovalRouter::new());
    let session = SessionId::new();
    let sender = DaemonApprovalSender::new(
        Arc::clone(&connections),
        Arc::clone(&router),
        DAEMON_PROTOCOL_VERSION,
        log(),
    );
    let notice = ApprovalNotice {
        session_id: session,
        seq: 7,
        created_at: Timestamp::from_millis(1),
    };
    // The route was frozen before the approver attached; delivery resolves the
    // live router at send time, so 7 still receives the notice.
    let route = ApprovalRoute::Connection;
    router.register_approver(session, 7);
    sender.send_requested(notice, &route, &payload()).unwrap();
    assert_eq!(
        next_method(&mut rx, "approval.requested").await.method,
        "approval.requested"
    );
}

#[tokio::test]
async fn an_unavailable_route_returns_no_approver() {
    let (tx, mut rx) = NotificationQueue::channel();
    let connections = Arc::new(ConnectionSenders::new());
    connections.register(1, tx);
    let router = Arc::new(ApprovalRouter::new());
    let session = SessionId::new();
    router.register_approver(session, 1);
    let sender = DaemonApprovalSender::new(
        Arc::clone(&connections),
        Arc::clone(&router),
        DAEMON_PROTOCOL_VERSION,
        log(),
    );
    let notice = ApprovalNotice {
        session_id: session,
        seq: 7,
        created_at: Timestamp::from_millis(1),
    };
    assert_eq!(
        sender
            .send_requested(notice, &ApprovalRoute::Unavailable, &payload())
            .unwrap_err(),
        RouteError::NoApprover
    );
    // A channel route has no delivery seam yet (110.2 Task 5); it refuses
    // rather than silently dropping the request.
    let channel_route = ApprovalRoute::channel(&ConversationKey {
        channel_id: ChannelId::new("feishu-main"),
        bot_id: BotId::new("rsia-bot"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group_1"),
        thread_id: Some(ThreadId::new("omt_thread_9")),
    });
    assert_eq!(
        sender
            .send_requested(notice, &channel_route, &payload())
            .unwrap_err(),
        RouteError::NoApprover
    );
    assert!(rx.try_recv().is_err(), "nothing was delivered");
}

/// Wait for `method` on `rx`, skipping unrelated notifications.
async fn next_method(rx: &mut mpsc::Receiver<Notification>, method: &str) -> Notification {
    timeout(Duration::from_secs(30), async {
        loop {
            let notice = rx.recv().await.expect("the connection stays open");
            if notice.method == method {
                return notice;
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {method} notification within 30s"))
}

/// The seq of the assistant message that carries a tool call in `fixture`'s
/// log. It is the journal anchor the pending approval notice was taken from.
fn assistant_tool_call_seq(fixture: &Fixture) -> u64 {
    fixture
        .events()
        .into_iter()
        .rev()
        .find_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Assistant
                    && message
                        .content
                        .iter()
                        .any(|block| matches!(block, ContentBlock::ToolCall { .. })) =>
            {
                Some(event.seq)
            }
            _ => None,
        })
        .expect("the turn journaled an assistant message with a tool call")
}

#[tokio::test]
async fn two_approvers_share_one_request_and_one_decision() {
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

    // Connection 1 is the fixture's own queue; connection 2 gets its own id,
    // queue, and registry entry so both are real delivery targets.
    let (second_tx, mut second_rx) = NotificationQueue::channel();
    fixture.connections.register(2, second_tx.clone());
    let first = fixture.conn();
    let second = fixture.conn_with(2, second_tx);
    for conn in [&first, &second] {
        fixture
            .client_capabilities_handler()
            .handle(
                json!({"accepts": ["approval"]}),
                &RequestMeta::default(),
                conn,
            )
            .await
            .expect("the connection accepts approvals");
    }

    let (params, _) = user_message("force write");
    fixture
        .handler()
        .handle(params, &RequestMeta::default(), &first)
        .await
        .expect("turn.start is served");

    let requested_first = next_method(&mut fixture.inbound, "approval.requested").await;
    let requested_second = next_method(&mut second_rx, "approval.requested").await;

    let first_payload = &requested_first.params["payload"];
    let second_payload = &requested_second.params["payload"];
    let approval_id: ApprovalId =
        serde_json::from_value(first_payload["approval_id"].clone()).expect("an approval id");
    assert_eq!(
        second_payload["approval_id"],
        json!(approval_id),
        "both approvers see the same approval"
    );

    // AC-21: both envelopes are anchored at the journal seq of the assistant
    // message that carries the tool call, and that seq is positive.
    let anchor = assistant_tool_call_seq(&fixture);
    assert!(anchor > 0, "the journal anchor is positive");
    for requested in [&requested_first, &requested_second] {
        assert_eq!(
            requested.params["seq"].as_u64(),
            Some(anchor),
            "approval.requested is anchored at the assistant message"
        );
    }

    // Answering on connection 1 resolves the one pending approval and tells
    // the other approver, at the same anchor.
    fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "deny" }),
            &RequestMeta::default(),
            &first,
        )
        .await
        .expect("the denial is accepted");

    let decided = next_method(&mut second_rx, "approval.decided").await;
    assert_eq!(decided.params["payload"]["approval_id"], json!(approval_id));
    assert_eq!(decided.params["payload"]["decision"], json!("deny"));
    assert_eq!(
        decided.params["seq"].as_u64(),
        Some(anchor),
        "approval.decided keeps the request's anchor"
    );

    // The entry is final, so a second answer replays the acknowledgement and
    // decides nothing: the denial above is the one decision (spec 316.2 §3.2.3).
    let duplicate = fixture
        .approval_respond_handler()
        .handle(
            json!({ "approval_id": approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &second,
        )
        .await
        .expect("a second answer is acknowledged as a replay");
    assert_eq!(duplicate["accepted"], json!(true));
    assert_eq!(duplicate["idempotent_replay"], json!(true));

    next_method(&mut fixture.inbound, "turn.finished").await;
    let tools = fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message) if message.role == MessageRole::Tool => Some(message),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(tools.len(), 1, "the denied call is still paired");
    assert!(tools[0].is_error);
    assert_eq!(
        std::fs::read_to_string(fixture.write_target(target)).expect("the file stays"),
        "before\n",
        "the denial changed nothing"
    );
}

#[test]
fn an_undeliverable_decision_is_logged() {
    let connections = Arc::new(ConnectionSenders::new());
    let log = log();
    let router = Arc::new(ApprovalRouter::new());
    let sender = DaemonApprovalSender::new(
        Arc::clone(&connections),
        router,
        DAEMON_PROTOCOL_VERSION,
        Arc::clone(&log),
    );
    let notice = ApprovalNotice {
        session_id: SessionId::new(),
        seq: 7,
        created_at: Timestamp::from_millis(1),
    };
    let route = ApprovalRoute::channel(&ConversationKey {
        channel_id: ChannelId::new("feishu-main"),
        bot_id: BotId::new("rsia-bot"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group_1"),
        thread_id: None,
    });
    sender.send_decided(notice, &route, &decided_payload());
    drop(sender);
    log.flush();
    let text = std::fs::read_to_string(log.path()).expect("daemon log");
    assert!(
        text.contains("approval decision notification dropped: no channel delivery"),
        "{text}"
    );
}

#[tokio::test]
async fn dropped_approvals_are_aggregated_once_per_window() {
    let connections = Arc::new(ConnectionSenders::new());
    let log = log();
    let router = Arc::new(ApprovalRouter::new());
    let sender = DaemonApprovalSender::new(
        Arc::clone(&connections),
        Arc::clone(&router),
        DAEMON_PROTOCOL_VERSION,
        Arc::clone(&log),
    );
    let session = SessionId::new();
    // 99 is an approver with no live queue, so every delivery fails.
    router.register_approver(session, 99);
    let notice = ApprovalNotice {
        session_id: session,
        seq: 7,
        created_at: Timestamp::from_millis(1),
    };
    for _ in 0..3 {
        let _ = sender.send_requested(notice, &ApprovalRoute::Connection, &payload());
    }
    drop(sender);
    log.flush();
    let text = std::fs::read_to_string(log.path()).expect("daemon log");
    let counted: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("approval notification dropped method=approval.requested"))
        .collect();
    assert_eq!(counted.len(), 1, "{text}");
    assert!(counted[0].contains("count=3"), "{text}");
    assert!(counted[0].contains("conn=99"), "{text}");
    assert!(counted[0].contains(&format!("session={session}")), "{text}");
}
