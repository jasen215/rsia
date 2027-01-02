#![allow(dead_code, unused_imports)]
//! `turn.cancel` and `session.cancel` at the method layer (p39).
//!
//! The handlers reach an in-flight turn's abort cell through the active-turn
//! registry and return an [`Ack`] without writing any session event. A cancel
//! of an unknown or already-finished turn is still an accepted no-op.

#![cfg(unix)]

use crate::support;

use rsia_daemon::{ConnectionContext, Handler, RequestMeta};
use rsia_protocol::{
    Disposition, ErrorCode, Notification, SessionEvent, SessionId, Timestamp, TurnId,
};
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::method_fixture::{
    Fixture, pending_request, receipt_disposition, receipt_turn_id, user_message,
};
use tokio::sync::mpsc;
use tokio::time::{Duration, timeout};

/// Drain notifications until `window` has elapsed with nothing left to read,
/// failing if a `message.delta` arrives.
async fn assert_no_delta(inbound: &mut mpsc::Receiver<Notification>, window: Duration) {
    let deadline = tokio::time::Instant::now() + window;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return;
        }
        match timeout(remaining, inbound.recv()).await {
            Ok(Some(notice)) => {
                assert_ne!(
                    notice.method, "message.delta",
                    "no message.delta after turn.finished"
                );
            }
            Ok(None) | Err(_) => return,
        }
    }
}

#[tokio::test]
async fn cancelling_an_unknown_turn_is_ack_without_events() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.cancel_handler();
    let params = json!({ "turn_id": TurnId::new() });

    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.cancel is served");
    assert_eq!(
        receipt,
        json!({ "accepted": true, "idempotent_replay": false })
    );
    assert!(fixture.turn_events().is_empty(), "no event was written");
}

#[tokio::test]
async fn another_connection_can_stop_the_running_turn() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::TextThenHang {
        chunks: vec!["par".into()],
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    let turn_id = receipt_turn_id(&receipt);

    // The first delta streams before the turn hangs.
    fixture.notification("message.delta").await;

    // Cancel from a different, unattached connection.
    let cancel = fixture.cancel_handler();
    let other = ConnectionContext::new(2, fixture.outbound.clone());
    let ack = cancel
        .handle(
            json!({ "turn_id": turn_id }),
            &RequestMeta::default(),
            &other,
        )
        .await
        .expect("turn.cancel is served");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["turn_id"], json!(turn_id));
    assert_eq!(finished.params["payload"]["reason"], "cancelled");

    // Exactly one TurnEnd, and it is the last event.
    let events = fixture.turn_events();
    let ends = events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        .count();
    assert_eq!(ends, 1, "exactly one turn.end");
    assert!(
        matches!(
            events.last().map(|event| &event.event),
            Some(SessionEvent::TurnEnd { .. })
        ),
        "turn.end is the last event"
    );

    // AC-1: no message.delta arrives after turn.finished.
    assert_no_delta(&mut fixture.inbound, Duration::from_millis(250)).await;
}

#[tokio::test]
async fn cancel_after_finish_is_ack_and_does_not_affect_the_next_turn() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["one".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["two".into()],
            delay: None,
        },
    ]);
    let handler = fixture.handler();

    let (first, _) = user_message("first");
    let receipt = handler
        .handle(first, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the first turn");
    let first_id = receipt_turn_id(&receipt);
    fixture.notification("turn.finished").await;

    // Cancel the finished turn again: Ack, no new events.
    let cancel = fixture.cancel_handler();
    let ack = cancel
        .handle(
            json!({ "turn_id": first_id }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is served");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));
    let ends = fixture
        .turn_events()
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        .count();
    assert_eq!(ends, 1, "the cancel wrote no second turn.end");

    // A subsequent turn completes normally.
    let (second, _) = user_message("second");
    let receipt = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("the next turn");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    assert_eq!(fixture.turn_starts(), 2);
    fixture.notification("turn.finished").await;
}

#[tokio::test]
async fn concurrent_cancels_produce_exactly_one_turn_end() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::TextThenHang {
        chunks: vec!["par".into()],
    }]);
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start is served");
    let turn_id = receipt_turn_id(&receipt);

    let delta = fixture.notification("message.delta").await;
    let partial = delta.params["payload"]["message_id"].clone();

    let cancel = fixture.cancel_handler();
    let conn = fixture.conn();
    let meta = RequestMeta::default();
    let params = json!({ "turn_id": turn_id });
    let (a, b, c, d, e, f, g, h) = tokio::join!(
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
        cancel.handle(params.clone(), &meta, &conn),
    );
    let expected = json!({ "accepted": true, "idempotent_replay": false });
    for ack in [a, b, c, d, e, f, g, h] {
        assert_eq!(ack.expect("turn.cancel is served"), expected);
    }

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["turn_id"], json!(turn_id));
    assert_eq!(finished.params["payload"]["reason"], "cancelled");
    assert_eq!(finished.params["payload"]["output_message_id"], partial);

    let events = fixture.turn_events();
    let ends = events
        .iter()
        .filter(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        .count();
    assert_eq!(ends, 1, "exactly one turn.end");
    assert!(
        matches!(
            events.last().map(|event| &event.event),
            Some(SessionEvent::TurnEnd { .. })
        ),
        "turn.end is the last event"
    );
}

#[tokio::test]
async fn session_cancel_stops_an_active_turn_and_is_ack_when_idle() {
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::TextThenHang {
            chunks: vec!["par".into()],
        },
        ScriptedTurn::Text {
            chunks: vec!["after".into()],
            delay: None,
        },
    ]);
    let session = fixture.session;
    let cancel = fixture.session_cancel_handler();

    // Idle: session.cancel returns Ack and leaves no state.
    let idle_ack = cancel
        .handle(
            json!({ "session_id": session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("session.cancel on an idle session");
    assert_eq!(
        idle_ack,
        json!({ "accepted": true, "idempotent_replay": false })
    );
    assert_eq!(fixture.runtime.active.active(session), None);

    // Start a turn and cancel it through the session.
    let handler = fixture.handler();
    let (params, _) = user_message("hello");
    let receipt = handler
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("turn.start");
    let turn_id = receipt_turn_id(&receipt);
    fixture.notification("message.delta").await;

    let ack = cancel
        .handle(
            json!({ "session_id": session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("session.cancel");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));

    let finished = fixture.notification("turn.finished").await;
    assert_eq!(finished.params["payload"]["turn_id"], json!(turn_id));
    assert_eq!(finished.params["payload"]["reason"], "cancelled");

    // A subsequent turn completes normally.
    let (second, _) = user_message("second");
    let receipt = handler
        .handle(second, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("a second turn after the cancelled one");
    assert_eq!(receipt_disposition(&receipt), Disposition::Started);
    fixture.notification("turn.finished").await;
    assert_eq!(fixture.turn_starts(), 2);
}

#[tokio::test]
async fn session_cancel_releases_the_workspace_lease() {
    let fixture = Fixture::new(vec![]);
    fixture
        .leases
        .acquire_at(
            fixture.workspace.clone(),
            None,
            fixture.session,
            Timestamp::from_millis(1_000),
        )
        .expect("A holds the workspace lease");
    assert_eq!(fixture.lease_rows(), 1);

    let handler = fixture.session_cancel_handler();
    handler
        .handle(
            json!({ "session_id": fixture.session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("session.cancel is served");

    assert_eq!(fixture.lease_rows(), 0, "cancel released the lease");
}

#[tokio::test]
async fn a_lease_release_failure_is_logged_and_still_acks() {
    let fixture = Fixture::new(vec![]);
    fixture
        .leases
        .acquire_at(
            fixture.workspace.clone(),
            None,
            fixture.session,
            Timestamp::from_millis(1_000),
        )
        .expect("the session holds the workspace lease");
    fixture
        .index
        .with_connection(|conn| conn.execute_batch("DROP TABLE workspace_leases"))
        .expect("break the lease backend");

    let handler = fixture.session_cancel_handler();
    let ack = handler
        .handle(
            json!({ "session_id": fixture.session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("a release failure must not fail the cancel");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));

    fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.paths.logs.join("daemon.log")).expect("the log");
    assert!(
        log.lines()
            .any(|line| line.contains("lease_release_failed=")),
        "the failure is logged: {log}"
    );
}

#[tokio::test]
async fn session_cancel_for_an_unknown_session_is_not_found() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let cancel = fixture.session_cancel_handler();

    let error = cancel
        .handle(
            json!({ "session_id": SessionId::new() }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect_err("an unknown session is not found");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
    assert!(fixture.turn_events().is_empty(), "no event was written");
}

#[tokio::test]
async fn session_cancel_cancels_pending_approvals() {
    let fixture = Fixture::new(vec![]);
    let hub = fixture.approval_hub();
    let session = fixture.session;
    hub.broker()
        .register(pending_request(session, fixture.agent.clone()))
        .expect("the pending approval registers");
    assert_eq!(hub.broker().pending_count(session), 1);

    let cancel = fixture.session_cancel_handler();
    let ack = cancel
        .handle(
            json!({ "session_id": session }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("session.cancel is served");
    assert_eq!(ack, json!({ "accepted": true, "idempotent_replay": false }));
    assert_eq!(hub.broker().pending_count(session), 0);
}
