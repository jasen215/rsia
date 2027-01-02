#![allow(dead_code, unused_imports)]
//! Emergency stop acceptance (spec 58 §7, AC-1 through AC-8).
//!
//! These tests drive the real router against a real data root and a real turn
//! loop. The method-layer tests (`estop_methods.rs`) fix the state machine;
//! this file fixes what a stop does to work that is already running.

#![cfg(unix)]

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_core::turn::SystemClock;
use rsia_daemon::{EstopService, Handler, RequestMeta, Router};
use rsia_protocol::{AbortCauseView, ErrorCode, SessionEvent, SessionId, TurnEndReason};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, pending_request, user_message};
use tokio::time::timeout;

/// A router over a fixture with the given scripted provider turns.
fn wired(turns: Vec<ScriptedTurn>) -> (Fixture, Router) {
    let fixture = Fixture::new(turns);
    let router = Router::from_catalog(fixture.shared(true));
    (fixture, router)
}

async fn dispatch(
    router: &Router,
    fixture: &Fixture,
    method: &str,
    params: Value,
) -> Result<Value, rsia_protocol::ErrorObject> {
    router.dispatch(method, params, &fixture.conn()).await
}

/// The last `turn.end` on the session log, with its attribution.
fn last_turn_end(fixture: &Fixture) -> (TurnEndReason, Option<AbortCauseView>) {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::TurnEnd {
                reason,
                abort_cause,
                ..
            } => Some((reason, abort_cause)),
            _ => None,
        })
        .next_back()
        .expect("the session log holds a turn.end")
}

/// AC-1 and AC-7: a running turn stops within two seconds, and the closed turn
/// says the stop caused it in both places a client can read.
#[tokio::test]
async fn an_estop_cancels_a_running_turn_within_two_seconds() {
    let (mut fixture, router) = wired(vec![ScriptedTurn::Hang]);
    let conn = fixture.conn();
    let (params, _) = user_message("work");
    router
        .dispatch("turn.start", params, &conn)
        .await
        .expect("the turn starts");

    let ack = router
        .dispatch("security.estop", json!({"reason": "operator"}), &conn)
        .await
        .expect("the stop is served");
    assert_eq!(ack["accepted"], json!(true));

    let finished = timeout(
        Duration::from_secs(2),
        fixture.notification("turn.finished"),
    )
    .await
    .expect("the turn finishes within two seconds");
    // AC-8: the notification mirrors the event's attribution.
    assert_eq!(finished.params["payload"]["abort_cause"], json!("estop"));
    let (reason, cause) = last_turn_end(&fixture);
    assert_eq!(reason, TurnEndReason::Cancelled);
    assert_eq!(cause, Some(AbortCauseView::Estop));
}

/// AC-1 and AC-2: a pending approval is withdrawn, so nothing waits for a
/// decision a stopped daemon must not honour.
#[tokio::test]
async fn an_estop_withdraws_a_pending_approval() {
    let (fixture, router) = wired(vec![]);
    let hub = fixture.approval_hub();
    hub.broker()
        .register(pending_request(fixture.session, fixture.agent.clone()))
        .expect("the pending approval registers");
    assert_eq!(hub.broker().pending_count(fixture.session), 1);

    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    assert_eq!(
        hub.broker().pending_count(fixture.session),
        0,
        "the stop withdraws the approval"
    );
}

/// AC-2: no new turn starts while the stop is engaged.
#[tokio::test]
async fn a_turn_started_after_an_estop_is_refused() {
    let (fixture, router) = wired(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");

    let (params, _) = user_message("work");
    let error = router
        .dispatch("turn.start", params, &fixture.conn())
        .await
        .expect_err("a stopped daemon refuses a turn");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);
    assert!(
        fixture.turn_events().is_empty(),
        "the refusal writes no event"
    );
}

/// AC-3: the stop is in the data root, so a restarted process serves it.
#[tokio::test]
async fn a_restart_keeps_the_stop() {
    let (fixture, router) = wired(vec![]);
    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");

    // A fresh service over the same index is what the next process builds.
    let restarted = EstopService::new(Arc::clone(&fixture.index), Arc::new(SystemClock));
    let snapshot = restarted.snapshot();
    assert!(snapshot.state.engaged);
    assert_eq!(snapshot.state.reason.as_deref(), Some("operator"));
    assert!(
        fixture.index.runtime_state("estop").unwrap().is_some(),
        "the row is the durable record"
    );
}

/// AC-4: reading the state never clears it; only `security.resume` does.
#[tokio::test]
async fn only_an_explicit_resume_clears_the_stop() {
    let (fixture, router) = wired(vec![]);
    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    for _ in 0..2 {
        let status = dispatch(&router, &fixture, "security.status", json!({}))
            .await
            .expect("status");
        assert_eq!(status["engaged"], json!(true));
    }
    dispatch(
        &router,
        &fixture,
        "security.resume",
        json!({"reason": "cleared"}),
    )
    .await
    .expect("resume is served");
    let status = dispatch(&router, &fixture, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["engaged"], json!(false));
}

/// AC-5: a repeated stop is idempotent and a global stop upgrades a local one.
#[tokio::test]
async fn repeated_stops_are_idempotent_and_global_upgrades() {
    let (fixture, router) = wired(vec![]);
    let other = SessionId::new();
    let scoped = json!({"scope": {"session_id": other.to_string()}, "reason": "one"});
    let first = dispatch(&router, &fixture, "security.estop", scoped.clone())
        .await
        .expect("the scoped stop is served");
    assert_eq!(first["idempotent_replay"], json!(false));
    let repeat = dispatch(&router, &fixture, "security.estop", scoped)
        .await
        .expect("the repeat is served");
    assert_eq!(repeat["idempotent_replay"], json!(true));

    let upgrade = dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "all"}),
    )
    .await
    .expect("the global stop is served");
    assert_eq!(upgrade["idempotent_replay"], json!(false));
    let status = dispatch(&router, &fixture, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["scope"], json!("global"));
}

/// AC-6 and AC-7: a stop during a turn leaves an audit record naming the
/// connection, and the closed turn keeps its attribution.
#[tokio::test]
async fn an_estop_during_a_turn_leaves_audit_and_attribution() {
    let (mut fixture, router) = wired(vec![ScriptedTurn::Hang]);
    let conn = fixture.conn();
    let (params, _) = user_message("work");
    router
        .dispatch("turn.start", params, &conn)
        .await
        .expect("the turn starts");
    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    timeout(
        Duration::from_secs(2),
        fixture.notification("turn.finished"),
    )
    .await
    .expect("the turn finishes");

    let audits = fixture.audit_records("security.estop_engaged");
    assert_eq!(audits.len(), 1, "{audits:?}");
    assert_eq!(audits[0]["fields"]["actor"], json!("connection:1"));
    assert_eq!(audits[0]["fields"]["reason"], json!("operator"));

    let (reason, cause) = last_turn_end(&fixture);
    assert_eq!(reason, TurnEndReason::Cancelled);
    assert_eq!(cause, Some(AbortCauseView::Estop));
}

/// The handler is reachable directly, as an in-process caller uses it.
#[tokio::test]
async fn the_resume_handler_accepts_an_operator_request() {
    let (fixture, router) = wired(vec![]);
    dispatch(
        &router,
        &fixture,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    let handler = rsia_daemon::SecurityResumeHandler::new(fixture.shared(true));
    let ack = handler
        .handle(
            json!({"reason": "cleared"}),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("resume is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
}
