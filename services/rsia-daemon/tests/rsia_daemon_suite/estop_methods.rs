#![allow(dead_code, unused_imports)]
//! `security.estop` and `security.resume` at the method layer (spec 58, AC-1
//! through AC-7).
//!
//! Every test drives the real router over the fixture's data root, so the row
//! `security.status` reports is the row a restarted process would read.

#![cfg(unix)]

use crate::support;

use std::sync::Arc;

use rsia_core::turn::{AbortCell, SystemClock};
use rsia_daemon::{ConnectionContext, EstopService, Handler, RequestMeta, Router};
use rsia_protocol::{ErrorCode, SessionId, TurnId};
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use support::method_fixture::{Fixture, user_message};

/// A router and the connection it serves, over a root with no scripted turn.
fn wired() -> (Fixture, Router, ConnectionContext) {
    let fixture = Fixture::new(vec![]);
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn();
    (fixture, router, conn)
}

async fn dispatch(
    router: &Router,
    conn: &ConnectionContext,
    method: &str,
    params: Value,
) -> Result<Value, rsia_protocol::ErrorObject> {
    router.dispatch(method, params, conn).await
}

#[tokio::test]
async fn estop_persists_and_status_reports_it() {
    let (fixture, router, conn) = wired();
    let ack = dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("security.estop is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));

    let status = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("security.status is served");
    assert_eq!(status["engaged"], json!(true));
    assert_eq!(status["scope"], json!("global"));
    assert_eq!(status["reason"], json!("operator"));
    assert!(
        status["since"].as_i64().is_some(),
        "the engaged time is reported: {status}"
    );

    // AC-3: the row survives a new service, so a restart reads the same stop.
    let restarted = EstopService::new(Arc::clone(&fixture.index), Arc::new(SystemClock));
    assert!(restarted.snapshot().state.engaged);
    assert!(
        fixture.index.runtime_state("estop").unwrap().is_some(),
        "the document is stored under the estop key"
    );
}

#[tokio::test]
async fn a_second_estop_is_an_idempotent_ack() {
    let (_fixture, router, conn) = wired();
    dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the first stop is served");
    let before = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    let ack = dispatch(&router, &conn, "security.estop", json!({"reason": "again"}))
        .await
        .expect("the second stop is served");
    assert_eq!(
        ack,
        json!({"accepted": true, "idempotent_replay": true}),
        "a repeated global stop changes nothing"
    );
    let after = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(after["since"], before["since"], "the entry is untouched");
    assert_eq!(after["reason"], json!("operator"), "the first reason stays");
}

#[tokio::test]
async fn a_global_estop_upgrades_a_session_stop() {
    let (_fixture, router, conn) = wired();
    let other = SessionId::new();
    let scoped = json!({"scope": {"session_id": other.to_string()}, "reason": "one session"});
    let first = dispatch(&router, &conn, "security.estop", scoped.clone())
        .await
        .expect("the scoped stop is served");
    assert_eq!(first["idempotent_replay"], json!(false));

    // A repeated local stop is idempotent: only Global may upgrade.
    let repeat = dispatch(&router, &conn, "security.estop", scoped)
        .await
        .expect("the repeat is served");
    assert_eq!(repeat["idempotent_replay"], json!(true));

    let status = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["scope"], json!({"session_id": other.to_string()}));

    let upgrade = dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "everything"}),
    )
    .await
    .expect("the global stop is served");
    assert_eq!(
        upgrade["idempotent_replay"],
        json!(false),
        "a global stop upgrades a local entry"
    );
    let status = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["scope"], json!("global"));
    assert_eq!(status["reason"], json!("everything"));
}

#[tokio::test]
async fn resume_requires_an_explicit_call() {
    let (_fixture, router, conn) = wired();
    dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    for _ in 0..3 {
        let status = dispatch(&router, &conn, "security.status", json!({}))
            .await
            .expect("status");
        assert_eq!(
            status["engaged"],
            json!(true),
            "reading the state never resumes it"
        );
    }

    let ack = dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "cleared"}),
    )
    .await
    .expect("resume is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    let status = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["engaged"], json!(false));
    assert!(status.get("since").is_none(), "{status}");
    assert!(status.get("reason").is_none(), "{status}");
}

#[tokio::test]
async fn estop_and_resume_write_audit_and_notification() {
    let (mut fixture, router, conn) = wired();
    dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "operator clear"}),
    )
    .await
    .expect("resume is served");

    let engaged = fixture.notification("security.state_changed").await;
    assert_eq!(engaged.params["payload"]["engaged"], json!(true));
    assert_eq!(engaged.params["payload"]["scope"], json!("global"));
    assert_eq!(engaged.params["payload"]["area"], json!("estop"));
    assert_eq!(engaged.params["payload"]["reason"], json!("operator"));
    let resumed = fixture.notification("security.state_changed").await;
    assert_eq!(resumed.params["payload"]["engaged"], json!(false));
    assert_eq!(resumed.params["payload"]["area"], json!("estop"));

    let records = fixture.audit_records("security.estop_engaged");
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["fields"]["scope"], json!("global"));
    assert_eq!(record["fields"]["actor"], json!("connection:1"));
    assert_eq!(record["fields"]["reason"], json!("operator"));
    assert!(
        record["fields"]["engaged_at"].as_i64().is_some(),
        "the audit carries the millisecond stamp: {record}"
    );

    let records = fixture.audit_records("security.estop_resumed");
    assert_eq!(records.len(), 1, "{records:?}");
    let record = &records[0];
    assert_eq!(record["fields"]["reason"], json!("operator clear"));
    assert!(
        record["fields"]["resumed_at"].as_i64().is_some(),
        "the audit carries the millisecond stamp: {record}"
    );
}

#[tokio::test]
async fn a_failed_state_write_returns_an_error_and_cancels_nothing() {
    let (fixture, router, conn) = wired();
    let cell = Arc::new(AbortCell::new());
    let _registration = fixture.runtime.active.register(
        fixture.session,
        fixture.agent.clone(),
        TurnId::new(),
        Arc::clone(&cell),
    );
    // Drop the table and rebuild it so reads still work and every insert is
    // refused: the failure this test needs is a write failure, not an
    // unreadable row (which is fail-closed and would make the stop a no-op).
    fixture
        .index
        .with_connection(|connection| {
            connection.execute_batch(
                "DROP TABLE runtime_security_state; \
                 CREATE TABLE runtime_security_state (\"key\" TEXT PRIMARY KEY, \
                 value_json TEXT, updated_at INTEGER, CHECK (0));",
            )
        })
        .expect("the state table refuses every row");

    let error = dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect_err("a failed write is an error");
    assert_eq!(error.code_enum(), ErrorCode::InternalError);
    assert_eq!(cell.cause(), None, "nothing was cancelled");
    assert!(
        !cell.token().is_cancelled(),
        "the running turn keeps its token"
    );
}

#[tokio::test]
async fn an_otp_protected_stop_cannot_be_resumed_in_v0_2() {
    let (fixture, router, conn) = wired();
    fixture
        .index
        .with_connection(|connection| {
            connection.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params![
                    "estop",
                    r#"{"engaged":true,"scope":"global","reason":"operator","resume_requires_otp":true}"#
                ],
            )
        })
        .expect("an OTP-protected stop");

    let error = dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "cleared", "otp": "000000"}),
    )
    .await
    .expect_err("v0.2 has no OTP verifier");
    assert_eq!(error.code_enum(), ErrorCode::NotImplemented);
    assert_eq!(error.message, "otp verification is not implemented");
    let status = dispatch(&router, &conn, "security.status", json!({}))
        .await
        .expect("status");
    assert_eq!(status["engaged"], json!(true), "the stop survives");
}

#[tokio::test]
async fn an_idempotent_resume_writes_no_second_audit() {
    let (fixture, router, conn) = wired();
    dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "cleared"}),
    )
    .await
    .expect("the first resume is served");
    let ack = dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "again"}),
    )
    .await
    .expect("the second resume is served");
    assert_eq!(ack, json!({"accepted": true, "idempotent_replay": true}));
    assert_eq!(
        fixture.audit_records("security.estop_resumed").len(),
        1,
        "an idempotent resume records nothing new"
    );
}

/// A start after a resume is served again, so the stop is not sticky.
#[tokio::test]
async fn a_turn_started_after_a_resume_is_not_refused() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let router = Router::from_catalog(fixture.shared(true));
    let conn = fixture.conn();
    dispatch(
        &router,
        &conn,
        "security.estop",
        json!({"reason": "operator"}),
    )
    .await
    .expect("the stop is served");
    let (params, _) = user_message("hello");
    let error = router
        .dispatch("turn.start", params, &conn)
        .await
        .expect_err("a stopped daemon refuses a turn");
    assert_eq!(error.code_enum(), ErrorCode::EstopActive);

    dispatch(
        &router,
        &conn,
        "security.resume",
        json!({"reason": "cleared"}),
    )
    .await
    .expect("resume is served");
    fixture.run_turn("hello").await;
    assert_eq!(fixture.turn_starts(), 1);
}

/// The handler records the actor of the connection that asked.
#[tokio::test]
async fn the_audit_actor_names_the_connection() {
    let (fixture, _, _) = wired();
    let handler = rsia_daemon::SecurityEstopHandler::new(fixture.shared(true));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = ConnectionContext::new(7, outbound);
    handler
        .handle(
            json!({"reason": "operator"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the stop is served");
    let records = fixture.audit_records("security.estop_engaged");
    assert_eq!(records[0]["fields"]["actor"], json!("connection:7"));
}
