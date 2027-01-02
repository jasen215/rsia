#![allow(dead_code, unused_imports)]
//! The user shell boundary (spec 268): local-only, host-backed, no approval.
//!
//! A `!` command is the local operator's own shell, so it runs as the daemon
//! user and never enters an approval flow. A connection that is not the local
//! operator cannot start or cancel one.

use crate::support;

use std::sync::Arc;

use rsia_daemon::shell_user::{UserShellCancelHandler, UserShellExecHandler};
use rsia_daemon::{Handler, RequestMeta};
use rsia_protocol::{ErrorCode, ErrorObject, ShellUserExecView, UserShellRunId};
use serde_json::{Value, json};

use support::method_fixture::Fixture;

fn exec_handler(fixture: &Fixture) -> UserShellExecHandler {
    UserShellExecHandler::new(Arc::clone(&fixture.runtime))
}

async fn start(
    conn: &rsia_daemon::ConnectionContext,
    handler: &UserShellExecHandler,
    command: &str,
) -> Result<Value, ErrorObject> {
    let session = conn
        .active_session()
        .expect("the test connection is attached");
    handler
        .handle(
            json!({"session_id": session, "command": command}),
            &RequestMeta::default(),
            conn,
        )
        .await
}

async fn start_run(
    conn: &rsia_daemon::ConnectionContext,
    handler: &UserShellExecHandler,
    command: &str,
) -> UserShellRunId {
    let value = start(conn, handler, command)
        .await
        .expect("shell.user_exec is served");
    serde_json::from_value::<ShellUserExecView>(value)
        .expect("the result is a run view")
        .run_id
}

#[tokio::test]
async fn a_non_local_connection_cannot_run_a_user_shell() {
    let fixture = Fixture::new(Vec::new());
    let handler = exec_handler(&fixture);
    let conn = fixture.conn();
    let error = start(&conn, &handler, "printf hi")
        .await
        .expect_err("a channel connection is refused");
    assert_eq!(error.code_enum(), ErrorCode::Forbidden);
    assert_eq!(error.message, "user shell is local-only");
}

#[tokio::test]
async fn a_non_local_connection_cannot_cancel_a_user_shell() {
    let fixture = Fixture::new(Vec::new());
    let handler = UserShellCancelHandler::new(Arc::clone(&fixture.runtime));
    let conn = fixture.conn();
    let session = conn
        .active_session()
        .expect("the test connection is attached");
    let error = handler
        .handle(
            json!({"session_id": session, "run_id": UserShellRunId::new()}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("a channel connection is refused");
    assert_eq!(error.code_enum(), ErrorCode::Forbidden);
}

#[tokio::test]
async fn a_user_shell_reports_backend_host_and_isolation_none() {
    let mut fixture = Fixture::new(Vec::new());
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();
    start_run(&conn, &handler, "printf hi").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert_eq!(payload["backend"], json!("host"), "{payload}");
    assert_eq!(payload["isolation"], json!("none"), "{payload}");
    assert!(
        matches!(payload["group_kill"].as_str(), Some("ok" | "degraded")),
        "{payload}"
    );
    assert_eq!(payload["started"], json!(true), "{payload}");
}

#[tokio::test]
async fn a_user_shell_does_not_prompt_for_approval() {
    let mut fixture = Fixture::new(Vec::new());
    fixture.set_preset_approval("always");
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();
    let file = fixture.write_target("no-approval.txt");
    start_run(&conn, &handler, "touch no-approval.txt").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert_eq!(payload["exit_code"], json!(0), "{payload}");
    assert!(file.exists(), "the write ran without an approval prompt");
}

#[tokio::test]
async fn a_user_shell_still_refuses_a_hardline_command() {
    let mut fixture = Fixture::new(Vec::new());
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();
    start_run(&conn, &handler, "sudo true").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert_eq!(payload["error"], json!("command_blocked"), "{payload}");
    assert_eq!(payload["started"], json!(false), "{payload}");
}
