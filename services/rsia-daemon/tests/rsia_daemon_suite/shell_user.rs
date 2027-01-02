#![allow(dead_code, unused_imports)]
//! The user shell methods end to end (spec 147 §4.3, AC-2..AC-9, AC-13..AC-15).

use crate::support;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::sandbox::NetworkOnDenied;
use rsia_daemon::shell_user::{UserShellCancelHandler, UserShellExecHandler};
use rsia_daemon::{ConnectionContext, Handler, NotificationQueue, RequestMeta};
use rsia_protocol::{
    ErrorCode, ErrorObject, SessionEvent, SessionId, ShellUserCancelView, ShellUserExecView,
    UserShellRunId,
};
use rsia_storage::registry::Registry as _;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use tokio::time::timeout;

use support::method_fixture::{Fixture, danger_full_access_sandbox, proxy_sandbox};

fn danger_fixture() -> Fixture {
    let fixture = Fixture::new_with_sandbox_config(Vec::new(), danger_full_access_sandbox());
    fixture.set_preset_sandbox("danger_full_access");
    fixture
}

fn exec_handler(fixture: &Fixture) -> UserShellExecHandler {
    UserShellExecHandler::new(Arc::clone(&fixture.runtime))
}

fn cancel_handler(fixture: &Fixture) -> UserShellCancelHandler {
    UserShellCancelHandler::new(Arc::clone(&fixture.runtime))
}

fn profile_session(fixture: &Fixture, profile: &str) -> SessionId {
    fixture
        .registry
        .create_session(rsia_storage::registry::CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: rsia_protocol::ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            security_profile: Some(profile.into()),
        })
        .expect("session")
        .session_id
}

#[tokio::test]
async fn ac3_a_read_only_session_shell_uses_the_session_profile() {
    let mut fixture = Fixture::new_with_sandbox_config(Vec::new(), danger_full_access_sandbox());
    let session = profile_session(&fixture, "read-only");
    let conn = fixture.conn_for(session).with_local_operator();
    let handler = exec_handler(&fixture);
    start_run(&conn, &handler, "printf ok").await;
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(finished.params["payload"]["sandbox"], json!("read_only"));
}

/// The payload one `shell.user_exec` call returns.
async fn start(
    conn: &ConnectionContext,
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

/// The accepted run id from one `shell.user_exec` call.
async fn start_run(
    conn: &ConnectionContext,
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

async fn cancel(
    conn: &ConnectionContext,
    handler: &UserShellCancelHandler,
    session: SessionId,
    run_id: UserShellRunId,
) -> Result<Value, ErrorObject> {
    handler
        .handle(
            json!({"session_id": session, "run_id": run_id}),
            &RequestMeta::default(),
            conn,
        )
        .await
}

fn cancelled(value: Value) -> bool {
    serde_json::from_value::<ShellUserCancelView>(value)
        .expect("the result is a cancel view")
        .cancelled
}

#[tokio::test]
async fn a_run_creates_no_turn_or_message_events() {
    let mut fixture = danger_fixture();
    let before = fixture.events();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "printf hi").await;
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(finished.params["payload"]["exit_code"], json!(0));

    let after = fixture.events();
    assert_eq!(
        before.len(),
        after.len(),
        "a user shell run writes no event"
    );
    assert!(
        !after.iter().any(|event| matches!(
            event.event,
            SessionEvent::TurnStart { .. }
                | SessionEvent::Message(_)
                | SessionEvent::TurnEnd { .. }
        )),
        "a user shell run must not look like a turn"
    );
}

#[tokio::test]
async fn the_next_model_request_does_not_contain_the_command_or_output() {
    let mut fixture = Fixture::new_with_sandbox_config(
        vec![ScriptedTurn::Text {
            chunks: vec!["done".into()],
            delay: None,
        }],
        danger_full_access_sandbox(),
    );
    fixture.set_preset_sandbox("danger_full_access");
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "echo UNIQUE_SHELL_TOKEN").await;
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(
        finished.params["payload"]["output_tail"],
        json!("UNIQUE_SHELL_TOKEN")
    );

    fixture.run_turn("hello").await;
    let calls = fixture
        .scripted
        .as_ref()
        .expect("scripted provider")
        .calls();
    assert_eq!(calls.len(), 1);
    let messages = serde_json::to_string(&calls[0].messages).expect("messages serialize");
    assert!(!messages.contains("UNIQUE_SHELL_TOKEN"));
    assert!(!messages.contains("echo"));
}

#[tokio::test]
async fn the_finished_payload_carries_every_field() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "printf 'a\\nb\\n'").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];

    assert_eq!(payload["exit_code"], json!(0));
    assert!(payload["duration_ms"].is_u64());
    assert!(
        payload["cwd"].as_str().is_some_and(|cwd| !cwd.is_empty()),
        "cwd is reported"
    );
    assert_eq!(payload["output_tail"], json!("a\nb"));
    assert_eq!(payload["sandbox"], json!("danger_full_access"));
    assert_eq!(payload["truncated"], json!(false));
    assert_eq!(payload["cancelled"], json!(false));
    assert_eq!(payload["denial"], Value::Null);
    assert_eq!(payload["error"], Value::Null);
    assert_eq!(payload["session_id"], json!(fixture.session.to_string()));
}

#[tokio::test]
async fn a_second_run_while_one_is_running_is_a_conflict() {
    let mut fixture = danger_fixture();
    let exec = exec_handler(&fixture);
    let canceler = cancel_handler(&fixture);
    let conn = fixture.conn().with_local_operator();
    let session = fixture.session;

    let first = start_run(&conn, &exec, "sleep 5").await;
    let error = start(&conn, &exec, "printf second")
        .await
        .expect_err("a second run is refused");
    assert_eq!(error.code, ErrorCode::Conflict_.number());
    assert_eq!(error.message, "a user shell command is already running");

    assert!(cancelled(
        cancel(&conn, &canceler, session, first)
            .await
            .expect("the first run cancels")
    ));
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(finished.params["payload"]["cancelled"], json!(true));
}

#[tokio::test]
async fn cancel_ends_the_process_and_reports_cancelled() {
    let mut fixture = danger_fixture();
    let exec = exec_handler(&fixture);
    let canceler = cancel_handler(&fixture);
    let conn = fixture.conn().with_local_operator();
    let session = fixture.session;

    let run_id = start_run(&conn, &exec, "sleep 30").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(cancelled(
        cancel(&conn, &canceler, session, run_id)
            .await
            .expect("the run cancels")
    ));

    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert_eq!(payload["cancelled"], json!(true));
    assert!(
        payload["duration_ms"].as_u64().expect("duration") < 5_000,
        "cancel returns well before the command's own sleep"
    );

    let error = cancel(&conn, &canceler, session, run_id)
        .await
        .expect_err("the finished run is gone");
    assert_eq!(error.code, ErrorCode::NotFound_.number());
    assert_eq!(error.message, "no such user shell run");
}

#[tokio::test]
#[ignore = "waits the fixed 120s deadline"]
async fn the_deadline_ends_a_long_command() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "sleep 999").await;
    // The fixture's default wait is 10s; this run ends at the fixed 120s
    // deadline, so the deadline test waits on the queue directly.
    let finished = timeout(Duration::from_secs(150), async {
        loop {
            let notice = fixture
                .inbound
                .recv()
                .await
                .expect("the connection stays open");
            if notice.method == "shell.user_finished" {
                return notice;
            }
        }
    })
    .await
    .expect("the deadline closes the run");
    let payload = &finished.params["payload"];
    assert_eq!(payload["error"], json!("timeout"));
    assert_eq!(payload["exit_code"], json!(124));
    let duration = payload["duration_ms"].as_u64().expect("duration");
    assert!(
        (119_000..=125_000).contains(&duration),
        "the run ended at the fixed deadline, got {duration}ms"
    );
}

#[tokio::test]
async fn a_hardline_command_is_refused_not_executed() {
    let mut fixture = Fixture::new(Vec::new());
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "sudo true").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert!(
        payload["denial"].as_str().is_some(),
        "the refusal is reported, got {payload}"
    );
    assert_eq!(payload["error"], json!("command_blocked"));
    assert_eq!(payload["started"], json!(false));
}

#[tokio::test]
async fn the_outcome_carries_the_sandbox_mode() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "printf ok").await;
    let finished = fixture.notification("shell.user_finished").await;
    let payload = &finished.params["payload"];
    assert_eq!(payload["sandbox"], json!("danger_full_access"));
    assert_eq!(payload["exit_code"], json!(0));
}

#[tokio::test]
async fn the_audit_line_names_user_shell_and_no_turn() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    let run_id = start_run(&conn, &handler, "printf TOKEN_AUDIT_14").await;
    let _ = fixture.notification("shell.user_finished").await;
    fixture.runtime.log.flush();

    let log = std::fs::read_to_string(fixture.paths.logs.join("daemon.log"))
        .expect("the daemon log is readable");
    let lines: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("shell.audit"))
        .collect();
    let executed = lines
        .iter()
        .find(|line| line.contains("kind=Executed"))
        .unwrap_or_else(|| panic!("no executed audit line in {lines:?}"));
    assert!(executed.contains("turn=- origin=user_shell"));
    assert!(executed.contains(&format!("run={run_id}")));
    assert!(executed.contains("fingerprint="));
    let finished = lines
        .iter()
        .find(|line| line.contains("kind=Finished"))
        .unwrap_or_else(|| panic!("no finished audit line in {lines:?}"));
    assert!(finished.contains("cwd="));
    assert!(finished.contains("exit=0"));
    assert!(finished.contains("duration_ms="));
    for line in &lines {
        assert!(
            !line.contains("TOKEN_AUDIT_14"),
            "audit lines never carry the output body: {line}"
        );
    }
}

#[tokio::test]
async fn no_event_or_file_is_left_after_a_run() {
    let mut fixture = danger_fixture();
    let events_before = fixture.events().len();
    let tables_before = table_names(&fixture);
    let tmp_before = files_under(&fixture.paths.tmp);
    let sessions_before = files_under(&fixture.paths.sessions);
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "printf hi").await;
    let _ = fixture.notification("shell.user_finished").await;

    assert_eq!(fixture.events().len(), events_before);
    assert_eq!(table_names(&fixture), tables_before);
    assert_eq!(files_under(&fixture.paths.tmp), tmp_before);
    assert_eq!(files_under(&fixture.paths.sessions), sessions_before);
}

#[tokio::test]
async fn the_finished_notice_reaches_only_the_originating_connection() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);

    let (other_queue, mut other_inbound) = NotificationQueue::channel();
    fixture.connections.register(2, other_queue.clone());
    let other = fixture.conn_with(2, other_queue);
    let origin = fixture.conn().with_local_operator();

    start_run(&origin, &handler, "printf hi").await;
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(finished.method, "shell.user_finished");
    assert_eq!(
        finished.params["payload"]["session_id"],
        json!(fixture.session.to_string())
    );

    let leaked = timeout(Duration::from_millis(200), other_inbound.recv()).await;
    assert!(leaked.is_err(), "the other connection received {leaked:?}");
    assert_eq!(other.active_session(), Some(fixture.session));
}

#[tokio::test]
async fn shutting_the_connection_down_ends_the_run_without_a_notice() {
    let mut fixture = danger_fixture();
    let handler = exec_handler(&fixture);
    let conn = fixture.conn().with_local_operator();

    start_run(&conn, &handler, "sleep 30").await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let started = Instant::now();
    conn.shutdown_user_shell().await;
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "shutdown joins the cancelled run"
    );
    assert!(
        timeout(Duration::from_millis(200), fixture.inbound.recv())
            .await
            .is_err(),
        "a shut-down run never notifies the closed connection"
    );

    // The slot is free, so the same connection can start a fresh run.
    start_run(&conn, &handler, "printf ok").await;
    let finished = fixture.notification("shell.user_finished").await;
    assert_eq!(finished.params["payload"]["exit_code"], json!(0));
}

/// Every file under `root`, recursively.
fn files_under(root: &Path) -> BTreeSet<PathBuf> {
    let mut files = BTreeSet::new();
    collect(root, &mut files);
    files
}

fn collect(root: &Path, files: &mut BTreeSet<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect(&path, files);
        } else {
            files.insert(path);
        }
    }
}

fn table_names(fixture: &Fixture) -> Vec<String> {
    fixture.index.with_connection(|conn| {
        let mut statement = conn
            .prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name")
            .expect("the schema is readable");
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .expect("the table query runs")
            .collect::<Result<Vec<_>, _>>()
            .expect("the table names decode")
    })
}

#[tokio::test]
async fn ac3_a_user_shell_run_never_installs_a_network_approver() {
    let mut config = proxy_sandbox();
    config
        .policy
        .as_mut()
        .expect("proxy_sandbox sets a policy")
        .on_denied = NetworkOnDenied::Ask;
    let mut fixture = Fixture::new_with_sandbox_config(Vec::new(), config);
    let session = fixture.session;
    let conn = fixture.conn().with_local_operator();
    let handler = exec_handler(&fixture);
    let _run = start_run(&conn, &handler, "printf ok").await;
    let _ = fixture.notification("shell.user_finished").await;
    assert!(
        fixture.sandbox_proxy.get(session).is_none(),
        "a host run prepares no proxy"
    );
}
