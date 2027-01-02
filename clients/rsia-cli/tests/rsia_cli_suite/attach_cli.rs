#![allow(dead_code, unused_imports)]
//! `rsia session attach`: follow a session's event stream (spec 41 §5).

#![cfg(unix)]

use crate::support;

use std::path::{Path, PathBuf};
use std::time::Duration;

use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
use serde_json::{Value, json};
use support::fake_daemon::{Conn, FakeDaemon, Reply, Script};
use support::write_catalog;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const ATTACHMENT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";

fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).unwrap()
}

/// The captured output of one binary run.
struct Output {
    status: u8,
    stdout: String,
    stderr: String,
}

impl Output {
    fn from_process(output: std::process::Output) -> Self {
        Self {
            status: output.status.code().map_or(1, |code| code as u8),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        }
    }
}

/// A fake daemon plus the temp root keeping its socket alive.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }

    fn requests_named(&self, method: &str) -> usize {
        self.daemon.requests_named(method).len()
    }

    fn wait_for(&self, method: &str, timeout: Duration) -> Option<Value> {
        self.daemon.wait_for(method, timeout)
    }
}

/// Queue a session-scoped notification at a fixed seq.
fn queue_session_at(conn: &Conn, seq: u64, method: &str, payload: Value) {
    let envelope = NotificationEnvelope::session(
        method,
        "1.0",
        EventId::new(),
        session_id(),
        seq,
        Timestamp::from_millis(1_793_232_000_000),
        payload,
    );
    conn.notify(method, envelope.to_notification().params);
}

/// A daemon that answers `session.attach`, replays one live event, and then
/// closes the attachment with `reason: "archived"`. It records no `turn.start`.
/// The events are generated contiguously from the request's `from_seq`.
fn attach_daemon() -> RunningDaemon {
    let mut script = Script::new();
    script.on("session.attach", move |request, conn| {
        let from_seq = request
            .params
            .get("from_seq")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        let base = from_seq.saturating_sub(1);
        queue_session_at(
            conn,
            from_seq,
            "attachment.opened",
            json!({
                "attachment_id": ATTACHMENT_ID,
                "replayed_through": base,
                "last_seq": base,
            }),
        );
        queue_session_at(
            conn,
            from_seq + 1,
            "turn.started",
            json!({"turn_id": TURN_ID}),
        );
        queue_session_at(
            conn,
            from_seq + 2,
            "attachment.closed",
            json!({"attachment_id": ATTACHMENT_ID, "reason": "archived"}),
        );
        Reply::Value(json!({"attachment_id": ATTACHMENT_ID, "last_seq": base}))
    });
    start_daemon(script)
}

/// Start a daemon from a script and write a catalog into its root.
fn start_daemon(script: Script) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    write_catalog(dir.path());
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// Run the binary with `args` plus `--root`, returning captured output.
async fn run_binary(daemon: &RunningDaemon, args: &[&str]) -> Output {
    run_binary_with_root(&daemon.root(), args).await
}

async fn run_binary_with_root(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let root = root.to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .arg("--root")
            .arg(root)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking");
    Output::from_process(output)
}

#[tokio::test]
async fn attach_starts_at_from_seq() {
    let daemon = attach_daemon();
    let out = run_binary(
        &daemon,
        &["session", "attach", SESSION_ID, "--from-seq", "4"],
    )
    .await;
    assert_eq!(
        daemon
            .wait_for("session.attach", Duration::from_secs(1))
            .unwrap()["from_seq"],
        4
    );
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
}

#[tokio::test]
async fn attach_ndjson_ends_with_done() {
    let daemon = attach_daemon();
    let out = run_binary(&daemon, &["session", "attach", SESSION_ID, "--ndjson"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let last: Value = serde_json::from_str(out.stdout.lines().last().unwrap()).unwrap();
    assert_eq!(last["type"], "done");
    assert_eq!(last["payload"]["exit_code"], 0);
}

#[tokio::test]
async fn attach_verbose_reports_socket_and_session_on_stderr() {
    let daemon = attach_daemon();
    let out = run_binary(&daemon, &["session", "attach", SESSION_ID, "--verbose"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("rsia: socket="),
        "stderr: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("rsia: session="),
        "stderr: {}",
        out.stderr
    );
}

#[tokio::test]
async fn attach_json_buffers_events() {
    let daemon = attach_daemon();
    let out = run_binary(&daemon, &["session", "attach", SESSION_ID, "--json"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let value: Value = serde_json::from_str(&out.stdout).unwrap();
    assert!(!value["data"]["events"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn attach_never_sends_turn_start() {
    let daemon = attach_daemon();
    let out = run_binary(&daemon, &["session", "attach", SESSION_ID]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("turn.start"), 0);
}
