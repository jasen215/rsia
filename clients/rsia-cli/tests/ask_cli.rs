#![allow(dead_code, unused_imports)]
//! `rsia ask`: one session, one turn, streaming output, approval, and interrupts.

#![cfg(unix)]

mod support;

use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use rsia_protocol::{
    EventId, MessageId, NotificationEnvelope, SessionId, Timestamp, TurnEndReason, TurnId,
};
use serde_json::{Value, json};
use support::fake_daemon::{Conn, FakeDaemon, Reply, Script};
use support::write_catalog;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const MESSAGE_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";
const ATTACHMENT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1F";
const PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const TOOL_CALL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1H";

fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).unwrap()
}

fn turn_id() -> TurnId {
    TurnId::parse(TURN_ID).unwrap()
}

fn message_id() -> MessageId {
    MessageId::parse(MESSAGE_ID).unwrap()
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

/// A valid `SessionHandle` as `session.create` returns it.
fn session_handle() -> Value {
    json!({
        "session_id": SESSION_ID,
        "workspace_id": "workspace-a",
        "preset_id": PRESET_ID,
        "preset_generation": 0,
        "preset_prompt_hash": "0".repeat(64),
        "workspace_generation": 0,
        "last_seq": 0,
    })
}

/// A valid `TurnReceipt` as `turn.start` returns it.
fn turn_receipt() -> Value {
    json!({"turn_id": TURN_ID, "disposition": "started"})
}

/// Queue an `attachment.opened` control notification, advancing the shared seq
/// counter by one and reporting the pre-advance value as `replayed_through`.
fn queue_opened(conn: &Conn, seq: &AtomicU64) {
    let replayed = seq.load(Ordering::SeqCst);
    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
    let envelope = NotificationEnvelope::session(
        "attachment.opened",
        "1.0",
        EventId::new(),
        session_id(),
        n,
        Timestamp::from_millis(1_793_232_000_000),
        json!({"attachment_id": ATTACHMENT_ID, "replayed_through": replayed, "last_seq": replayed}),
    );
    conn.notify("attachment.opened", envelope.to_notification().params);
}

/// Queue a session-scoped notification, consuming one seq.
fn queue_session(conn: &Conn, seq: &AtomicU64, method: &str, payload: Value) {
    let n = seq.fetch_add(1, Ordering::SeqCst) + 1;
    let envelope = NotificationEnvelope::session(
        method,
        "1.0",
        EventId::new(),
        session_id(),
        n,
        Timestamp::from_millis(1_793_232_000_000),
        payload,
    );
    conn.notify(method, envelope.to_notification().params);
}

/// Queue an `attachment.opened` at a fixed seq with an explicit replay bound.
fn queue_opened_at(conn: &Conn, seq: u64, replayed_through: u64) {
    let envelope = NotificationEnvelope::session(
        "attachment.opened",
        "1.0",
        EventId::new(),
        session_id(),
        seq,
        Timestamp::from_millis(1_793_232_000_000),
        json!({
            "attachment_id": ATTACHMENT_ID,
            "replayed_through": replayed_through,
            "last_seq": replayed_through,
        }),
    );
    conn.notify("attachment.opened", envelope.to_notification().params);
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

/// Queue one `message.delta` stream notification (no seq).
fn queue_delta(conn: &Conn, revision: u32, text: &str) {
    let envelope = NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        session_id(),
        turn_id(),
        message_id(),
        revision,
        Timestamp::from_millis(1_793_232_000_000),
        json!({
            "turn_id": TURN_ID,
            "message_id": MESSAGE_ID,
            "revision": revision,
            "offset": 0,
            "text": text,
        }),
    );
    conn.notify("message.delta", envelope.to_notification().params);
}

/// Queue a `turn.finished` session notification.
fn queue_finished(conn: &Conn, seq: &AtomicU64, reason: TurnEndReason) {
    queue_session(
        conn,
        seq,
        "turn.finished",
        json!({"turn_id": TURN_ID, "reason": reason, "usage": null}),
    );
}

/// Register the handlers every daemon shares: `session.create` and the
/// `session.attach` that opens an attachment.
fn base_script(seq: &Arc<AtomicU64>) -> Script {
    let mut script = Script::new();
    script.on("session.create", |_, _| Reply::Value(session_handle()));
    let seq = Arc::clone(seq);
    script.on("session.attach", move |_, conn| {
        queue_opened(conn, &seq);
        Reply::Value(json!({"attachment_id": ATTACHMENT_ID, "last_seq": 0}))
    });
    script
}

/// Start a daemon from a script and write a catalog into its root.
fn start_daemon(script: Script) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    write_catalog(dir.path());
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// A daemon that streams `texts` as deltas and ends the turn with `reason`.
fn ask_daemon(texts: Vec<&'static str>, reason: TurnEndReason) -> RunningDaemon {
    start_daemon(streaming_script(texts, reason))
}

/// The script behind [`ask_daemon`], for tests that supply their own root.
fn streaming_script(texts: Vec<&'static str>, reason: TurnEndReason) -> Script {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        queue_session(conn, &seq, "turn.started", json!({"turn_id": TURN_ID}));
        for (index, text) in texts.iter().enumerate() {
            queue_delta(conn, (index + 1) as u32, text);
        }
        queue_finished(conn, &seq, reason);
        Reply::Value(turn_receipt())
    });
    script
}

/// A daemon that runs one `fs.read` call, reports its result, and streams `hi`.
fn ask_daemon_with_tool_step() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        queue_session(conn, &seq, "turn.started", json!({"turn_id": TURN_ID}));
        queue_session(
            conn,
            &seq,
            "tool.call",
            json!({
                "turn_id": TURN_ID,
                "tool_call_id": TOOL_CALL_ID,
                "tool_id": "fs.read",
                "args_preview": "{\"path\":\"AGENTS.md\"}",
            }),
        );
        queue_session(
            conn,
            &seq,
            "tool.result",
            json!({"turn_id": TURN_ID, "tool_call_id": TOOL_CALL_ID, "status": "ok"}),
        );
        queue_delta(conn, 1, "hi");
        queue_finished(conn, &seq, TurnEndReason::Completed);
        Reply::Value(turn_receipt())
    });
    start_daemon(script)
}

/// A daemon that requests approval before completing the turn.
fn ask_daemon_with_approval(reason: TurnEndReason) -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        // An approval notification is a control frame anchored at an existing
        // event's seq, so it consumes no seq of its own (spec 87.3 §3.4.4).
        // Giving it a fresh seq would look like a hole in the event stream.
        queue_session_at(
            conn,
            1,
            "approval.requested",
            json!({
                "approval_id": APPROVAL_ID,
                "kind": "tool",
                "turn_id": TURN_ID,
                "summary": "run a tool",
                "deadline": 1_793_232_000_000i64,
                "tool_id": "shell.exec",
            }),
        );
        queue_finished(conn, &seq, reason);
        Reply::Value(turn_receipt())
    });
    script.on("approval.respond", |_, _| {
        Reply::Value(json!({"acknowledged": true}))
    });
    start_daemon(script)
}

/// A daemon that leaves the turn open until the client cancels it.
fn ask_daemon_that_waits_for_cancel() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq_start = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        queue_session(
            conn,
            &seq_start,
            "turn.started",
            json!({"turn_id": TURN_ID}),
        );
        Reply::Value(turn_receipt())
    });
    let seq_cancel = Arc::clone(&seq);
    script.on("turn.cancel", move |_, conn| {
        queue_finished(conn, &seq_cancel, TurnEndReason::Cancelled);
        Reply::Value(json!({"acknowledged": true}))
    });
    start_daemon(script)
}

/// A daemon that drops the connection after `turn.started`, then streams the
/// answer on the reconnect. `turn.start` fires exactly once: the drop is a
/// transport failure, not a second turn.
fn ask_daemon_that_drops_after_started() -> RunningDaemon {
    let attaches = Arc::new(AtomicUsize::new(0));
    let mut script = Script::new();
    script.on("session.create", |_, _| Reply::Value(session_handle()));
    let attaches_for_attach = Arc::clone(&attaches);
    script.on("session.attach", move |request, conn| {
        let n = attaches_for_attach.fetch_add(1, Ordering::SeqCst) + 1;
        let from_seq = request
            .params
            .get("from_seq")
            .and_then(Value::as_u64)
            .unwrap_or(1);
        if n == 1 {
            queue_opened_at(conn, 1, 0);
        } else {
            // The first connection dropped after `turn.started` (seq 2). If the
            // client resumes from before it, replay it ahead of the handoff.
            if from_seq <= 2 {
                queue_session_at(conn, 2, "turn.started", json!({"turn_id": TURN_ID}));
            }
            queue_opened_at(conn, 3, 2);
            queue_delta(conn, 1, "hello");
            queue_session_at(
                conn,
                4,
                "turn.finished",
                json!({"turn_id": TURN_ID, "reason": "completed", "usage": null}),
            );
        }
        Reply::Value(json!({"attachment_id": ATTACHMENT_ID, "last_seq": 0}))
    });
    script.on("turn.start", |_, conn| {
        queue_session_at(conn, 2, "turn.started", json!({"turn_id": TURN_ID}));
        conn.close_after_reply();
        Reply::Value(turn_receipt())
    });
    start_daemon(script)
}

/// Run the binary with `args` plus `--root`, returning captured output.
async fn run_binary(daemon: &RunningDaemon, args: &[&str]) -> Output {
    run_binary_with_root(&daemon.root(), args).await
}

/// Run the binary against a catalog root whose daemon is not running.
async fn run_binary_at_missing_socket(args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    write_catalog(dir.path());
    run_binary_with_root(dir.path(), args).await
}

async fn run_binary_with_root(root: &Path, args: &[&str]) -> Output {
    let cwd = std::env::current_dir().expect("current dir");
    run_binary_in(root, &cwd, args).await
}

/// Run the binary from `cwd` so Workspace resolution sees that directory.
async fn run_binary_in(root: &Path, cwd: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let root = root.to_path_buf();
    let cwd = cwd.to_path_buf();
    let output = tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .arg("--root")
            .arg(root)
            .current_dir(cwd)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking");
    Output::from_process(output)
}

/// Spawn the binary without waiting, for the SIGINT test.
fn spawn_binary(daemon: &RunningDaemon, args: &[&str]) -> Child {
    std::process::Command::new(BIN)
        .args(args)
        .arg("--root")
        .arg(daemon.root())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsia")
}

/// Send SIGINT to a child process.
fn send_sigint(child: &Child) {
    let status = std::process::Command::new("kill")
        .arg("-INT")
        .arg(child.id().to_string())
        .status()
        .expect("run kill");
    assert!(status.success(), "kill -INT failed");
}

#[tokio::test]
async fn ask_streams_the_model_text_and_exits_zero() {
    let daemon = ask_daemon(vec!["hello", " world"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hello world\n");

    // Feature 15 scopes an idempotency key to one command, so the create and
    // the turn must not share it.
    let create = daemon.daemon.requests_named("session.create");
    let turn = daemon.daemon.requests_named("turn.start");
    assert_ne!(
        create[0].params["idempotency_key"], turn[0].params["idempotency_key"],
        "session.create and turn.start need distinct keys"
    );
}

#[tokio::test]
async fn ask_no_stream_prints_only_the_final_text() {
    let daemon = ask_daemon(vec!["hello", " world"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "hi", "--no-stream"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hello world\n");
}

#[tokio::test]
async fn ask_verbose_keeps_stdout_text_only() {
    let daemon = ask_daemon(vec!["hello"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "--verbose", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hello\n");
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
    assert!(out.stderr.contains("rsia: turn="), "stderr: {}", out.stderr);
}

#[tokio::test]
async fn ask_without_verbose_has_no_rsia_diagnostics() {
    let daemon = ask_daemon(vec!["hello"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert!(!out.stderr.contains("rsia: "), "stderr: {}", out.stderr);
}

#[tokio::test]
async fn ask_verbose_quiet_keeps_stdout_text_only() {
    let daemon = ask_daemon(vec!["hello"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "--verbose", "--quiet", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hello\n");
    assert!(out.stderr.contains("rsia: turn="), "stderr: {}", out.stderr);
}

#[tokio::test]
async fn ask_prints_tool_steps_on_stderr_and_keeps_stdout_text_only() {
    let daemon = ask_daemon_with_tool_step();
    let out = run_binary(&daemon, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hi\n");
    assert!(
        out.stderr
            .contains("tool.call fs.read {\"path\":\"AGENTS.md\"}"),
        "stderr: {}",
        out.stderr
    );
    assert!(
        out.stderr.contains("tool.result fs.read ok"),
        "stderr: {}",
        out.stderr
    );
}

#[tokio::test]
async fn ask_no_stream_hides_tool_steps() {
    let daemon = ask_daemon_with_tool_step();
    let out = run_binary(&daemon, &["ask", "hi", "--no-stream"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(out.stdout, "hi\n");
    assert!(!out.stderr.contains("tool.call"), "stderr: {}", out.stderr);
}

#[tokio::test]
async fn ask_denies_an_approval_without_waiting_for_the_timeout() {
    let daemon = ask_daemon_with_approval(TurnEndReason::Completed);
    let started = Instant::now();
    let out = run_binary(&daemon, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert!(started.elapsed() < Duration::from_secs(1));
    let respond = daemon
        .wait_for("approval.respond", Duration::from_secs(1))
        .unwrap();
    assert_eq!(respond["decision"], "deny");
}

#[tokio::test]
async fn ask_interrupt_cancels_once_and_exits_130() {
    let daemon = ask_daemon_that_waits_for_cancel();
    let child = spawn_binary(&daemon, &["ask", "hi"]);

    // Run the blocking wait/signal/reap on a blocking thread so the test's
    // reactor keeps driving the fake daemon's accept loop.
    let (out, turn_starts, cancels) = tokio::task::spawn_blocking(move || {
        daemon
            .wait_for("turn.start", Duration::from_secs(1))
            .unwrap();
        send_sigint(&child);
        let out = Output::from_process(child.wait_with_output().unwrap());
        let turn_starts = daemon.requests_named("turn.start");
        let cancels = daemon.requests_named("turn.cancel");
        (out, turn_starts, cancels)
    })
    .await
    .expect("join spawn_blocking");

    assert_eq!(out.status, 130, "stderr: {}", out.stderr);
    assert_eq!(turn_starts, 1);
    assert_eq!(cancels, 1);
}

#[tokio::test]
async fn ask_survives_a_mid_turn_disconnect_without_a_second_turn() {
    let daemon = ask_daemon_that_drops_after_started();
    let out = run_binary(&daemon, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("turn.start"), 1);
    assert!(out.stdout.contains("hello"), "stdout: {}", out.stdout);
}

#[tokio::test]
async fn ask_ndjson_keeps_diagnostics_on_stderr() {
    let daemon = ask_daemon(vec!["hi"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "hi", "--ndjson"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let lines: Vec<Value> = out
        .stdout
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(lines.last().unwrap()["type"], "done");
    assert_eq!(
        lines.last().unwrap()["payload"]["exit_code"].as_u64(),
        Some(0)
    );
    assert!(lines.iter().all(|line| line["schema_version"] == json!(1)));
}

#[tokio::test]
async fn ask_rejects_approval_ask_without_a_tty() {
    let daemon = ask_daemon(vec!["hi"], TurnEndReason::Completed);
    let out = run_binary(&daemon, &["ask", "hi", "--approval", "ask"]).await;
    assert_eq!(out.status, 2, "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("turn.start"), 0);
}

#[tokio::test]
async fn ask_without_a_daemon_exits_three() {
    let out = run_binary_at_missing_socket(&["ask", "hi"]).await;
    assert_eq!(out.status, 3, "stderr: {}", out.stderr);
    assert!(out.stdout.is_empty());
}

#[tokio::test]
async fn ask_resolves_an_unlisted_directory_without_ephemeral_warning() {
    let dir = tempfile::tempdir().unwrap();
    write_catalog(dir.path());
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nname = \"Agent\"\nworkspace_mode = \"follow\"\n",
    )
    .unwrap();
    let elsewhere = dir.path().join("elsewhere");
    std::fs::create_dir_all(&elsewhere).unwrap();
    let expected_id = rsia_protocol::WorkspaceId::ephemeral(
        &std::fs::canonicalize(&elsewhere).unwrap().to_string_lossy(),
    );
    let daemon = RunningDaemon {
        daemon: streaming_script(vec!["hi"], TurnEndReason::Completed).start(dir.path()),
        _dir: dir,
    };

    let out = run_binary_in(&daemon.root(), &elsewhere, &["ask", "hi"]).await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    let create = daemon.daemon.requests_named("session.create");
    assert_eq!(
        create[0].params["workspace_id"],
        expected_id.to_string(),
        "session.create params: {}",
        create[0].params
    );
    assert_eq!(
        create[0].params["cwd"],
        std::fs::canonicalize(&elsewhere)
            .unwrap()
            .display()
            .to_string()
    );
    assert!(
        !out.stderr.contains("workspace not listed") && !out.stderr.contains("ephemeral"),
        "stderr should not contain ephemeral warning: {}",
        out.stderr
    );
}

/// A daemon that accepts every `blob.put` chunk and streams `hi`.
fn attach_daemon() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = streaming_script(vec!["hi"], TurnEndReason::Completed);
    script.on("blob.put", |request, _| {
        Reply::Value(json!({
            "hash": request.params["hash"],
            "bytes_received": request.params["total"],
            "complete": true,
        }))
    });
    let _ = seq;
    start_daemon(script)
}

#[tokio::test]
async fn ask_uploads_each_attachment_and_lists_its_hash() {
    let daemon = attach_daemon();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("notes.txt");
    std::fs::write(&path, "hello attachment").unwrap();

    let out = run_binary(
        &daemon,
        &["ask", "hello", "--attach", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("blob.put"), 1);

    let turn = &daemon.daemon.requests_named("turn.start")[0].params;
    assert_eq!(turn["steer_when_busy"], json!(true));
    assert_eq!(turn["attachments"].as_array().map(Vec::len), Some(1));
    let content = turn["message"]["content"].as_array().expect("content");
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "file");
    assert_eq!(content[1]["name"], "notes.txt");
    assert_eq!(content[1]["mime"], "text/plain");
    assert_eq!(content[1]["blob"], turn["attachments"][0]);
}

#[tokio::test]
async fn ask_sends_image_and_file_blocks_in_the_message() {
    let daemon = attach_daemon();
    let dir = tempfile::tempdir().unwrap();
    let png = dir.path().join("shot.png");
    std::fs::write(&png, [0x89, b'P', b'N', b'G']).unwrap();
    let md = dir.path().join("notes.md");
    std::fs::write(&md, "# notes").unwrap();

    let out = run_binary(
        &daemon,
        &[
            "ask",
            "look",
            "--attach",
            png.to_str().unwrap(),
            "--attach",
            md.to_str().unwrap(),
        ],
    )
    .await;
    assert_eq!(out.status, 0, "stderr: {}", out.stderr);

    let turn = &daemon.daemon.requests_named("turn.start")[0].params;
    assert_eq!(turn["attachments"].as_array().map(Vec::len), Some(2));
    let content = turn["message"]["content"].as_array().expect("content");
    assert_eq!(content.len(), 3);
    assert_eq!(content[0]["type"], "text");
    assert_eq!(content[1]["type"], "image");
    assert_eq!(content[1]["mime"], "image/png");
    assert_eq!(content[2]["type"], "file");
    assert_eq!(content[2]["mime"], "text/markdown");
}

#[tokio::test]
async fn ask_rejects_an_unsupported_attachment_extension() {
    let daemon = attach_daemon();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("data.bin");
    std::fs::write(&path, [0xff, 0xfe]).unwrap();

    let out = run_binary(
        &daemon,
        &["ask", "hello", "--attach", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(out.status, 2, "stderr: {}", out.stderr);
    assert!(
        out.stderr.contains("unsupported type"),
        "stderr: {}",
        out.stderr
    );
    assert_eq!(daemon.requests_named("session.create"), 0);
}

#[tokio::test]
async fn ask_rejects_an_oversized_attachment() {
    let daemon = attach_daemon();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("big.log");
    std::fs::write(&path, vec![b'a'; 21 * 1024 * 1024]).unwrap();

    let out = run_binary(
        &daemon,
        &["ask", "hello", "--attach", path.to_str().unwrap()],
    )
    .await;
    assert_eq!(out.status, 2, "stderr: {}", out.stderr);
    assert!(out.stderr.contains("limit"), "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("session.create"), 0);
}

#[tokio::test]
async fn a_url_is_not_an_attachment() {
    let daemon = attach_daemon();
    let out = run_binary(
        &daemon,
        &["ask", "hello", "--attach", "https://example.com/a.png"],
    )
    .await;
    assert_eq!(out.status, 2, "stderr: {}", out.stderr);
    assert_eq!(daemon.requests_named("session.create"), 0);
}
