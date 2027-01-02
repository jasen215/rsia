//! `rsia chat`: the interactive turn loop, draft preservation, and interrupts.

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use rsia_client::ResumeStatus;
use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp, TurnEndReason};
use serde_json::{Value, json};
use support::fake_daemon::{Conn, FakeDaemon, Reply, Script};
use support::write_catalog;

use rsia_cli::cli::GlobalArgs;
use rsia_cli::commands::chat::{ChatAction, ChatState, run_with_reader};
use rsia_cli::commands::stream::Interrupts;

const SESSION_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const TURN_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1D";
const ATTACHMENT_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1E";
const PRESET_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1G";
const APPROVAL_ID: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1F";

fn session_id() -> SessionId {
    SessionId::parse(SESSION_ID).unwrap()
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

/// Queue an `attachment.opened` control notification, advancing the shared seq.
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
        json!({
            "attachment_id": ATTACHMENT_ID,
            "replayed_through": replayed,
            "last_seq": replayed,
        }),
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

/// Queue a session-scoped notification at a fixed seq.
///
/// Approval notifications are control frames anchored at an existing event's
/// `seq`, so they consume none of their own (spec 87.3 §3.4.4). A fresh seq
/// would look like a hole in the event stream.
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

/// Queue a `turn.finished` session notification.
fn queue_finished(conn: &Conn, seq: &AtomicU64, reason: TurnEndReason) {
    queue_session(
        conn,
        seq,
        "turn.finished",
        json!({"turn_id": TURN_ID, "reason": reason, "usage": null}),
    );
}

/// Register the handlers every daemon shares: `session.create` and `session.attach`.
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

/// A daemon that completes one turn immediately.
fn chat_daemon() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        queue_session(conn, &seq, "turn.started", json!({"turn_id": TURN_ID}));
        queue_finished(conn, &seq, TurnEndReason::Completed);
        Reply::Value(turn_receipt())
    });
    start_daemon(script)
}

/// A daemon that requests approval mid-turn and completes after the reply.
fn chat_daemon_with_approval() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    script.on("turn.start", move |_, conn| {
        queue_session_at(
            conn,
            1,
            "approval.requested",
            json!({
                "approval_id": APPROVAL_ID,
                "kind": "tool",
                "turn_id": TURN_ID,
                "summary": "run a tool",
                "tool_id": "shell.exec",
            }),
        );
        queue_finished(conn, &seq, TurnEndReason::Completed);
        Reply::Value(turn_receipt())
    });
    script.on("approval.respond", |_, _| {
        Reply::Value(json!({"acknowledged": true}))
    });
    start_daemon(script)
}

/// A daemon whose first `turn.start` keeps the turn running and whose second
/// accepts the message as a steered input into that running turn.
fn steering_daemon() -> RunningDaemon {
    let seq = Arc::new(AtomicU64::new(0));
    let mut script = base_script(&seq);
    let seq = Arc::clone(&seq);
    let starts = Arc::new(AtomicU64::new(0));
    script.on("turn.start", move |_, conn| {
        if starts.fetch_add(1, Ordering::SeqCst) == 0 {
            queue_session(conn, &seq, "turn.started", json!({"turn_id": TURN_ID}));
            Reply::Value(json!({"turn_id": TURN_ID, "disposition": "started"}))
        } else {
            Reply::Value(json!({
                "turn_id": TURN_ID,
                "disposition": "queued",
                "queue_depth": 1,
            }))
        }
    });
    start_daemon(script)
}

/// Captures the process's stderr into a temp file for the guard's lifetime.
///
/// `run_with_reader` reports user-facing status with `eprintln!`, so an
/// in-process test can only observe it by redirecting fd 2. nextest runs each
/// test in its own process, so the redirect cannot steal another test's output.
mod stderr_capture {
    // The workspace denies `unsafe_code`; `dup2` is the only way to redirect
    // the already-open stderr descriptor. Every call carries its own SAFETY
    // note.
    #![allow(unsafe_code)]

    use std::os::fd::AsRawFd;
    use std::path::PathBuf;

    pub struct StderrCapture {
        path: PathBuf,
        saved: libc::c_int,
        _dir: tempfile::TempDir,
    }

    impl StderrCapture {
        pub fn start() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("stderr.log");
            let file = std::fs::File::create(&path).unwrap();
            // SAFETY: `dup`/`dup2` on fds owned by this process; the guard
            // restores the saved descriptor on drop.
            let saved = unsafe { libc::dup(libc::STDERR_FILENO) };
            assert!(saved >= 0, "dup stderr");
            assert!(
                unsafe { libc::dup2(file.as_raw_fd(), libc::STDERR_FILENO) } >= 0,
                "dup2 stderr"
            );
            Self {
                path,
                saved,
                _dir: dir,
            }
        }

        pub fn finish(mut self) -> String {
            self.restore();
            std::fs::read_to_string(&self.path).unwrap_or_default()
        }

        fn restore(&mut self) {
            if self.saved >= 0 {
                // SAFETY: `saved` is the duplicate this guard made and the
                // guard still owns it.
                unsafe {
                    libc::dup2(self.saved, libc::STDERR_FILENO);
                    libc::close(self.saved);
                }
                self.saved = -1;
            }
        }
    }

    impl Drop for StderrCapture {
        fn drop(&mut self) {
            self.restore();
        }
    }
}

use stderr_capture::StderrCapture;

/// A minimal `GlobalArgs` (never connects in the non-TTY refusal test).
fn connection() -> GlobalArgs {
    GlobalArgs::default()
}

/// A closed interrupt source.
fn no_interrupts() -> Interrupts {
    Interrupts::channel().0
}

#[test]
fn a_draft_survives_a_reconnect() {
    let mut state = ChatState {
        draft: Some("pending".into()),
        status: ResumeStatus::Attached,
    };
    state.on_status(ResumeStatus::Reconnecting {
        attempt: 1,
        next_delay: Duration::from_secs(1),
    });
    assert_eq!(state.accept_line("next"), None);
    assert_eq!(state.draft.as_deref(), Some("pending"));
}

#[test]
fn ctrl_c_cancels_a_running_turn_and_clears_an_idle_draft() {
    // A running turn is cancelled even when a draft is buffered.
    let mut running = ChatState {
        draft: Some("x".into()),
        status: ResumeStatus::Attached,
    };
    assert_eq!(running.on_interrupt(true), ChatAction::CancelTurn);
    assert_eq!(running.draft.as_deref(), Some("x"));

    // Idle with a draft clears the draft.
    let mut idle = ChatState {
        draft: Some("x".into()),
        status: ResumeStatus::Attached,
    };
    assert_eq!(idle.on_interrupt(false), ChatAction::ClearDraft);
    assert_eq!(idle.draft, None);

    // Idle with no draft is a no-op.
    let mut empty = ChatState {
        draft: None,
        status: ResumeStatus::Attached,
    };
    assert_eq!(empty.on_interrupt(false), ChatAction::Noop);
}

#[test]
fn reconnecting_preserves_and_attached_releases_the_draft() {
    let mut state = ChatState {
        draft: Some("pending".into()),
        status: ResumeStatus::Attached,
    };
    state.on_status(ResumeStatus::Reconnecting {
        attempt: 1,
        next_delay: Duration::from_secs(1),
    });
    assert_eq!(state.draft.as_deref(), Some("pending"));
    state.on_status(ResumeStatus::Attached);
    assert_eq!(state.status, ResumeStatus::Attached);
    assert_eq!(state.draft.as_deref(), Some("pending"));
}

#[tokio::test]
async fn chat_is_refused_without_a_tty() {
    assert_eq!(
        run_with_reader(connection(), tokio::io::empty(), no_interrupts(), false).await,
        2
    );
}

#[tokio::test]
async fn chat_runs_one_turn_per_line_and_exits_on_eof() {
    let daemon = chat_daemon();
    let (mut writer, reader) = tokio::io::duplex(4096);
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        writer.write_all(b"hi\n").await.unwrap();
        // Dropping `writer` here signals EOF to the reader.
    });
    let connection = GlobalArgs {
        root: Some(daemon.root()),
        ..GlobalArgs::default()
    };
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_with_reader(
            connection,
            tokio::io::BufReader::new(reader),
            no_interrupts(),
            true,
        ),
    )
    .await
    .expect("chat did not exit on stdin EOF");
    writer.await.unwrap();
    assert_eq!(code, 0);
    assert_eq!(daemon.requests_named("turn.start"), 1);
}

#[tokio::test]
async fn chat_uses_a_fresh_idempotency_key_for_each_turn() {
    let daemon = chat_daemon();
    let (mut writer, reader) = tokio::io::duplex(4096);
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        writer.write_all(b"one\ntwo\n").await.unwrap();
    });
    let connection = GlobalArgs {
        root: Some(daemon.root()),
        ..GlobalArgs::default()
    };
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_with_reader(
            connection,
            tokio::io::BufReader::new(reader),
            no_interrupts(),
            true,
        ),
    )
    .await
    .expect("chat did not exit on stdin EOF");
    writer.await.unwrap();
    assert_eq!(code, 0);

    let turns = daemon.daemon.requests_named("turn.start");
    assert_eq!(turns.len(), 2);
    assert_ne!(
        turns[0].params["idempotency_key"], turns[1].params["idempotency_key"],
        "each turn needs its own key"
    );
}

#[tokio::test]
async fn a_second_submit_during_a_running_turn_reports_queued_depth() {
    let daemon = steering_daemon();
    let (mut writer, reader) = tokio::io::duplex(4096);
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        // The first line starts a turn that never finishes; the second is a
        // steer submitted while that turn is still running.
        writer.write_all(b"one\ntwo\n").await.unwrap();
    });
    let connection = GlobalArgs {
        root: Some(daemon.root()),
        ..GlobalArgs::default()
    };
    let capture = StderrCapture::start();
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_with_reader(
            connection,
            tokio::io::BufReader::new(reader),
            no_interrupts(),
            true,
        ),
    )
    .await
    .expect("chat did not exit on stdin EOF");
    let stderr = capture.finish();
    writer.await.unwrap();
    assert_eq!(code, 0, "stderr: {stderr}");

    let turns = daemon.daemon.requests_named("turn.start");
    assert_eq!(turns.len(), 2, "the steer must reach the daemon: {stderr}");
    assert_eq!(turns[1].params["steer_when_busy"], json!(true));
    assert!(
        stderr.contains("queued: 1"),
        "expected a queued notice, stderr: {stderr}"
    );
}

#[tokio::test]
async fn chat_approval_reads_the_answer_from_the_shared_reader() {
    let daemon = chat_daemon_with_approval();
    let (mut writer, reader) = tokio::io::duplex(4096);
    let writer = tokio::spawn(async move {
        use tokio::io::AsyncWriteExt;
        writer.write_all(b"hi\ny\n").await.unwrap();
    });
    let connection = GlobalArgs {
        root: Some(daemon.root()),
        ..GlobalArgs::default()
    };
    let code = tokio::time::timeout(
        Duration::from_secs(10),
        run_with_reader(
            connection,
            tokio::io::BufReader::new(reader),
            no_interrupts(),
            true,
        ),
    )
    .await
    .expect("chat did not complete the turn");
    writer.await.unwrap();
    assert_eq!(code, 0);
    assert_eq!(daemon.requests_named("turn.start"), 1);
    assert_eq!(daemon.requests_named("approval.respond"), 1);
    let create = daemon.daemon.requests_named("session.create");
    assert!(
        create[0].params["client_env"]["path"].is_string(),
        "{}",
        create[0].params
    );
    let turn = daemon.daemon.requests_named("turn.start");
    let respond = daemon.daemon.requests_named("approval.respond");
    assert_ne!(
        respond[0].params["idempotency_key"],
        create[0].params["idempotency_key"]
    );
    assert_ne!(
        respond[0].params["idempotency_key"],
        turn[0].params["idempotency_key"]
    );
}
