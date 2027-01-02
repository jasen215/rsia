#![allow(dead_code, unused_imports)]
//! `rsia goal show|clear` over the fake daemon (spec 144 §3.8).
//!
//! The scripted daemon pins the two request paths: `show` reads one goal or
//! `null`, and `clear` sends exactly one command and prints the
//! acknowledgement.

#![cfg(unix)]

use crate::support;

use rsia_cli::cli::{Command, GoalCommand, parse_args};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Output;
use support::fake_daemon::{Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const GOAL: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1A";

#[test]
fn goal_requires_a_session() {
    let error = parse_args(["goal".into(), "show".into()]).unwrap_err();
    assert!(error.to_string().contains("--session"), "{error}");
}

#[test]
fn show_parses_the_session() {
    match parse_args([
        "goal".into(),
        "show".into(),
        "--session".into(),
        "01JCE7Y8Z6QK4M2N8V3T5B9X1B".into(),
    ])
    .unwrap()
    {
        Command::Goal(GoalCommand::Show { session, .. }) => {
            assert_eq!(session.to_string(), "01JCE7Y8Z6QK4M2N8V3T5B9X1B");
        }
        other => panic!("expected goal show, got {other:?}"),
    }
}

#[test]
fn bare_goal_requires_a_session() {
    let error = parse_args(["goal".into()]).unwrap_err();
    assert!(error.to_string().contains("--session"), "{error}");
}

#[test]
fn a_repeated_session_is_refused() {
    let error = parse_args([
        "goal".into(),
        "show".into(),
        "--session".into(),
        SESSION.into(),
        "--session".into(),
        SESSION.into(),
    ])
    .unwrap_err();
    assert!(error.to_string().contains("--session"), "{error}");
}

#[test]
fn clear_parses_the_session() {
    match parse_args([
        "goal".into(),
        "clear".into(),
        "--session".into(),
        SESSION.into(),
    ])
    .unwrap()
    {
        Command::Goal(GoalCommand::Clear { session, .. }) => {
            assert_eq!(session.to_string(), SESSION);
        }
        other => panic!("expected goal clear, got {other:?}"),
    }
}

#[test]
fn the_documented_goal_refusals_keep_their_text() {
    let cases: &[(&[&str], &str)] = &[
        (&[], "usage: rsia goal <show|clear> --session <id>"),
        (&["show"], "usage: rsia goal <show|clear> --session <id>"),
        (&["clear"], "usage: rsia goal <show|clear> --session <id>"),
        (
            &["show", "--session", SESSION, "--session", SESSION],
            "--session given more than once",
        ),
        (&["show", "--session", "nope"], "invalid --session: nope"),
    ];
    for (words, expected) in cases {
        let argv =
            std::iter::once("goal".to_owned()).chain(words.iter().map(|word| (*word).to_owned()));
        let error = parse_args(argv).expect_err("a refusal");
        assert_eq!(error.to_string(), *expected, "{words:?}");
    }
}

fn goal_view() -> Value {
    json!({
        "goal_id": GOAL,
        "revision": 1,
        "objective": "ship it",
        "status": "active",
        "max_rounds": 8,
        "rounds_started": 0,
        "tokens_used": 0,
        "created_at": 1_793_232_000_000_i64,
        "updated_at": 1_793_232_000_000_i64,
    })
}

async fn run_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let mut argv: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
    argv.extend(["--root".to_string(), root.display().to_string()]);
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

#[tokio::test]
async fn show_prints_the_goal() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.get", |_, _| Reply::Value(goal_view()));
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["goal", "show", "--session", SESSION]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status active"), "{text}");
    assert!(text.contains("objective ship it"), "{text}");
    assert!(text.contains("rounds 0/8"), "{text}");
    assert!(text.contains("tokens 0/none"), "{text}");

    let gets = daemon.requests_named("session.goal.get");
    assert_eq!(gets.len(), 1, "exactly one read");
    assert_eq!(gets[0].params["session_id"], json!(SESSION));
    daemon.stop();
}

#[tokio::test]
async fn show_json_prints_the_complete_goal() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.get", |_, _| Reply::Value(goal_view()));
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &["goal", "show", "--session", SESSION, "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value: Value = serde_json::from_str(&stdout(&out)).expect("one JSON object");
    assert_eq!(value["ok"], json!(true));
    assert_eq!(value["data"], goal_view());
    daemon.stop();
}

#[tokio::test]
async fn show_without_a_goal_prints_no_goal_and_exits_zero() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.get", |_, _| Reply::Value(Value::Null));
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["goal", "show", "--session", SESSION]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("no goal"), "{}", stdout(&out));
    daemon.stop();
}

#[tokio::test]
async fn clear_sends_one_request_and_prints_the_acknowledgement() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.clear", |_, _| {
        Reply::Value(json!({"accepted": true, "idempotent_replay": false}))
    });
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["goal", "clear", "--session", SESSION]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("goal cleared"), "{}", stdout(&out));

    let clears = daemon.requests_named("session.goal.clear");
    assert_eq!(clears.len(), 1, "exactly one clear");
    assert_eq!(clears[0].params["session_id"], json!(SESSION));
    assert!(
        daemon.requests_named("session.goal.get").is_empty(),
        "clear never reads first"
    );
    daemon.stop();
}

#[tokio::test]
async fn clear_without_a_goal_still_exits_zero() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.clear", |_, _| {
        Reply::Value(json!({"accepted": true, "idempotent_replay": true}))
    });
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["goal", "clear", "--session", SESSION]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("goal cleared"), "{}", stdout(&out));
    daemon.stop();
}

#[tokio::test]
async fn clear_json_prints_the_acknowledgement() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("session.goal.clear", |_, _| {
        Reply::Value(json!({"accepted": true, "idempotent_replay": false}))
    });
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &["goal", "clear", "--session", SESSION, "--json"],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let value: Value = serde_json::from_str(&stdout(&out)).expect("one JSON object");
    assert_eq!(value["ok"], json!(true));
    assert_eq!(value["data"]["accepted"], json!(true));
    daemon.stop();
}

#[tokio::test]
async fn a_blocked_goal_prints_the_reason_and_evidence() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut blocked = goal_view();
    blocked["status"] = json!("blocked");
    blocked["blocked_reason"] = json!("waiting on\nreview");
    blocked["completion_evidence"] = json!("tests pass");
    let mut script = Script::new();
    script.on("session.goal.get", move |_, _| {
        Reply::Value(blocked.clone())
    });
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["goal", "show", "--session", SESSION]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("status blocked"), "{text}");
    assert!(text.contains("blocked waiting on\\nreview"), "{text}");
    assert!(text.contains("evidence tests pass"), "{text}");
    daemon.stop();
}
