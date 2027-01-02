#![allow(dead_code, unused_imports)]
//! `rsia cron` over the fake daemon (spec 130 §2, §3.1).
//!
//! The scripted daemon pins the two-request paths (create then pause, get then
//! update), the version-conflict exit, and the RFC 3339 text form.

#![cfg(unix)]

use crate::support;

use rsia_cli::cli::{Command, CronAddOptions, CronCommand, CronEditOptions, parse_args};
use rsia_protocol::ErrorCode;
use rsia_protocol::{
    CronDelivery, CronJobId, CronPayload, CronPayloadKind, CronRule, CronShellOutputFormat,
    SessionId,
};
use serde_json::{Value, json};
use std::path::Path;
use std::process::Output;
use support::fake_daemon::{Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const JOB: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1B";
const SESSION: &str = "01JCE7Y8Z6QK4M2N8V3T5B9X1C";

/// Parse one `cron add` through the real clap tree, with `rule` as its sugar.
fn parsed_add(rule: &[&str]) -> Result<CronCommand, String> {
    let mut argv: Vec<String> = [
        "cron",
        "add",
        "--title",
        "titled",
        "--prompt",
        "hello",
        "--session",
        SESSION,
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    argv.extend(rule.iter().map(|word| (*word).to_owned()));
    match parse_args(argv) {
        Ok(Command::Cron {
            command: command @ CronCommand::Add(_),
            ..
        }) => Ok(command),
        Ok(other) => panic!("expected cron add, got {other:?}"),
        Err(error) => Err(error.to_string()),
    }
}

fn parsed_rule(rule: &[&str]) -> CronRule {
    match parsed_add(rule).expect("the rule parses") {
        CronCommand::Add(options) => options.rule,
        _ => unreachable!("parsed_add only returns add"),
    }
}

/// Parse one full `cron ...` line through the real clap tree.
fn parsed(argv: &[&str]) -> Result<CronCommand, String> {
    match parse_args(argv.iter().map(|word| (*word).to_owned())) {
        Ok(Command::Cron { command, .. }) => Ok(command),
        Ok(other) => panic!("expected cron, got {other:?}"),
        Err(error) => Err(error.to_string()),
    }
}

#[test]
fn list_accepts_the_kind_filter() {
    assert_eq!(
        parsed(&["cron", "list", "--kind", "shell"]),
        Ok(CronCommand::List {
            status: None,
            payload_kind: Some(CronPayloadKind::Shell),
            session_id: None,
            limit: 50,
            cursor: None,
        })
    );
}

#[test]
fn add_accepts_every_shell_flag() {
    let command = parsed(&[
        "cron",
        "add",
        "--title",
        "Disk",
        "--session",
        SESSION,
        "--command",
        "df -h",
        "--every",
        "60s",
        "--output-format",
        "raw",
        "--timeout-seconds",
        "30",
        "--kind",
        "shell",
        "--none",
    ])
    .expect("the shell flags parse");
    assert_eq!(
        command,
        CronCommand::Add(CronAddOptions {
            title: "Disk".into(),
            payload: CronPayload::Shell {
                command: "df -h".into(),
                output_format: Some(CronShellOutputFormat::Raw),
                timeout_seconds: Some(30),
            },
            session_id: SessionId::parse(SESSION).expect("a session id"),
            rule: CronRule::Every { every_seconds: 60 },
            delivery: CronDelivery::None,
            paused: false,
        })
    );
}

#[test]
fn edit_accepts_every_shell_flag() {
    let command = parsed(&[
        "cron",
        "edit",
        JOB,
        "--revision",
        "1",
        "--command",
        "df -h",
        "--output-format",
        "raw",
        "--timeout-seconds",
        "30",
        "--kind",
        "shell",
    ])
    .expect("the shell flags parse");
    assert_eq!(
        command,
        CronCommand::Edit(CronEditOptions {
            id: CronJobId::parse(JOB).expect("a job id"),
            revision: 1,
            title: None,
            payload: Some(CronPayload::Shell {
                command: "df -h".into(),
                output_format: Some(CronShellOutputFormat::Raw),
                timeout_seconds: Some(30),
            }),
            rule: None,
        })
    );
}

#[test]
fn a_command_value_may_start_with_a_hyphen() {
    match parsed(&[
        "cron",
        "add",
        "--title",
        "Flag",
        "--session",
        SESSION,
        "--command",
        "-x",
        "--every",
        "60s",
    ])
    .expect("a hyphen value is the command")
    {
        CronCommand::Add(options) => {
            assert_eq!(
                options.payload,
                CronPayload::Shell {
                    command: "-x".into(),
                    output_format: None,
                    timeout_seconds: None,
                }
            );
        }
        other => panic!("expected add, got {other:?}"),
    }
}

#[test]
fn every_sugar_form_reaches_the_kernel_rule() {
    assert_eq!(
        parsed_rule(&["--every", "60s"]),
        CronRule::Every { every_seconds: 60 }
    );
    assert_eq!(
        parsed_rule(&["--at", "2026-11-21T09:00:00Z"]),
        CronRule::At {
            at: "2026-11-21T09:00:00Z".into()
        }
    );
    assert!(
        matches!(parsed_rule(&["--in", "60s"]), CronRule::At { .. }),
        "--in lowers to an absolute instant"
    );
    assert_eq!(
        parsed_rule(&["--daily", "09:00", "--tz", "UTC"]),
        CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "UTC".into()
        }
    );
    assert_eq!(
        parsed_rule(&["--weekly", "mon", "09:00", "--tz", "UTC"]),
        CronRule::Cron {
            expression: "0 9 * * 1".into(),
            time_zone: "UTC".into()
        }
    );
    assert_eq!(
        parsed_rule(&["--weekly", "mon,wed", "09:00", "--tz", "UTC"]),
        CronRule::Cron {
            expression: "0 9 * * 1,3".into(),
            time_zone: "UTC".into()
        }
    );
    assert_eq!(
        parsed_rule(&["--cron", "0 9 * * *", "--tz", "UTC"]),
        CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "UTC".into()
        }
    );
}

#[test]
fn a_repeated_weekly_is_refused_once() {
    let error = parsed_add(&[
        "--weekly", "mon", "09:00", "--weekly", "tue", "10:00", "--tz", "UTC",
    ])
    .expect_err("a repeated --weekly must be refused");
    assert_eq!(error, "--weekly may appear only once");
}

fn view(revision: u32, status: &str) -> Value {
    json!({
        "id": JOB,
        "title": "later",
        "payload": { "kind": "agent", "prompt": "ping" },
        "rule": { "kind": "every", "every_seconds": 60 },
        "delivery": { "kind": "session" },
        "session_id": SESSION,
        "next_run_at": 1_793_232_060_000_i64,
        "status": status,
        "revision": revision,
        "consecutive_failures": 0,
        "last_run_at": null,
        "last_error": null,
        "created_at": 1_793_232_000_000_i64,
        "updated_at": 1_793_232_000_000_i64,
    })
}

fn update_result(revision: u32, status: &str) -> Value {
    json!({ "updated": true, "cron": view(revision, status) })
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
async fn add_paused_creates_then_pauses_with_the_returned_revision() {
    let dir = tempfile::tempdir().expect("a temp root");
    let created = view(1, "active");
    let paused = update_result(2, "paused");
    let mut script = Script::new();
    script.on("cron.create", move |_, _| Reply::Value(created.clone()));
    script.on("cron.update", move |_, _| Reply::Value(paused.clone()));
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "later",
            "--prompt",
            "ping",
            "--session",
            SESSION,
            "--every",
            "60s",
            "--paused",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains(&format!("id {JOB}")), "{text}");
    assert!(text.contains("revision 2"), "{text}");

    let updates = daemon.requests_named("cron.update");
    assert_eq!(updates.len(), 1, "exactly one pause request");
    assert_eq!(updates[0].params["expected_revision"], 1);
    assert_eq!(updates[0].params["status"], "paused");
    daemon.stop();
}

#[tokio::test]
async fn pause_uses_the_revision_from_get() {
    let dir = tempfile::tempdir().expect("a temp root");
    let current = view(4, "active");
    let paused = update_result(5, "paused");
    let mut script = Script::new();
    script.on("cron.get", move |_, _| Reply::Value(current.clone()));
    script.on("cron.update", move |_, _| Reply::Value(paused.clone()));
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["cron", "pause", JOB]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    assert!(stdout(&out).contains("revision 5"), "{}", stdout(&out));

    let updates = daemon.requests_named("cron.update");
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].params["expected_revision"], 4);
    assert_eq!(updates[0].params["status"], "paused");
    daemon.stop();
}

#[tokio::test]
async fn a_version_conflict_exits_with_the_server_code() {
    let dir = tempfile::tempdir().expect("a temp root");
    let current = view(4, "active");
    let mut script = Script::new();
    script.on("cron.get", move |_, _| Reply::Value(current.clone()));
    script.on("cron.update", |_, _| Reply::Error {
        code: ErrorCode::VersionConflict,
        message: "revision is stale".into(),
    });
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["cron", "pause", JOB]).await;
    assert_eq!(out.status.code(), Some(7), "stderr: {}", stderr(&out));
    assert_eq!(stderr(&out).lines().count(), 1, "{}", stderr(&out));
    assert!(
        stderr(&out).contains("revision is stale"),
        "{}",
        stderr(&out)
    );
    assert_eq!(
        daemon.requests_named("cron.update").len(),
        1,
        "no retry after a conflict"
    );
    daemon.stop();
}

#[tokio::test]
async fn list_prints_the_next_run_at_as_rfc3339() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut summary = view(1, "active");
    summary["next_run_at"] = json!(1_793_232_000_000_i64);
    summary["payload_kind"] = json!("agent");
    let page = json!({ "items": [summary], "next_cursor": null, "has_more": false });
    let mut script = Script::new();
    script.on("cron.list", move |_, _| Reply::Value(page.clone()));
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["cron", "list"]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(text.contains("2026-10-29T00:00:00Z"), "{text}");
    assert!(!text.contains("1793232000000"), "{text}");
    assert!(text.contains("later"), "{text}");
    daemon.stop();
}

#[tokio::test]
async fn a_failed_pause_keeps_the_server_code_and_names_the_created_job() {
    let dir = tempfile::tempdir().expect("a temp root");
    let created = view(1, "active");
    let mut script = Script::new();
    script.on("cron.create", move |_, _| Reply::Value(created.clone()));
    script.on("cron.update", |_, _| Reply::Error {
        code: ErrorCode::VersionConflict,
        message: "revision is stale".into(),
    });
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "later",
            "--prompt",
            "ping",
            "--session",
            SESSION,
            "--every",
            "60s",
            "--paused",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(7), "stderr: {}", stderr(&out));
    let text = stderr(&out);
    assert!(
        text.contains(&format!(
            "created job {JOB} revision 1, but pausing it failed: "
        )),
        "{text}"
    );
    assert!(text.contains("revision is stale"), "{text}");
    daemon.stop();
}

#[tokio::test]
async fn show_prints_the_channel_order_and_escapes_newlines() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut shown = view(1, "active");
    shown["delivery"] = json!({
        "kind": "channel",
        "channel": "telegram",
        "bot_id": "pa",
        "chat_id": "42",
    });
    shown["payload"] = json!({ "kind": "agent", "prompt": "line one\nline two" });
    let mut script = Script::new();
    script.on("cron.get", move |_, _| Reply::Value(shown.clone()));
    let daemon = script.start(dir.path());

    let out = run_at(&daemon.root(), &["cron", "show", JOB]).await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let text = stdout(&out);
    assert!(
        text.contains("delivery channel telegram bot pa chat 42"),
        "{text}"
    );
    assert!(text.contains("prompt line one\\nline two"), "{text}");
    daemon.stop();
}

#[tokio::test]
async fn add_shell_job_creates_a_shell_payload() {
    let dir = tempfile::tempdir().expect("a temp root");
    let mut script = Script::new();
    script.on("cron.create", |_, _| Reply::Value(view(1, "active")));
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "Disk",
            "--session",
            SESSION,
            "--command",
            "df -h",
            "--every",
            "60s",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let creates = daemon.requests_named("cron.create");
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].params["payload"]["kind"], "shell");
    assert_eq!(creates[0].params["payload"]["command"], "df -h");
    assert_eq!(creates[0].params["delivery"]["kind"], "none");
    daemon.stop();
}

#[tokio::test]
async fn add_injects_the_configured_default_and_explicit_tz_wins() {
    let dir = tempfile::tempdir().expect("a temp root");
    std::fs::write(
        dir.path().join("config.toml"),
        "[cron]\ntime_zone = \"Asia/Shanghai\"\n",
    )
    .expect("config.toml");
    let mut script = Script::new();
    script.on("cron.create", |_, _| Reply::Value(view(1, "active")));
    let daemon = script.start(dir.path());

    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "daily",
            "--prompt",
            "ping",
            "--session",
            SESSION,
            "--daily",
            "09:00",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let creates = daemon.requests_named("cron.create");
    assert_eq!(creates.len(), 1);
    assert_eq!(creates[0].params["rule"]["time_zone"], "Asia/Shanghai");

    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "daily",
            "--prompt",
            "ping",
            "--session",
            SESSION,
            "--daily",
            "09:00",
            "--tz",
            "America/New_York",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(0), "stderr: {}", stderr(&out));
    let creates = daemon.requests_named("cron.create");
    assert_eq!(creates[1].params["rule"]["time_zone"], "America/New_York");
    daemon.stop();
}

#[tokio::test]
async fn add_without_a_config_key_keeps_strict_mode() {
    let dir = tempfile::tempdir().expect("a temp root");
    let daemon = Script::new().start(dir.path());
    let out = run_at(
        &daemon.root(),
        &[
            "cron",
            "add",
            "--title",
            "daily",
            "--prompt",
            "ping",
            "--session",
            SESSION,
            "--daily",
            "09:00",
        ],
    )
    .await;
    assert_eq!(out.status.code(), Some(2), "stderr: {}", stderr(&out));
    assert!(stderr(&out).contains("--tz"), "{}", stderr(&out));
    assert!(daemon.requests_named("cron.create").is_empty());
    daemon.stop();
}
