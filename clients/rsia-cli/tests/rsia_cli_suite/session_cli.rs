#![allow(dead_code, unused_imports)]
//! `rsia session list|rm|restore`: one-shot pagination, exit codes, and idempotency.

#![cfg(unix)]

use crate::support;

use std::process::Output;
use std::time::Duration;

use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};
use support::write_catalog;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A fake daemon plus the temp root keeping its socket alive.
struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

/// One `SessionSummary` as the daemon returns it.
fn summary(id: &str, archived: bool) -> Value {
    json!({
        "session_id": id,
        "agent_id": "agent-a",
        "workspace_id": "workspace-a",
        "created_at": 1793232000000i64,
        "last_seq": 3,
        "turn_count": 2,
        "archived": archived,
    })
}

/// A daemon serving a two-item first page, a one-item `--cursor abc` page,
/// a two-item `--all` page, `session.delete` as a conflict, and
/// `session.restore` as not found.
fn session_daemon() -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let mut script = Script::new();
    script.on("session.list", |request, _| {
        let params = &request.params;
        if params.get("cursor").is_some() {
            return Reply::Value(json!({
                "items": [summary("01JCE7Y8Z6QK4M2N8V3T5B9X1C", false)],
                "next_cursor": null,
                "has_more": false,
            }));
        }
        if params.get("include_archived").and_then(Value::as_bool) == Some(true) {
            return Reply::Value(json!({
                "items": [
                    summary("01JCE7Y8Z6QK4M2N8V3T5B9X1A", false),
                    summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", true),
                ],
                "next_cursor": null,
                "has_more": false,
            }));
        }
        Reply::Value(json!({
            "items": [
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1A", false),
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", false),
            ],
            "next_cursor": "abc",
            "has_more": true,
        }))
    });
    script.on("session.delete", |_, _| Reply::Error {
        code: ErrorCode::Conflict_,
        message: "conflict".to_string(),
    });
    script.on("session.restore", |_, _| Reply::Error {
        code: ErrorCode::NotFound_,
        message: "not found".to_string(),
    });
    let daemon = script.start(dir.path());
    write_catalog(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// Run the binary with `args` plus `--root`, returning the captured output.
async fn run_binary(args: &[&str], root: &std::path::Path) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let root = root.to_path_buf();
    tokio::task::spawn_blocking(move || {
        std::process::Command::new(bin)
            .args(argv)
            .arg("--root")
            .arg(root)
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// Run `args`, assert success, and return `(daemon, parsed stdout JSON)`.
async fn run_session_json(args: &str) -> (FakeDaemon, Value) {
    let running = session_daemon();
    let words: Vec<&str> = args.split_whitespace().collect();
    let output = run_binary(&words, &running.daemon.root()).await;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value = serde_json::from_slice(&output.stdout).expect("json stdout");
    (running.daemon, value)
}

/// Run `args` and return the process exit code.
async fn run_session_exit(args: &str) -> u8 {
    let running = session_daemon();
    let words: Vec<&str> = args.split_whitespace().collect();
    let output = run_binary(&words, &running.daemon.root()).await;
    output.status.code().map_or(1, |code| code as u8)
}

#[tokio::test]
async fn list_sends_include_archived_and_renders_the_page() {
    let (daemon, output) = run_session_json("session list --all --json").await;
    let params = daemon
        .wait_for("session.list", Duration::from_secs(1))
        .unwrap();
    assert_eq!(params["include_archived"], true);
    assert_eq!(output["data"]["items"].as_array().unwrap().len(), 2);
    assert_eq!(output["data"]["has_more"], false);
}

#[tokio::test]
async fn list_passes_the_cursor_through() {
    let (daemon, _) = run_session_json("session list --cursor abc --json").await;
    assert_eq!(
        daemon
            .wait_for("session.list", Duration::from_secs(1))
            .unwrap()["cursor"],
        "abc"
    );
}

#[tokio::test]
async fn a_second_page_is_reachable_with_the_first_cursor() {
    let (_, output) = run_session_json("session list --json").await;
    let cursor = output["data"]["next_cursor"].as_str().unwrap();
    let (daemon, second) =
        run_session_json(&format!("session list --cursor {cursor} --json")).await;
    assert_eq!(
        second["data"]["items"][0]["session_id"],
        "01JCE7Y8Z6QK4M2N8V3T5B9X1C"
    );
    assert_eq!(
        daemon
            .wait_for("session.list", Duration::from_secs(1))
            .unwrap()["cursor"],
        cursor
    );
}

#[tokio::test]
async fn remove_reports_a_conflict_as_exit_six() {
    assert_eq!(
        run_session_exit("session rm 01JCE7Y8Z6QK4M2N8V3T5B9X1B").await,
        6
    );
}

#[tokio::test]
async fn restore_reports_not_found_as_exit_one() {
    assert_eq!(
        run_session_exit("session restore 01JCE7Y8Z6QK4M2N8V3T5B9X1B").await,
        1
    );
}

#[tokio::test]
async fn ambiguous_default_agent_exits_six() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"follow\"\n\n[agents.agent-b]\nworkspace_mode = \"follow\"\n",
    )
    .unwrap();

    let output = run_binary(&["session", "list"], dir.path()).await;
    assert_eq!(output.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("set [agent].default_agent"),
        "stderr: {stderr}"
    );
}

#[tokio::test]
async fn a_malformed_config_still_exits_one() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("config.toml"),
        "[agents.agent-a]\nworkspace_mode = \"sometimes\"\n",
    )
    .unwrap();

    let output = run_binary(&["session", "list"], dir.path()).await;
    assert_eq!(output.status.code(), Some(1));
}
