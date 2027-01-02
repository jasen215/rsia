#![allow(dead_code, unused_imports)]
//! `rsia mcp login`: parse the command and drive one manual login against a
//! scripted daemon.

#![cfg(unix)]

use crate::support;

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Output, Stdio};

use rsia_cli::cli::{self, McpCommand};
use rsia_protocol::ErrorCode;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

struct RunningDaemon {
    daemon: FakeDaemon,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

fn login_daemon(script: Script) -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let daemon = script.start(dir.path());
    RunningDaemon { daemon, _dir: dir }
}

/// A daemon that starts a login and then accepts the pasted callback.
fn manual_login_daemon() -> RunningDaemon {
    let mut script = Script::new();
    script.on("mcp.login", |request, _| {
        if request.params.get("callback_url").is_some() {
            Reply::Value(json!({
                "server": "github",
                "state": "ready",
                "manual": false,
                "tool_count": 3,
            }))
        } else {
            Reply::Value(json!({
                "server": "github",
                "state": "auth_required",
                "manual": true,
                "tool_count": 0,
                "login_id": "login-1",
                "authorization_url": "https://auth.test/authorize?state=abc",
            }))
        }
    });
    login_daemon(script)
}

/// A daemon whose completion refuses the pasted callback.
fn rejected_callback_daemon() -> RunningDaemon {
    let mut script = Script::new();
    script.on("mcp.login", |request, _| {
        if request.params.get("callback_url").is_some() {
            Reply::Error {
                code: ErrorCode::Validation_,
                message: "callback URL is invalid or does not match this login".into(),
            }
        } else {
            Reply::Value(json!({
                "server": "github",
                "state": "auth_required",
                "manual": true,
                "tool_count": 0,
                "login_id": "login-1",
                "authorization_url": "https://auth.test/authorize?state=abc",
            }))
        }
    });
    login_daemon(script)
}

async fn run_binary_at(root: &Path, args: &[&str]) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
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

/// Run the binary with `input` on stdin, then close the pipe.
async fn run_binary_with_stdin(root: &Path, args: &[&str], input: &str) -> Output {
    let bin = BIN.to_string();
    let argv: Vec<String> = args.iter().map(|arg| arg.to_string()).collect();
    let root = root.to_path_buf();
    let input = input.to_string();
    tokio::task::spawn_blocking(move || {
        let mut child = std::process::Command::new(bin)
            .args(argv)
            .arg("--root")
            .arg(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn rsia");
        child
            .stdin
            .as_mut()
            .expect("stdin")
            .write_all(input.as_bytes())
            .expect("write stdin");
        drop(child.stdin.take());
        child.wait_with_output().expect("wait rsia")
    })
    .await
    .expect("join spawn_blocking")
}

#[test]
fn parses_mcp_login_with_manual_and_a_server() {
    assert_eq!(
        cli::parse_args([
            "mcp".into(),
            "login".into(),
            "github".into(),
            "--manual".into(),
        ]),
        Ok(cli::Command::Mcp {
            command: McpCommand::Login {
                server: "github".into(),
                manual: 1,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
    assert_eq!(
        cli::parse_args(["mcp".into(), "login".into(), "github".into()]),
        Ok(cli::Command::Mcp {
            command: McpCommand::Login {
                server: "github".into(),
                manual: 0,
            },
            connection: cli::GlobalArgs::default(),
        })
    );
}

#[tokio::test]
async fn mcp_login_requires_exactly_one_server() {
    let dir = tempfile::tempdir().unwrap();
    let missing = run_binary_at(dir.path(), &["mcp", "login"]).await;
    assert_eq!(missing.status.code(), Some(2));
    let text = String::from_utf8_lossy(&missing.stderr);
    assert!(
        text.contains("the following required arguments were not provided"),
        "{text}"
    );
    assert!(text.contains("<server>"), "{text}");

    let extra = run_binary_at(dir.path(), &["mcp", "login", "github", "extra"]).await;
    assert_eq!(extra.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&extra.stderr).contains("unexpected argument 'extra' found"));
}

#[tokio::test]
async fn the_command_starts_prints_and_completes_a_manual_login() {
    let daemon = manual_login_daemon();
    let out = run_binary_with_stdin(
        &daemon.root(),
        &["mcp", "login", "github", "--manual"],
        "https://auth.test/callback?code=abc&state=abc\n",
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("authorization url: https://auth.test/authorize?state=abc"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("paste the full callback URL:"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("login complete: github ready, 3 tools"),
        "stdout: {stdout}"
    );

    let requests = daemon.daemon.requests_named("mcp.login");
    assert_eq!(requests.len(), 2, "requests: {requests:?}");
    assert_eq!(requests[0].params["server"], "github");
    assert_eq!(requests[0].params["manual"], true);
    assert_eq!(requests[1].params["login_id"], "login-1");
    assert_eq!(
        requests[1].params["callback_url"],
        "https://auth.test/callback?code=abc&state=abc"
    );

    let json_out = run_binary_with_stdin(
        &daemon.root(),
        &["mcp", "login", "github", "--manual", "--json"],
        "https://auth.test/callback?code=abc&state=abc\n",
    )
    .await;
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let value: Value = serde_json::from_slice(&json_out.stdout).expect("json stdout");
    assert_eq!(value["ok"], true);
    assert_eq!(value["data"]["server"], "github");
    assert_eq!(value["data"]["state"], "ready");
    assert_eq!(value["data"]["tool_count"], 3);
}

#[tokio::test]
async fn a_daemon_downgrade_to_manual_reads_the_callback_from_stdin() {
    // The daemon may downgrade any login to manual when its loopback listener
    // cannot bind. The reply, not the requested flag, decides the callback path.
    let daemon = manual_login_daemon();
    let out = run_binary_with_stdin(
        &daemon.root(),
        &["mcp", "login", "github"],
        "https://auth.test/callback?code=abc&state=abc\n",
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("paste the full callback URL:"),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("login complete: github ready, 3 tools"),
        "stdout: {stdout}"
    );

    let requests = daemon.daemon.requests_named("mcp.login");
    assert_eq!(requests.len(), 2, "requests: {requests:?}");
    assert_eq!(requests[0].params["manual"], false);
    assert_eq!(requests[1].params["login_id"], "login-1");
    assert_eq!(
        requests[1].params["callback_url"],
        "https://auth.test/callback?code=abc&state=abc"
    );
}

#[tokio::test]
async fn a_rejected_callback_prints_the_reason_and_exits_one() {
    let daemon = rejected_callback_daemon();
    let out = run_binary_with_stdin(
        &daemon.root(),
        &["mcp", "login", "github", "--manual"],
        "https://auth.test/callback?code=wrong&state=abc\n",
    )
    .await;
    assert_eq!(
        out.status.code(),
        Some(1),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("login failed: callback URL is invalid or does not match this login"),
        "stderr: {stderr}"
    );
}
