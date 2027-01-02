#![allow(dead_code, unused_imports)]
//! `rsia status`: the frozen field set, the lock reader, and exit codes.

#![cfg(unix)]

use crate::support;

use std::path::PathBuf;

use rsia_cli::cli::GlobalArgs;
use rsia_cli::commands::read_lock;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, Reply, Script};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// A fake daemon plus the temp root that keeps its socket and lock alive.
struct RunningDaemon {
    daemon: FakeDaemon,
    home: tempfile::TempDir,
    _dir: tempfile::TempDir,
}

impl RunningDaemon {
    fn root(&self) -> PathBuf {
        self.daemon.root()
    }
}

/// A fake daemon answering `daemon.health` and `security.status`, with a
/// `daemon.lock` recording pid 4242 and version "0.1.0".
fn status_daemon() -> RunningDaemon {
    let dir = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config")).unwrap();
    let lock = json!({
        "pid": 4242,
        "started_at": "2026-01-01T00:00:00Z",
        "version": "0.1.0",
        "socket": dir.path().join("run").join("rsia.sock"),
        "layout_version": 2,
    });
    std::fs::write(dir.path().join("daemon.lock"), lock.to_string()).unwrap();

    let mut script = Script::new();
    script.on("daemon.health", |_, _| {
        Reply::Value(json!({"protocol_version": "1.0", "uptime_ms": 12345}))
    });
    script.on("security.status", |_, _| {
        Reply::Value(json!({"engaged": false, "scope": "none"}))
    });
    let daemon = script.start(dir.path());
    RunningDaemon {
        daemon,
        home,
        _dir: dir,
    }
}

/// A temp root whose `daemon.lock` is not valid JSON.
fn corrupt_root() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("daemon.lock"), "{ not valid json").unwrap();
    dir
}

/// A connection pointing at a socket that does not exist.
fn connection_at_missing_socket() -> GlobalArgs {
    GlobalArgs {
        socket: Some(PathBuf::from("/tmp/rsia-nonexistent/rsia.sock")),
        ..GlobalArgs::default()
    }
}

/// Run the library `status` command and return its exit code.
async fn run(connection: &GlobalArgs) -> u8 {
    rsia_cli::commands::status::run(connection.clone()).await
}

/// Run the `rsia` binary against `root` with an isolated `HOME`.
async fn run_bin(root: PathBuf, home: PathBuf, args: Vec<String>) -> std::process::Output {
    use std::process::Command;
    let bin = BIN.to_string();
    tokio::task::spawn_blocking(move || {
        Command::new(bin)
            .args(args)
            .arg("--root")
            .arg(root)
            .env("HOME", &home)
            .env("XDG_CONFIG_HOME", home.join(".config"))
            .output()
            .expect("spawn rsia")
    })
    .await
    .expect("join spawn_blocking")
}

/// Run the `rsia` binary against the fake daemon and parse stdout as JSON.
async fn run_json(daemon: &RunningDaemon, args: &[&str]) -> Value {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    let output = run_bin(daemon.root(), daemon.home.path().to_path_buf(), argv).await;
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("json stdout")
}

#[test]
fn a_broken_lock_file_does_not_fail_the_command() {
    let view = read_lock(corrupt_root().path());
    assert_eq!(view.pid, None);
    assert_eq!(view.version, None);
}

#[test]
fn a_missing_lock_file_has_no_pid_or_version() {
    let dir = tempfile::tempdir().unwrap();
    let view = read_lock(dir.path());
    assert_eq!(view.pid, None);
    assert_eq!(view.version, None);
}

#[test]
fn a_partial_lock_reads_what_is_there() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("daemon.lock"), r#"{"pid": 7}"#).unwrap();
    let view = read_lock(dir.path());
    assert_eq!(view.pid, Some(7));
    assert_eq!(view.version, None);
}

#[tokio::test]
async fn status_json_has_the_frozen_fields() {
    let daemon = status_daemon();
    let output = run_json(&daemon, &["status", "--json"]).await;
    for key in [
        "root",
        "socket",
        "pid",
        "version",
        "service",
        "service_state",
        "logs",
        "stderr",
        "protocol_version",
        "uptime_ms",
        "estop",
    ] {
        assert!(output.pointer(&format!("/data/{key}")).is_some(), "{key}");
    }
    assert_eq!(output["data"]["estop"], "unavailable");
    assert_eq!(output["data"]["pid"], 4242);
    assert_eq!(output["data"]["version"], "0.1.0");
    let manager = if cfg!(target_os = "macos") {
        "launchd"
    } else {
        "systemd"
    };
    assert_eq!(output["data"]["service"], manager);
    assert_eq!(output["data"]["service_state"], "not-installed");
    assert!(output["data"]["logs"].as_str().unwrap().ends_with("/logs"));
}

#[tokio::test]
async fn status_without_a_daemon_exits_three() {
    assert_eq!(run(&connection_at_missing_socket()).await, 3);
}

#[tokio::test]
async fn status_without_a_daemon_still_reports_the_service() {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config")).unwrap();
    let root = tempfile::tempdir().unwrap();
    let output = run_bin(
        root.path().to_path_buf(),
        home.path().to_path_buf(),
        vec!["status".to_string()],
    )
    .await;

    assert_eq!(output.status.code(), Some(3));
    let stdout = String::from_utf8_lossy(&output.stdout);
    let manager = if cfg!(target_os = "macos") {
        "launchd"
    } else {
        "systemd"
    };
    assert!(stdout.contains(&format!("service {manager}")), "{stdout}");
    assert!(stdout.contains("logs "), "{stdout}");
}
