#![allow(dead_code, unused_imports)]
//! Process startup: the real binary, its ready line, its permissions, and its
//! usage exit codes.
//!
//! Every test runs the built binary as a child process, so the assertions are
//! about what a caller observes: the exact ready line, the socket mode on
//! disk, and the exit status of a rejected command line.

#![cfg(unix)]

// Public so fixtures a single target does not use are still part of the crate's
// reachable API and do not trip the dead-code lint.
use crate::support;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::process::{Command, Stdio};
use std::time::Duration;

use serde_json::json;
use support::{
    call, daemon_command, paths, spawn_ready, spawn_ready_with, temp_root, wait_exit, wait_for_log,
};

/// The longest wait for a rejected command line to exit.
const EXIT_TIMEOUT: Duration = Duration::from_secs(10);

#[test]
fn ready_line_precedes_a_successful_connect() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let daemon = spawn_ready(temp.path(), &socket);

    assert_eq!(
        daemon.ready_line(),
        format!(
            "rsia daemon ready pid={} socket={} protocol=1.0",
            daemon.pid(),
            socket.display()
        )
    );

    let response = call(&socket, "daemon.health", json!({}));
    assert!(response.error.is_none(), "health failed: {response:?}");
    assert_eq!(
        response.result.expect("health result")["protocol_version"],
        "1.0"
    );
}

#[test]
fn umask_zero_still_yields_0600() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg("umask 000; exec \"$0\" \"$@\"")
        .arg(env!("CARGO_BIN_EXE_rsia-daemon"))
        .arg("--root")
        .arg(temp.path())
        .arg("--socket")
        .arg(&socket)
        .arg("--foreground");
    let _daemon = spawn_ready_with(command);

    let metadata = std::fs::metadata(&socket).expect("the socket exists after the ready line");
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        0o600,
        "the daemon narrows the socket mode regardless of the inherited umask"
    );
}

#[test]
fn a_relative_root_exits_2() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"))
        .args(["--root", "rsia-relative-root"])
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the daemon binary");

    let status = wait_exit(&mut child, EXIT_TIMEOUT);
    assert_eq!(status.code(), Some(2), "a relative root is a usage error");

    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr is piped")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    assert!(!stderr.is_empty(), "the rejected command line is explained");
}

#[test]
fn an_unknown_flag_exits_2() {
    let output = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"))
        .arg("--bogus")
        .output()
        .expect("run the daemon binary");

    assert_eq!(
        output.status.code(),
        Some(2),
        "an unknown flag is a usage error"
    );
    assert!(
        !output.stderr.is_empty(),
        "the rejected flag is explained on stderr"
    );
}

#[test]
fn help_prints_usage_on_stdout_and_exits_0() {
    let output = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"))
        .arg("--help")
        .output()
        .expect("run the daemon binary");

    assert_eq!(output.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.starts_with("rsia-daemon - rsia agent daemon"),
        "{stdout}"
    );
    assert!(stdout.contains("usage: rsia-daemon [options]"), "{stdout}");
    for flag in ["--root", "--socket", "--log-level", "--foreground"] {
        assert!(stdout.contains(flag), "missing {flag} in:\n{stdout}");
    }
    assert!(stdout.contains("RSIA_HOME"), "{stdout}");
    assert!(output.stderr.is_empty());
}

#[test]
fn help_wins_over_a_rejected_flag() {
    let output = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"))
        .args(["--bogus", "-h"])
        .output()
        .expect("run the daemon binary");

    assert_eq!(output.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&output.stdout).contains("usage: rsia-daemon"));
    assert!(output.stderr.is_empty());
}

#[test]
fn debug_level_is_recorded() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let log_path = temp.path().join("logs/daemon.log");
    let mut command = daemon_command(temp.path(), &socket);
    command.env("RSIA_LOG_LEVEL", "debug");
    let _daemon = spawn_ready_with(command);
    let text = wait_for_log(&log_path, "log level=debug");
    assert!(text.contains("info - log level=debug"), "{text}");
}

#[test]
fn an_invalid_log_level_does_not_block_startup() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let log_path = temp.path().join("logs/daemon.log");
    let mut command = daemon_command(temp.path(), &socket);
    command.env("RSIA_LOG_LEVEL", "verbose");
    let daemon = spawn_ready_with(command);
    assert!(daemon.ready_line().contains("rsia daemon ready"));
    let text = wait_for_log(&log_path, "log level=info");
    assert!(
        text.contains("warn - rsia log level invalid value=verbose fallback=info"),
        "{text}"
    );
}

#[test]
fn cli_level_overrides_env() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let log_path = temp.path().join("logs/daemon.log");
    let mut command = daemon_command(temp.path(), &socket);
    command
        .arg("--log-level")
        .arg("debug")
        .env("RSIA_LOG_LEVEL", "error");
    let _daemon = spawn_ready_with(command);
    let response = call(&socket, "daemon.health", json!({}));
    assert!(response.error.is_none(), "{response:?}");
    let text = wait_for_log(&log_path, "log level=debug");
    assert!(!text.contains("fallback=info"), "{text}");
    // AC-13: the CLI level, not the environment value, decides what is written.
    let text = wait_for_log(&log_path, "debug conn=1 connection opened");
    assert!(text.contains("debug conn=1 connection opened"), "{text}");
}

#[test]
fn an_invalid_cli_level_exits_2() {
    let temp = temp_root();
    let mut child = Command::new(env!("CARGO_BIN_EXE_rsia-daemon"))
        .arg("--root")
        .arg(temp.path())
        .arg("--log-level")
        .arg("verbose")
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the daemon binary");
    let status = wait_exit(&mut child, EXIT_TIMEOUT);
    assert_eq!(
        status.code(),
        Some(2),
        "an invalid log level is a usage error"
    );
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .expect("stderr is piped")
        .read_to_string(&mut stderr)
        .expect("read stderr");
    assert!(stderr.contains("invalid log level"), "stderr: {stderr}");
    assert!(!temp.path().join("logs/daemon.log").exists());
}

#[test]
fn debug_level_records_connection_lifecycle() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let log_path = temp.path().join("logs/daemon.log");
    let mut command = daemon_command(temp.path(), &socket);
    command.env("RSIA_LOG_LEVEL", "debug");
    let _daemon = spawn_ready_with(command);
    let response = call(&socket, "daemon.health", json!({}));
    assert!(response.error.is_none(), "{response:?}");
    let text = wait_for_log(&log_path, "conn=1 connection closed");
    assert!(text.contains("debug conn=1 connection opened"), "{text}");
    assert!(text.contains("debug conn=1 connection closed"), "{text}");
}
