#![allow(dead_code, unused_imports)]
//! `rsia daemon run|start|restart|stop|gc` (spec 42, spec 185, spec 194).

#![cfg(unix)]

use crate::support;

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use support::service::temp_home;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");
const DEADLINE: Duration = Duration::from_secs(10);

/// A temporary data root under `/tmp`: a Unix socket path is limited to 103
/// bytes, and the per-user temporary directory on macOS is longer.
fn temp_root() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("rsia-cli-")
        .tempdir_in("/tmp")
        .unwrap()
}

/// A foreground daemon child, killed and reaped on drop.
struct Daemon {
    child: Child,
    ready: String,
    reaped: bool,
}

impl Daemon {
    fn ready(&self) -> &str {
        &self.ready
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Send SIGTERM and return the exit code, bounded by [`DEADLINE`].
    fn stop(mut self) -> i32 {
        let code = self.terminate();
        self.reaped = true;
        code
    }

    fn terminate(&mut self) -> i32 {
        let pid = i32::try_from(self.child.id()).unwrap();
        let _ = rustix::process::kill_process(
            rustix::process::Pid::from_raw(pid).unwrap(),
            rustix::process::Signal::TERM,
        );
        let deadline = Instant::now() + DEADLINE;
        loop {
            match self.child.try_wait().unwrap() {
                Some(status) => return status.code().unwrap(),
                None if Instant::now() < deadline => {
                    std::thread::sleep(Duration::from_millis(20));
                }
                None => {
                    let _ = self.child.kill();
                    return self.child.wait().unwrap().code().unwrap_or(1);
                }
            }
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        if !self.reaped {
            let _ = self.terminate();
        }
    }
}

/// Spawn `rsia daemon run --foreground --root <root>` and wait for the ready
/// line. On timeout the child is killed before the panic.
fn spawn_daemon(root: &std::path::Path) -> Daemon {
    let mut child = Command::new(BIN)
        .args(["daemon", "run", "--foreground", "--root"])
        .arg(root)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        if reader.read_line(&mut line).is_ok() {
            let _ = sender.send(line);
        }
    });
    match receiver.recv_timeout(DEADLINE) {
        Ok(ready) => Daemon {
            child,
            ready,
            reaped: false,
        },
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            panic!("no ready line within {DEADLINE:?}");
        }
    }
}

#[test]
fn daemon_run_stays_this_process_and_serves_status() {
    let root = temp_root();
    let home = temp_home();
    let daemon = spawn_daemon(root.path());
    assert!(
        daemon.ready().contains("rsia daemon ready pid="),
        "ready: {}",
        daemon.ready()
    );
    let reported: u32 = daemon
        .ready()
        .split("pid=")
        .nth(1)
        .unwrap()
        .split_whitespace()
        .next()
        .unwrap()
        .parse()
        .unwrap();
    assert_eq!(reported, daemon.pid(), "the daemon must keep the CLI pid");

    let status = Command::new(BIN)
        .args(["status", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .output()
        .unwrap();
    assert_eq!(
        status.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&status.stderr)
    );

    assert_eq!(daemon.stop(), 0);
}

#[test]
fn daemon_run_rejects_a_relative_root() {
    let output = Command::new(BIN)
        .args(["daemon", "run", "--foreground", "--root", "relative"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("path must be absolute"), "{stderr}");
}

#[test]
fn a_second_daemon_run_reports_the_held_lock() {
    let root = temp_root();
    let first = spawn_daemon(root.path());
    let second = Command::new(BIN)
        .args(["daemon", "run", "--foreground", "--root"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(second.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&second.stderr);
    assert!(stderr.contains("daemon already running"), "{stderr}");
    assert_eq!(first.stop(), 0);
}

#[test]
fn daemon_gc_reports_json_and_honours_dry_run() {
    let root = temp_root();
    let output = Command::new(BIN)
        .args(["daemon", "gc", "--root"])
        .arg(root.path())
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(value["dry_run"], true);
    assert!(value["removed"].is_number());
    assert!(value["kept"].is_number());
}

#[test]
fn daemon_gc_refuses_a_running_daemon() {
    let root = temp_root();
    let daemon = spawn_daemon(root.path());
    let output = Command::new(BIN)
        .args(["daemon", "gc", "--root"])
        .arg(root.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(6));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("the daemon is running"), "{stderr}");
    assert_eq!(daemon.stop(), 0);
}

#[test]
fn daemon_start_without_a_unit_exits_three() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(BIN)
        .args(["daemon", "start", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("rsia service install"));
}

#[test]
fn daemon_restart_without_a_unit_exits_three() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let output = Command::new(BIN)
        .args(["daemon", "restart", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(3),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stderr).contains("rsia service install"));
}
