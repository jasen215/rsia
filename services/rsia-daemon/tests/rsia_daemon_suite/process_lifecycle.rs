#![allow(dead_code, unused_imports)]
//! Process lifecycle acceptance: single instance, status, signals, and the
//! socket on disk.
//!
//! Every test runs the built binary as a child process, so the assertions are
//! about what a caller observes from outside: the exit code, the holder line
//! on stderr, the ready line on stdout, the socket mode, end of stream, and
//! the lock record. A child that is expected to keep running travels in a
//! [`Daemon`] or a [`ChildGuard`], so a failed assertion still kills and reaps
//! it.

#![cfg(unix)]

// Public so fixtures a single target does not use are still part of the crate's
// reachable API and do not trip the dead-code lint.
use crate::support;

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::ExitStatusExt;
use std::path::Path;
use std::process::{Child, ChildStdout, Command, ExitStatus};
use std::sync::mpsc;
use std::thread;

use rsia_protocol::{Outgoing, Request, RequestId, Response, encode_frame};
use serde_json::json;
use support::{
    DEADLINE, call, call_line, lock_record, paths, send_signal, spawn_raw, spawn_ready,
    spawn_ready_with, temp_root, wait_exit,
};

/// A raw child process that is killed and reaped when the value is dropped.
///
/// [`spawn_raw`] returns the bare [`Child`] because a failing startup has no
/// ready line to wait for; this guard adds the Drop contract the process tests
/// require so a panic cannot leave a daemon behind.
struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    /// Spawn the binary against `root` and `socket`.
    fn spawn(root: &Path, socket: &Path) -> Self {
        Self {
            child: spawn_raw(root, socket, &[]),
        }
    }

    /// The process id of the child.
    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Wait for the child to exit within the test deadline.
    fn wait_exit(&mut self) -> ExitStatus {
        wait_exit(&mut self.child, DEADLINE)
    }

    /// Take the piped stdout, for a test that reads the ready line.
    fn take_stdout(&mut self) -> ChildStdout {
        self.child.stdout.take().expect("stdout is piped")
    }

    /// Read everything the child wrote to stderr.
    fn stderr(&mut self) -> String {
        let mut text = String::new();
        self.child
            .stderr
            .take()
            .expect("stderr is piped")
            .read_to_string(&mut text)
            .expect("read stderr");
        text
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The exact holder line a refused starter must print.
fn holder_line(pid: u32, version: &str, started_at: i64, socket: &Path) -> String {
    format!(
        "daemon already running pid={pid} version={version} started_at={started_at} socket={}",
        socket.display()
    )
}

#[test]
fn ac1_second_instance_same_root_is_exit_6_and_names_the_holder() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let daemon = spawn_ready(temp.path(), &socket);
    let record = lock_record(temp.path());

    let mut second = ChildGuard::spawn(temp.path(), &socket);
    let status = second.wait_exit();
    assert_eq!(status.code(), Some(6), "a held root is the lock refusal");

    let stderr = second.stderr();
    let expected = holder_line(
        daemon.pid(),
        env!("CARGO_PKG_VERSION"),
        record["started_at"]
            .as_i64()
            .expect("started_at is a number"),
        &socket,
    );
    assert!(
        stderr.contains(&expected),
        "the refusal names the holder; stderr: {stderr}"
    );
}

#[test]
fn ac1_second_instance_with_a_different_socket_is_still_exit_6() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let daemon = spawn_ready(temp.path(), &socket);
    let other = temp.path().join("other.sock");

    let mut second = ChildGuard::spawn(temp.path(), &other);
    let status = second.wait_exit();
    assert_eq!(
        status.code(),
        Some(6),
        "the lock, not the socket path, decides single instance"
    );
    let stderr = second.stderr();
    assert!(
        stderr.contains(&format!("pid={}", daemon.pid())),
        "the refusal still names the lock holder; stderr: {stderr}"
    );
}

#[test]
fn ac2_lock_health_and_security_status_describe_the_daemon() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let daemon = spawn_ready(temp.path(), &socket);

    let record = lock_record(temp.path());
    assert_eq!(record["pid"], json!(daemon.pid()), "lock record pid");
    assert_eq!(
        record["socket"],
        json!(socket.display().to_string()),
        "lock record socket"
    );
    assert_eq!(
        record["version"],
        json!(env!("CARGO_PKG_VERSION")),
        "lock record version"
    );
    assert!(
        record["started_at"].as_i64().is_some_and(|value| value > 0),
        "lock record carries a start time: {record}"
    );

    let raw = r#"{"jsonrpc":"2.0","id":"raw-1","method":"daemon.health","params":{"protocol_version":"1.0"}}"#;
    let health = call_line(&socket, raw);
    assert!(health.error.is_none(), "health failed: {health:?}");
    let health = health.result.expect("health result");
    assert_eq!(health["protocol_version"], "1.0");
    assert!(
        health["uptime_ms"].as_u64().is_some(),
        "health carries uptime: {health}"
    );

    let security = call(&socket, "security.status", json!({}));
    assert!(security.error.is_none(), "security failed: {security:?}");
    let security = security.result.expect("security result");
    assert_eq!(security["engaged"], false, "a fresh root has no estop");
    assert_eq!(security["scope"], "global");
    assert!(security["since"].is_null());
}

#[test]
fn ac3_sigterm_drains_exit_0_and_releases_everything() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let mut daemon = spawn_ready(temp.path(), &socket);

    // One served request proves the connection is accepted and idle before the
    // signal, so end of stream is the drain rather than a refused backlog.
    let mut client = UnixStream::connect(&socket).expect("connect to the daemon");
    client
        .set_read_timeout(Some(DEADLINE))
        .expect("set the read timeout");
    let request = Outgoing::Request(Request::new(
        RequestId::String("ac3".to_owned()),
        "daemon.health",
        json!({"protocol_version": "1.0"}),
    ));
    client
        .write_all(&encode_frame(&request).expect("encode the request"))
        .expect("write the request");
    let mut reader = BufReader::new(client.try_clone().expect("clone the client socket"));
    let mut line = String::new();
    assert!(reader.read_line(&mut line).expect("read the response") > 0);
    let response = Response::parse(&line).expect("a valid response");
    assert!(response.error.is_none(), "health failed: {response:?}");

    send_signal(daemon.pid(), "TERM");
    let status = daemon.wait_exit(DEADLINE);
    assert_eq!(status.code(), Some(0), "SIGTERM is a clean drain");

    assert!(!socket.exists(), "the drain removes the socket it bound");

    line.clear();
    assert_eq!(
        reader.read_line(&mut line).expect("read after shutdown"),
        0,
        "the client observes end of stream, got: {line:?}"
    );

    // A restart proves the lock was released, not merely unlocked in place.
    let _restarted = spawn_ready(temp.path(), &socket);
    let health = call(&socket, "daemon.health", json!({}));
    assert!(health.error.is_none(), "restart health failed: {health:?}");
}

#[test]
fn ac5_socket_is_0600_under_umask_zero() {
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

    let mode = std::fs::metadata(&socket)
        .expect("the socket exists after the ready line")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        mode, 0o600,
        "the daemon narrows the socket mode regardless of the inherited umask"
    );
}

#[test]
fn ac6_sigkill_leaves_a_stale_socket_and_restart_succeeds() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let mut daemon = spawn_ready(temp.path(), &socket);
    let bound = std::fs::symlink_metadata(&socket).expect("the bound socket file");
    assert!(bound.file_type().is_socket());

    send_signal(daemon.pid(), "KILL");
    let status = daemon.wait_exit(DEADLINE);
    assert_eq!(
        status.signal(),
        Some(9),
        "SIGKILL terminates the process by signal, not by an exit code"
    );

    let stale = std::fs::symlink_metadata(&socket).expect("the killed daemon leaves its socket");
    assert!(stale.file_type().is_socket(), "the stale path is a socket");
    assert_eq!(
        (stale.dev(), stale.ino()),
        (bound.dev(), bound.ino()),
        "the stale file is the same socket the killed daemon bound"
    );

    // Startup classifies the file as stale, removes it, and binds again.
    // The restart is proven by the daemon answering on the same path with a
    // fresh lock record; the socket's inode cannot prove it — the filesystem
    // legally reuses the inode of the just-unlinked file.
    let restarted = spawn_ready(temp.path(), &socket);
    let health = call(&socket, "daemon.health", json!({}));
    assert!(health.error.is_none(), "restart failed: {health:?}");
    let record = lock_record(temp.path());
    assert_eq!(record["pid"], json!(restarted.pid()));
}

#[test]
fn ac7_a_live_socket_is_refused_and_left_connectable() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    std::fs::create_dir_all(socket.parent().expect("the socket has a parent"))
        .expect("create the run directory");
    let listener = UnixListener::bind(&socket).expect("bind the external listener");

    let mut child = ChildGuard::spawn(temp.path(), &socket);
    let status = child.wait_exit();
    assert_eq!(status.code(), Some(6), "a live socket is the lock refusal");

    let stderr = child.stderr();
    assert!(
        stderr.contains(&format!(
            "another daemon is already listening on {}",
            socket.display()
        )),
        "the refusal names the live path; stderr: {stderr}"
    );
    assert!(
        socket.exists(),
        "the daemon never removes another process's socket"
    );
    // The external listener was never touched, so its path still accepts a
    // connection after the refused starter has exited.
    UnixStream::connect(&socket).expect("the path is still connectable");
    drop(listener);
}

#[test]
fn ac12_a_newer_schema_exits_1_naming_both_versions() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let db = paths(&temp).db;
    let newer = rsia_storage::SCHEMA_VERSION as i64 + 1;
    {
        let connection = rusqlite::Connection::open(&db).expect("create the database");
        connection
            .pragma_update(None, "user_version", newer)
            .expect("record a newer schema version");
    }

    let mut child = ChildGuard::spawn(temp.path(), &socket);
    let status = child.wait_exit();
    assert_eq!(
        status.code(),
        Some(1),
        "a newer schema is not a usage error"
    );

    let stderr = child.stderr();
    let expected = format!(
        "database schema version {} is newer than {}",
        newer,
        rsia_storage::SCHEMA_VERSION
    );
    assert!(
        stderr.contains(&expected),
        "both versions are named; stderr: {stderr}"
    );
    assert!(
        stderr.contains("upgrade rsia"),
        "the report says what to do; stderr: {stderr}"
    );
}

#[test]
fn ac13_the_ready_line_gates_connectability() {
    let temp = temp_root();
    let socket = paths(&temp).socket;
    let mut child = ChildGuard::spawn(temp.path(), &socket);

    let stdout = child.take_stdout();
    let (sender, receiver) = mpsc::channel();
    let reader = thread::spawn(move || {
        let mut line = String::new();
        let _ = BufReader::new(stdout).read_line(&mut line);
        let _ = sender.send(line.trim_end_matches(['\r', '\n']).to_owned());
    });

    let line = receiver
        .recv_timeout(DEADLINE)
        .expect("the ready line arrives within the deadline");
    assert_eq!(
        line,
        format!(
            "rsia daemon ready pid={} socket={} protocol=1.0",
            child.pid(),
            socket.display()
        ),
        "the line names the process, the socket, and the protocol"
    );

    // The line is written after the bind and before the accept loop, so its
    // presence is the promise this connect relies on: no retry loop here.
    // Residual window: the listener is bound before the line is written, so a
    // client could already connect while the line is still unread in the pipe.
    // That window is inside the process and not observable from outside; the
    // contract tested here is the one a caller can rely on, "line seen =>
    // connect succeeds", and a missing line fails the deadline above.
    let response = call(&socket, "daemon.health", json!({}));
    assert!(
        response.error.is_none(),
        "a seeing caller can connect: {response:?}"
    );

    let _ = reader.join();
}
