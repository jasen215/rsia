#![allow(dead_code, unused_imports)]
//! `rsia __sandbox-bridge`: the hidden supervisor a bridged bubblewrap
//! execution runs under (spec 139.2).
//!
//! Every case spawns the real binary: the supervisor's contract is its process
//! behaviour, not a library call. The whole file is Linux-only because the
//! namespace legs do not exist anywhere else.

#![cfg(target_os = "linux")]

use std::process::Output;
use std::time::Duration;

use tokio::io::AsyncWriteExt;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str], socket: Option<&str>) -> Output {
    let mut command = std::process::Command::new(BIN);
    command.args(args);
    if let Some(socket) = socket {
        command.env("RSIA_BRIDGE_SOCKET", socket);
    }
    command.output().expect("spawn the supervisor")
}

/// A port private to this process, so parallel cases never collide on one.
fn free_port(offset: u16) -> u16 {
    20_000 + (std::process::id() as u16 % 200) * 10 + offset
}

/// Whether this kernel lets an unprivileged process build a namespace.
///
/// A restricted host is not a failure: the supervisor reports
/// `rsia-bridge: userns:` there, which the unit tests already pin.
fn userns_available() -> bool {
    std::process::Command::new("unshare")
        .args(["-Ur", "true"])
        .status()
        .is_ok_and(|status| status.success())
}

#[test]
fn the_supervisor_refuses_to_start_without_the_socket_environment() {
    let output = run(
        &["__sandbox-bridge", "--port", "3128", "--", "/bin/true"],
        None,
    );
    assert_eq!(output.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with("rsia-bridge: socket:"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn the_payload_exit_code_is_forwarded() {
    if !userns_available() {
        eprintln!("skipping: unprivileged user namespaces are unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let port = free_port(0).to_string();
    let output = run(
        &[
            "__sandbox-bridge",
            "--port",
            &port,
            "--",
            "/bin/sh",
            "-c",
            "exit 7",
        ],
        Some(socket.to_str().unwrap()),
    );
    assert_eq!(
        output.status.code(),
        Some(7),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_missing_payload_is_a_supervisor_failure() {
    if !userns_available() {
        eprintln!("skipping: unprivileged user namespaces are unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let port = free_port(3).to_string();
    let output = run(
        &[
            "__sandbox-bridge",
            "--port",
            &port,
            "--",
            "/nonexistent/rsia-no-such-payload",
        ],
        Some(socket.to_str().unwrap()),
    );
    assert_eq!(output.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with("rsia-bridge: payload:"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_malformed_argv_is_a_usage_failure() {
    let output = run(&["__sandbox-bridge", "--port"], Some("/tmp/unused.sock"));
    assert_eq!(output.status.code(), Some(125));
    assert!(
        String::from_utf8_lossy(&output.stderr).starts_with("rsia-bridge: usage:"),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[tokio::test]
async fn a_tcp_connection_is_forwarded_to_the_unix_socket() {
    if !userns_available() {
        eprintln!("skipping: unprivileged user namespaces are unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        stream.write_all(b"pong").await.unwrap();
    });
    let port = free_port(1);
    // The listener lives in the supervisor's own network namespace, so the
    // client must be the payload: a host-side connect would reach the host
    // namespace, where nothing listens.
    let script = format!(
        "use IO::Socket::INET; \
         my $s = IO::Socket::INET->new(PeerAddr=>'127.0.0.1',PeerPort=>{port},Proto=>'tcp',Timeout=>5) or die \"connect: $!\"; \
         my $body = ''; read($s, $body, 4); print $body;"
    );
    let output = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::process::Command::new(BIN)
            .args([
                "__sandbox-bridge",
                "--port",
                &port.to_string(),
                "--",
                "/usr/bin/perl",
                "-e",
                &script,
            ])
            .env("RSIA_BRIDGE_SOCKET", &socket)
            .output(),
    )
    .await
    .expect("the supervisor must finish within ten seconds")
    .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"pong".to_vec());
}

#[tokio::test]
#[allow(unsafe_code)] // SAFETY note on the `kill` call below.
async fn a_sigterm_stops_the_payload_within_the_grace() {
    if !userns_available() {
        eprintln!("skipping: unprivileged user namespaces are unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("proxy.sock");
    let port = free_port(2);
    let mut child = tokio::process::Command::new(BIN)
        .args([
            "__sandbox-bridge",
            "--port",
            &port.to_string(),
            "--",
            "/bin/sleep",
            "30",
        ])
        .env("RSIA_BRIDGE_SOCKET", &socket)
        .spawn()
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let pid = child.id().unwrap();
    // SAFETY: `kill` with a live pid this process spawned and a real signal
    // number; it touches no memory of ours.
    unsafe {
        libc::kill(pid as i32, libc::SIGTERM);
    }
    let status = tokio::time::timeout(std::time::Duration::from_secs(2), child.wait())
        .await
        .expect("the supervisor must exit within the grace period")
        .unwrap();
    assert!(!status.success());
}
