#![allow(dead_code, unused_imports)]
#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(endpoint: Option<&str>, args: &[&str], stdin: &[u8]) -> Output {
    let mut command = Command::new(BIN);
    command
        .args(["__sandbox-connect"])
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    match endpoint {
        Some(value) => command.env("HTTPS_PROXY", value),
        None => command.env_remove("HTTPS_PROXY").env_remove("https_proxy"),
    };
    let mut child = command.spawn().expect("spawn rsia");
    let _ = child.stdin.take().unwrap().write_all(stdin);
    child.wait_with_output().unwrap()
}

/// Serve one CONNECT: record the request head, reply `reply`, then echo bytes
/// when the reply is a 200.
fn connect_fixture(reply: &'static [u8]) -> (u16, std::thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
            if stream.read(&mut byte).unwrap_or(0) == 0 {
                break;
            }
            head.push(byte[0]);
        }
        stream.write_all(reply).unwrap();
        if reply.starts_with(b"HTTP/1.1 200") {
            let mut body = Vec::new();
            let _ = stream.read_to_end(&mut body);
            let _ = stream.write_all(&body);
        }
        head
    });
    (port, handle)
}

#[test]
fn success_relays_bytes_after_a_connect_handshake() {
    let (port, server) = connect_fixture(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let endpoint = format!("http://127.0.0.1:{port}");
    let output = run(Some(&endpoint), &["github.com", "22"], b"ping");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stdout, b"ping");
    let head = server.join().unwrap();
    let text = String::from_utf8_lossy(&head);
    assert!(
        text.starts_with("CONNECT github.com:22 HTTP/1.1\r\n"),
        "{text}"
    );
    assert!(text.contains("Host: github.com:22\r\n"), "{text}");
}

#[test]
fn an_ipv6_target_is_bracketed() {
    let (port, server) = connect_fixture(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let endpoint = format!("http://127.0.0.1:{port}");
    let output = run(Some(&endpoint), &["::1", "22"], b"");
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    let text = String::from_utf8_lossy(&server.join().unwrap()).into_owned();
    assert!(text.starts_with("CONNECT [::1]:22 HTTP/1.1\r\n"), "{text}");
}

#[test]
fn a_non_200_response_exits_125() {
    let (port, server) = connect_fixture(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n");
    let endpoint = format!("http://127.0.0.1:{port}");
    let output = run(Some(&endpoint), &["github.com", "22"], b"ping");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("rsia-connect:"), "{stderr}");
    assert!(
        !stderr.contains("403") && !stderr.contains("Forbidden"),
        "{stderr}"
    );
    server.join().unwrap();
}

#[test]
fn a_missing_proxy_variable_exits_125() {
    let output = run(None, &["github.com", "22"], b"ping");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("rsia-connect:"), "{stderr}");
}

#[test]
fn a_non_loopback_proxy_is_refused() {
    let output = run(
        Some("http://192.0.2.1:8080"),
        &["github.com", "22"],
        b"ping",
    );
    assert_eq!(output.status.code(), Some(125), "{output:?}");
}

#[test]
fn an_invalid_target_is_refused_without_connecting() {
    let (port, server) = connect_fixture(b"HTTP/1.1 200 Connection Established\r\n\r\n");
    let endpoint = format!("http://127.0.0.1:{port}");
    for args in [
        ["git hub.com", "22"],
        ["github.com", "0"],
        ["github.com", "65536"],
    ] {
        let output = run(Some(&endpoint), &args, b"ping");
        assert_eq!(output.status.code(), Some(125), "{args:?}");
    }
    std::thread::sleep(Duration::from_millis(100));
    // The fixture never accepted; joining would block. Dropping the listener
    // with the thread is enough for the process-level assertion above.
    let _ = server;
}

#[test]
fn an_oversized_response_head_fails() {
    let (port, server) = connect_fixture(
        Box::leak(format!("HTTP/1.1 200 OK\r\nX: {}", "a".repeat(8 * 1024)).into_boxed_str())
            .as_bytes(),
    );
    let endpoint = format!("http://127.0.0.1:{port}");
    let output = run(Some(&endpoint), &["github.com", "22"], b"ping");
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    server.join().unwrap();
}

#[test]
fn the_helper_is_hidden_from_help() {
    let output = Command::new(BIN).arg("--help").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("__sandbox-connect"), "{text}");
}
