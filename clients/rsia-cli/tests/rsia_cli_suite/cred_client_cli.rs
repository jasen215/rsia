#![allow(dead_code, unused_imports)]
#![cfg(unix)]

use std::io::{Read as _, Write as _};
use std::os::unix::net::UnixListener;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

/// Run `rsia __cred-client <op>` with `HOME` pointed at `home`.
fn run(home: &Path, op: &str, stdin: &[u8]) -> Output {
    let mut child = Command::new(BIN)
        .args(["__cred-client", op])
        .env("HOME", home)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn rsia");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn get_pipes_the_request_and_copies_the_response() {
    let home = tempfile::tempdir().unwrap();
    let socket = home.path().join(".c");
    let listener = UnixListener::bind(&socket).unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut request = Vec::new();
        stream.read_to_end(&mut request).unwrap();
        stream
            .write_all(b"username=x-access-token\npassword=tok\n\n")
            .unwrap();
        request
    });
    let attributes = b"protocol=https\nhost=github.com\n\n";
    let output = run(home.path(), "get", attributes);
    assert_eq!(output.status.code(), Some(0));
    assert_eq!(output.stdout, b"username=x-access-token\npassword=tok\n\n");
    assert_eq!(
        server.join().unwrap(),
        b"get\nprotocol=https\nhost=github.com\n\n"
    );
}

#[test]
fn a_missing_socket_returns_empty_and_exit_zero() {
    let home = tempfile::tempdir().unwrap();
    let output = run(home.path(), "get", b"protocol=https\nhost=github.com\n\n");
    assert_eq!(output.status.code(), Some(0));
    assert!(output.stdout.is_empty());
}

#[test]
fn store_and_erase_do_not_connect() {
    let home = tempfile::tempdir().unwrap();
    let socket = home.path().join(".c");
    let listener = UnixListener::bind(&socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    for op in ["store", "erase"] {
        let output = run(
            home.path(),
            op,
            b"protocol=https\nhost=github.com\nusername=a\npassword=b\n\n",
        );
        assert_eq!(output.status.code(), Some(0), "{op}");
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            listener.accept().is_err(),
            "{op} must not connect to the socket"
        );
    }
}

#[test]
fn the_client_is_hidden_from_help() {
    let output = Command::new(BIN).arg("--help").output().unwrap();
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("__cred-client"), "{text}");
}
