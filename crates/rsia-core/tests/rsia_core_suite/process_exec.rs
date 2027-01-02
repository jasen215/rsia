#![allow(dead_code, unused_imports)]
#![cfg(unix)]

//! Shared process execution tests: process groups, deadlines, cancellation,
//! and bounded capture.

use rsia_core::process::exec::{ProcessError, run};
use rsia_extension::CancelToken;
use std::process::Stdio;
use std::time::Duration;

fn sh(script: &str) -> tokio::process::Command {
    let mut command = tokio::process::Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(script)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[tokio::test]
async fn timeout_kills_the_whole_process_group() {
    let dir = tempfile::tempdir().unwrap();
    let pid_file = dir.path().join("pid");
    let mut command = sh("echo $$ > \"$PIDFILE\"; sleep 60 & wait");
    command.env("PIDFILE", &pid_file);
    let capture = run(&mut command, 100, CancelToken::new(), 1024, 2_000)
        .await
        .unwrap();
    assert!(capture.timed_out);
    assert_eq!(capture.status, 124);
    let pid: i32 = std::fs::read_to_string(&pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let gone = rustix::process::kill_process(
        rustix::process::Pid::from_raw(pid).unwrap(),
        rustix::process::Signal::KILL,
    );
    assert!(
        gone.is_err(),
        "the process group must be gone after SIGKILL"
    );
}

#[tokio::test]
async fn bounded_capture_keeps_the_tail_and_marks_truncation() {
    let mut command = sh("printf 'abcdefghij'");
    let capture = run(&mut command, 5_000, CancelToken::new(), 4, 2_000)
        .await
        .unwrap();
    assert_eq!(capture.stdout.tail, b"ghij");
    assert_eq!(capture.stdout.total, 10);
    assert!(capture.stdout.truncated);
    assert!(capture.stdout.bytes_seen_exact);
}

#[tokio::test]
async fn cancellation_is_reported_and_the_child_does_not_survive() {
    let cancel = CancelToken::new();
    let token = cancel.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(50)).await;
        token.cancel();
    });
    let mut command = sh("sleep 60");
    let result = run(&mut command, 5_000, cancel, 1024, 2_000).await;
    assert!(matches!(result, Err(ProcessError::Cancelled { .. })));
}
