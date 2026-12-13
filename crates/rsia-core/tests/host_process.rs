//! Host process lifecycle: group termination, draining, fd hygiene, and the
//! pid + start-time identity that makes orphan recovery safe.

#![allow(unsafe_code)] // The fd-hygiene test owns raw pipe descriptors.

#[cfg(unix)]
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::time::Duration;

use rsia_core::process::exec::{self, ProcessRunOptions};
use rsia_core::process::identity::{IdentityRegistry, ProcessIdentity, ReapOutcome};
use rsia_core::process::lifecycle;
use rsia_extension::CancelToken;

fn command(script: &str) -> tokio::process::Command {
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
async fn a_command_that_spawns_a_grandchild_is_terminated_as_a_group() {
    let mut command = command("sleep 30 & echo $!; wait");
    let capture = exec::run_with_options(
        &mut command,
        ProcessRunOptions::new(300, 64 * 1024, 500),
        CancelToken::new(),
    )
    .await
    .expect("the shell is observable");
    assert!(capture.timed_out, "the deadline must fire");
    assert_eq!(capture.status, 124);
    assert!(capture.drain_complete);
    let pid: i32 = String::from_utf8_lossy(&capture.stdout.tail)
        .trim()
        .parse()
        .expect("the shell printed the grandchild pid");
    let pid = rustix::process::Pid::from_raw(pid).expect("a positive pid");
    assert!(
        rustix::process::test_kill_process(pid).is_err(),
        "the grandchild must not survive the group termination"
    );
}

#[tokio::test]
async fn a_drained_stream_keeps_bytes_written_before_exit() {
    let mut command = command("printf 'hello\\nworld\\n'");
    let capture = exec::run_with_options(
        &mut command,
        ProcessRunOptions::new(5_000, 1024, 500),
        CancelToken::new(),
    )
    .await
    .expect("the command is observable");
    assert_eq!(capture.status, 0);
    assert!(capture.drain_complete);
    assert_eq!(
        String::from_utf8_lossy(&capture.stdout.tail),
        "hello\nworld\n"
    );
    assert!(capture.identity.is_none());
}

#[tokio::test]
async fn a_process_with_a_registry_records_and_removes_its_identity() {
    let root = tempfile::tempdir().expect("a temp dir");
    let registry = std::sync::Arc::new(IdentityRegistry::new(
        root.path().join("run/host_processes.json"),
    ));
    let mut command = command("sleep 0.05");
    let options = ProcessRunOptions {
        identity_registry: Some(std::sync::Arc::clone(&registry)),
        ..ProcessRunOptions::new(5_000, 1024, 500)
    };
    let capture = exec::run_with_options(&mut command, options, CancelToken::new())
        .await
        .expect("the command is observable");
    assert_eq!(capture.status, 0);
    assert!(
        capture.identity.is_some(),
        "the registry captured an identity"
    );
    assert!(
        registry
            .live()
            .expect("the registry is readable")
            .is_empty(),
        "the finished process was removed"
    );
}

#[cfg(unix)]
#[tokio::test]
async fn a_child_does_not_inherit_an_inheritable_fd() {
    use std::os::unix::io::{AsRawFd, FromRawFd};

    let mut fds = [0_i32; 2];
    // SAFETY: pipe writes two owned fds into the array.
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    // Move the write end to a high fd so `ls` cannot reuse the number.
    // SAFETY: dup2 duplicates an open fd onto a chosen descriptor.
    assert_eq!(unsafe { libc::dup2(fds[1], 200) }, 200);
    // SAFETY: the duplicated descriptor is a fresh owned fd.
    let keep = unsafe { std::fs::File::from_raw_fd(200) };
    // SAFETY: fcntl reads and clears the close-on-exec flag on that fd.
    let flags = unsafe { libc::fcntl(200, libc::F_GETFD) };
    unsafe { libc::fcntl(200, libc::F_SETFD, flags & !libc::FD_CLOEXEC) };
    let inherited = keep.as_raw_fd();

    let mut command = command("ls /proc/self/fd 2>/dev/null || ls /dev/fd");
    let capture = exec::run_with_options(
        &mut command,
        ProcessRunOptions::new(5_000, 64 * 1024, 500),
        CancelToken::new(),
    )
    .await
    .expect("the listing is observable");
    drop(keep);
    let listing = String::from_utf8_lossy(&capture.stdout.tail);
    assert!(
        !listing
            .lines()
            .any(|line| line.trim() == inherited.to_string()),
        "the child saw inherited fd {inherited}: {listing}"
    );
}

#[cfg(unix)]
#[test]
fn a_reused_pid_is_not_killed() {
    let root = tempfile::tempdir().expect("a temp dir");
    let registry = IdentityRegistry::new(root.path().join("run/host_processes.json"));
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 5")
        .spawn()
        .expect("a short-lived child");
    let identity = ProcessIdentity {
        pid: child.id(),
        start_time: "not-the-real-start-time".to_owned(),
    };
    registry.record(&identity).expect("the record is writable");
    assert_eq!(registry.reap(&identity), ReapOutcome::IdentityChanged);
    assert!(
        child.try_wait().expect("the child is observable").is_none(),
        "a mismatched identity must not signal the process"
    );
    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn an_unreadable_identity_registry_is_reported_not_ignored() {
    let root = tempfile::tempdir().expect("a temp dir");
    let path = root.path().join("run/host_processes.json");
    std::fs::create_dir_all(path.parent().expect("a parent")).expect("the parent is writable");
    std::fs::write(&path, b"not json").expect("the corrupt file is writable");
    let registry = IdentityRegistry::new(path);
    let error = registry.live().expect_err("corruption must be reported");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
}

#[cfg(unix)]
#[test]
fn a_spawned_child_is_the_group_leader() {
    let mut child = std::process::Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 0.1")
        .process_group(0)
        .spawn()
        .expect("a child");
    let pid = child.id();
    assert!(lifecycle::group_registered(pid));
    let _ = child.wait();
}

#[test]
fn the_current_process_has_a_capturable_identity() {
    let identity = ProcessIdentity::capture(std::process::id());
    if cfg!(any(target_os = "linux", target_os = "macos")) {
        let identity = identity.expect("the platform exposes a start time");
        assert!(identity.matches());
        assert!(!identity.start_time.is_empty());
    } else {
        assert!(identity.is_none());
    }
    let _ = Duration::from_secs(1);
}
