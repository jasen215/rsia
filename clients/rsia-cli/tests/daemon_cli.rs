//! `rsia daemon run|start|stop` (spec 42).

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn temp_home() -> tempfile::TempDir {
    let home = tempfile::tempdir().unwrap();
    std::fs::create_dir_all(home.path().join(".config")).unwrap();
    home
}

#[test]
fn daemon_run_execs_the_daemon_in_the_foreground() {
    let dir = tempfile::tempdir().unwrap();
    let script = dir.path().join("fake-daemon");
    let args_log = dir.path().join("argv");
    std::fs::write(
        &script,
        "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$FAKE_ARGS\"\n",
    )
    .unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();

    let output = Command::new(BIN)
        .args(["daemon", "run", "--foreground", "--root", "/tmp/rsia-root"])
        .env("RSIA_DAEMON_BIN", &script)
        .env("FAKE_ARGS", &args_log)
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(
        std::fs::read_to_string(&args_log).unwrap(),
        "--root\n/tmp/rsia-root\n--foreground\n"
    );
}

#[test]
fn daemon_run_without_foreground_is_a_usage_error() {
    let output = Command::new(BIN).args(["daemon", "run"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("usage: rsia daemon run --foreground")
    );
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
