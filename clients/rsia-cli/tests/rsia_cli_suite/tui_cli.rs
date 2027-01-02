#![allow(dead_code, unused_imports)]
//! `rsia tui`: the interactive-terminal gate (spec 60).

use std::process::{Command, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

#[test]
fn tui_requires_an_interactive_terminal() {
    // Spawn the real binary with stdin detached so the gate is exercised even
    // when the test runner itself inherits a terminal. `--root` points at a
    // throwaway directory: the refusal must happen before any real data root
    // is read or the daemon is contacted.
    let root = tempfile::tempdir().expect("temp root");
    let output = Command::new(BIN)
        .arg("tui")
        .arg("--root")
        .arg(root.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsia");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("tui requires an interactive terminal"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn a_bare_run_requires_an_interactive_terminal() {
    let root = tempfile::tempdir().expect("temp root");
    let output = Command::new(BIN)
        .arg("--root")
        .arg(root.path())
        .stdin(Stdio::null())
        .output()
        .expect("spawn rsia");
    assert_eq!(output.status.code(), Some(2));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("tui requires an interactive terminal"),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}
