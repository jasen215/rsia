#![allow(dead_code, unused_imports)]
//! `status` and `doctor` never start the daemon (spec 194 AC-13).

#![cfg(unix)]

use crate::support;

use std::path::Path;
use std::process::Command;

use support::service::{fake_manager, manager_name, temp_home};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn assert_no_start(log: &Path) {
    let calls = std::fs::read_to_string(log).unwrap_or_default();
    for forbidden in ["bootstrap", "kickstart", "start"] {
        assert!(
            !calls.split_whitespace().any(|word| word == forbidden),
            "{forbidden} was called:\n{calls}"
        );
    }
}

#[test]
fn status_does_not_start_the_service() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = home.path().join("manager.log");
    fake_manager(&bin, manager_name(), &log);

    let output = Command::new(BIN)
        .args(["status", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();

    assert_eq!(output.status.code(), Some(3));
    assert_no_start(&log);
}

#[test]
fn doctor_does_not_start_the_service() {
    let home = temp_home();
    let root = tempfile::tempdir().unwrap();
    let bin = home.path().join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let log = home.path().join("manager.log");
    fake_manager(&bin, manager_name(), &log);

    let output = Command::new(BIN)
        .args(["doctor", "--root"])
        .arg(root.path())
        .env("HOME", home.path())
        .env("XDG_CONFIG_HOME", home.path().join(".config"))
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .unwrap();

    assert!(output.status.code().is_some());
    assert_no_start(&log);
}
