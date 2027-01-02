#![allow(dead_code, unused_imports)]
#![cfg(unix)]

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_rsia");

fn run(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(["__sandbox-ssh"])
        .args(args)
        .output()
        .expect("spawn rsia")
}

fn run_without_home(args: &[&str]) -> Output {
    Command::new(BIN)
        .args(["__sandbox-ssh"])
        .args(args)
        .env_remove("HOME")
        .output()
        .expect("spawn rsia")
}

#[test]
fn a_rejected_option_exits_125_with_the_fixed_prefix() {
    let output = run(&["-L", "8080:127.0.0.1:22", "host"]);
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.starts_with("rsia-ssh:"), "{stderr}");
    assert!(stderr.contains("rejected option=-L"), "{stderr}");
}

#[test]
fn an_empty_destination_exits_125() {
    for args in [&[][..], &["-4"][..]] {
        let output = run(args);
        assert_eq!(output.status.code(), Some(125), "{args:?}");
        assert!(output.stdout.is_empty(), "{args:?}");
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.starts_with("rsia-ssh:"), "{args:?} {stderr}");
    }
}

#[test]
fn a_missing_home_exits_125() {
    let output = run_without_home(&["host"]);
    assert_eq!(output.status.code(), Some(125), "{output:?}");
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("rsia-ssh: home"), "{stderr}");
}

#[test]
fn the_helper_is_hidden_from_help() {
    let output = Command::new(BIN)
        .arg("--help")
        .output()
        .expect("spawn rsia");
    let text = String::from_utf8_lossy(&output.stdout);
    assert!(!text.contains("__sandbox-ssh"), "{text}");
}
