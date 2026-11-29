//! End-to-end tests for `xtask check-boundaries`: every fixture drives the real
//! binary so exit codes and exact output lines are pinned (spec 11 §7).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(args)
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("xtask binary runs")
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn clean_workspace_passes() {
    let o = run(&["check-boundaries"]);
    assert_eq!(o.status.code(), Some(0));
    assert_eq!(stdout(&o), "boundaries ok: 15 crates\n");
}

#[test]
fn cli_dep_core_exits_one() {
    let path = fixture("cli_dep_core.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "forbidden-dep: rsia-cli -> rsia-core\n");
}

#[test]
fn testkit_normal_dep_exits_one() {
    let path = fixture("testkit_normal_dep.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "testkit-as-normal-dep: rsia-cli\n");
}

#[test]
fn network_client_dev_dep_exits_one() {
    let path = fixture("network_client_dev_dep.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "network-client-dep: rsia-core -> reqwest\n");
}

#[test]
fn unclassified_member_exits_one() {
    let path = fixture("unclassified.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "unclassified-crate: rsia-foo\n");
}

#[test]
fn missing_member_exits_one() {
    let path = fixture("missing_crate.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(stdout(&o), "missing-crate: rsia-extension\n");
}

#[test]
fn two_violations_print_two_sorted_lines() {
    let path = fixture("two_violations.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(
        stdout(&o),
        "forbidden-dep: rsia-cli -> rsia-core\nforbidden-dep: rsia-client -> rsia-core\n"
    );
}

#[test]
fn malformed_fixture_exits_two() {
    let path = fixture("malformed.json");
    let o = run(&[
        "check-boundaries",
        "--metadata-file",
        path.to_str().unwrap(),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(
        stderr(&o).starts_with("parse error: "),
        "stderr was {:?}",
        stderr(&o)
    );
    assert!(stdout(&o).is_empty());
}

#[test]
fn bad_flag_exits_two() {
    let o = run(&["check-boundaries", "--metadata-file"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("usage:"));

    let o = run(&["check-boundaries", "--wet"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn unknown_command_exits_two() {
    let o = run(&["check-boundry"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn help_exits_zero() {
    let o = run(&["--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(stdout(&o).contains("check-boundaries"));
}

#[test]
fn cargo_metadata_failure_passes_stderr_through() {
    // A directory whose Cargo.toml cannot be parsed makes `cargo metadata` fail.
    let dir = std::env::temp_dir().join(format!("xtask-boundary-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("Cargo.toml"), "this is not toml\n").unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_xtask"))
        .args(["check-boundaries"])
        .current_dir(&dir)
        .output()
        .expect("xtask binary runs");
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("error"), "stderr was {:?}", stderr(&o));
    assert!(stdout(&o).is_empty());
}
