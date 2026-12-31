//! End-to-end tests for `xtask check-workflow`: the real binary runs against
//! the real workflow and against edited copies, so exit codes and the exact
//! violation lines are pinned (feature 334).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn workflow_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("xtask lives under the workspace root")
        .join(".github/workflows/ci.yml")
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

/// Runs `check-workflow` against a copy of the real workflow with `from`
/// replaced by `to`, asserting the copy actually changed.
fn run_edited(from: &str, to: &str) -> Output {
    let text = fs::read_to_string(workflow_path()).expect("workflow is readable");
    assert!(text.contains(from), "fixture text not found: {from}");
    let edited = text.replacen(from, to, 1);
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("ci.yml");
    fs::write(&path, edited).expect("edited workflow is writable");
    run(&["check-workflow", "--workflow", path.to_str().unwrap()])
}

#[test]
fn real_workflow_passes() {
    let o = run(&["check-workflow"]);
    assert_eq!(o.status.code(), Some(0), "stderr: {}", stderr(&o));
    assert_eq!(stdout(&o), "workflow ok\n");
}

#[test]
fn a_missing_net_negative_guard_fails() {
    let o = run_edited(
        "if: ${{ !cancelled() }}\n        run: just net-negative",
        "run: just net-negative",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("net-negative must carry if: ${{ !cancelled() }}"));
}

#[test]
fn a_selection_job_comes_back_fails() {
    let o = run_edited(
        "  lint:\n",
        "  selection:\n    runs-on: ubuntu-latest\n    steps:\n      - run: just test-selection\n\n  lint:\n",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("the workflow must not define a selection job"));
}

#[test]
fn the_selection_step_must_follow_just_test_fails() {
    let text = fs::read_to_string(workflow_path()).expect("workflow is readable");
    let step = "      - run: just test-selection\n        if: ${{ !cancelled() && runner.os == 'Linux' }}\n";
    let moved = text.replacen(step, "", 1).replacen(
        "      - run: just test\n",
        &format!("{step}      - run: just test\n"),
        1,
    );
    assert_ne!(
        moved, text,
        "the selection step was not found in the workflow"
    );
    let dir = tempfile::tempdir().expect("temp dir");
    let path = dir.path().join("ci.yml");
    fs::write(&path, moved).expect("edited workflow is writable");
    let o = run(&["check-workflow", "--workflow", path.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        stderr(&o).contains(
            "the test job must run just test, then just test-selection, then net-negative"
        )
    );
}

#[test]
fn the_selection_step_must_be_linux_only_fails() {
    let o = run_edited(
        "if: ${{ !cancelled() && runner.os == 'Linux' }}",
        "if: ${{ !cancelled() }}",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains(
        "just test-selection must carry if: ${{ !cancelled() && runner.os == 'Linux' }}"
    ));
}

#[test]
fn the_gate_must_not_need_selection_fails() {
    let o = run_edited(
        "needs: [changes, static, lint, test, msrv, windows-build]",
        "needs: [changes, static, selection, lint, test, msrv, windows-build]",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("the gate must not need the selection job"));
}

#[test]
fn a_mounted_target_fails() {
    let o = run_edited(
        "      - run: just fetch\n",
        "      - name: build test artifacts on the large volume (linux)\n        if: runner.os == 'Linux'\n        run: echo \"CARGO_TARGET_DIR=/mnt/target\" >> \"$GITHUB_ENV\"\n      - run: just fetch\n",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("the test job must not mount /mnt/target"));
    assert!(stderr(&o).contains("the test job must not set CARGO_TARGET_DIR"));
}

#[test]
fn a_cache_directory_input_fails() {
    let o = run_edited(
        "      - uses: Swatinem/rust-cache@v2\n      - name: install linux system dependencies\n        if: runner.os == 'Linux'",
        "      - uses: Swatinem/rust-cache@v2\n        with:\n          cache-directories: /mnt/target\n      - name: install linux system dependencies\n        if: runner.os == 'Linux'",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("the workflow must not pass cache-directories to rust-cache"));
}

#[test]
fn a_cache_saved_from_pull_requests_fails() {
    let o = run_edited(
        "save-if: ${{ github.event_name == 'push' && github.ref == 'refs/heads/main' }}",
        "save-if: ${{ github.event_name == 'push' }}",
    );
    assert_eq!(o.status.code(), Some(1));
    assert!(stderr(&o).contains("the test job's rust-cache must save only on pushes to main"));
}

#[test]
fn bad_flag_exits_two() {
    let o = run(&["check-workflow", "--nope"]);
    assert_eq!(o.status.code(), Some(2));
}

#[test]
fn an_unreadable_workflow_exits_two() {
    let o = run(&["check-workflow", "--workflow", "/nonexistent/ci.yml"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("cannot read"));
}
