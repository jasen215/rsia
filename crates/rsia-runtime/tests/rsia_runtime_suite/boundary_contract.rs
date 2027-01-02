//! AC-4, AC-5, AC-8, and AC-11 as executable checks.

use std::fs;
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("the workspace root resolves")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("the source directory is readable") {
        let path = entry.expect("the directory entry is readable").path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            out.push(path);
        }
    }
}

/// Lines before the first `#[cfg(test)]` module.
fn production_lines(path: &Path) -> usize {
    let text = fs::read_to_string(path).expect("the source file is readable");
    text.lines()
        .take_while(|line| !line.contains("#[cfg(test)]"))
        .count()
}

#[test]
fn runtime_source_names_no_host_type() {
    let root = repo_root().join("crates/rsia-runtime/src");
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    let forbidden = [
        "rsia_daemon",
        "rsia_storage",
        "rsia_provider",
        "Sqlite",
        "UnixListener",
        "SessionEventWriter",
        "CompactionService",
        "KernelDeps",
        "ApprovalHub",
    ];
    for file in files {
        let text = fs::read_to_string(&file).expect("the source file is readable");
        for needle in forbidden {
            assert!(
                !text.contains(needle),
                "{} contains forbidden host type {needle}",
                file.display()
            );
        }
    }
}

#[test]
fn production_line_budgets_hold() {
    let root = repo_root();
    let runtime = root.join("crates/rsia-runtime/src");
    let mut files = Vec::new();
    rust_files(&runtime, &mut files);
    let total: usize = files.iter().map(|file| production_lines(file)).sum();
    // p32.1 adds the per-completion calibration write; p35.1 adds the
    // waterline handoff and the committed-prefix observation; p35.2 adds the
    // per-turn goal derivation, pin handoff, todo refresh, and dynamic snapshot
    // decision; p60.20 adds the frozen per-turn reasoning effort; p70 adds the
    // attachment history expansion before the budget build; p144 adds the
    // goal-round refresh at turn start, between tool rounds, and after each
    // compaction reload; p145 adds the two queued-input injection boundaries
    // and the shared round advance they use; 70.2 adds the image data-url
    // freeze the wire mapping shares with the prefix tracker; 38.1 adds the
    // continuation state machine, the non-persisted prompt injection, and the
    // `turn.end` diagnostic. All of it is turn-loop state, so the cap carries
    // the combined growth (measured 3855 before 38.1, 4210 with it); p58 adds
    // the `turn.end.abort_cause` projection at the single close site (measured
    // 4266); p173 turns the interrupted-turn reasoning block into a struct
    // literal carrying `signature` (measured 4272); p205 adds the task-local
    // log scope and the `run_turn` wrapper (measured 4330); p220 adds the
    // per-call retry summary recorder, renderer, and writer (measured 4472).
    // p59.1 adds lifetime Session enforcement at the existing checkpoints
    // and consolidates completion accounting (measured 4540).
    assert!(total <= 4_540, "runtime production lines = {total}");

    let run = production_lines(&root.join("services/rsia-daemon/src/turn/run.rs"));
    assert!(run <= 400, "turn/run.rs = {run}");
    let tooling = production_lines(&root.join("services/rsia-daemon/src/turn/tooling.rs"));
    assert!(tooling <= 900, "turn/tooling.rs = {tooling}");
}

#[test]
fn run_rs_has_no_tool_or_sandbox_construction() {
    let run = repo_root().join("services/rsia-daemon/src/turn/run.rs");
    let text = fs::read_to_string(run).expect("run.rs is readable");
    for needle in [
        "fs::",
        "shell::",
        "SandboxService",
        "ApprovalBroker",
        "ApprovalHub",
    ] {
        assert!(!text.contains(needle), "run.rs contains {needle}");
    }
}

#[test]
fn runtime_introduces_no_graph() {
    let root = repo_root();
    let mut files = Vec::new();
    rust_files(&root.join("crates/rsia-runtime/src"), &mut files);
    for file in files {
        let text = fs::read_to_string(&file).expect("the source file is readable");
        for needle in [
            "struct Node",
            "enum Node",
            "struct Edge",
            "enum Edge",
            "struct Checkpoint",
            "enum Checkpoint",
        ] {
            assert!(
                !text.contains(needle),
                "{} introduces {needle}",
                file.display()
            );
        }
    }
    let manifest = fs::read_to_string(root.join("crates/rsia-runtime/Cargo.toml"))
        .expect("the runtime manifest is readable");
    assert!(
        !manifest.contains("graph"),
        "runtime depends on a graph crate"
    );
}
