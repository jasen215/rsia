//! Static assertions on the CI workflow's job and step structure (feature 334).
//!
//! The workflow is sliced by indentation and matched as text: the assertions
//! cover job presence, step order, step conditions and cache inputs, none of
//! which needs a YAML parser. `check` is pure so tests can feed edited copies
//! of the real file without touching it.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: cargo xtask check-workflow [--workflow <path>]";

/// Cache inputs the workflow must not pass: the default `target/` path of the
/// build is what `rust-cache` caches, and a directory input would bring back
/// the mismatch between the cached and the built directory. `cache-all-crates`
/// stays forbidden: keeping ~/.cargo/registry/src intact did not shrink the
/// rebuild set (spec 334 §8).
const FORBIDDEN_CACHE_INPUTS: &[&str] = &[
    "cache-directories",
    "cache-all-crates",
    "cache-workspace-crates",
];

/// One top-level job, its body and the steps inside it.
struct Job {
    name: String,
    body: String,
    steps: Vec<String>,
}

/// `check-workflow [--workflow <path>]`.
pub fn run(args: &[String]) -> ExitCode {
    let path = match args {
        [] => {
            let Some(root) = Path::new(env!("CARGO_MANIFEST_DIR")).parent() else {
                eprintln!("workflow: cannot locate the workspace root");
                return ExitCode::from(1);
            };
            root.join(".github/workflows/ci.yml")
        }
        [flag, path] if flag == "--workflow" => PathBuf::from(path),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) => {
            eprintln!("workflow: cannot read {}: {error}", path.display());
            return ExitCode::from(2);
        }
    };
    let violations = check(&text);
    if violations.is_empty() {
        println!("workflow ok");
        ExitCode::SUCCESS
    } else {
        for violation in &violations {
            eprintln!("workflow: {violation}");
        }
        ExitCode::from(1)
    }
}

/// Every violation of the workflow structure, in declaration order.
pub fn check(workflow: &str) -> Vec<String> {
    let jobs = split_jobs(workflow);
    let mut violations = Vec::new();
    check_no_selection_job(&jobs, &mut violations);
    check_test_job(&jobs, &mut violations);
    check_cache_inputs(workflow, &mut violations);
    check_cache_save_guard(&jobs, &mut violations);
    check_gate(&jobs, &mut violations);
    violations
}

fn check_no_selection_job(jobs: &[Job], violations: &mut Vec<String>) {
    // The selection gate runs inside the test job; a second job would compile
    // the same test binaries again.
    if jobs.iter().any(|job| job.name == "selection") {
        violations.push("the workflow must not define a selection job".to_owned());
    }
}

fn check_test_job(jobs: &[Job], violations: &mut Vec<String>) {
    let Some(job) = jobs.iter().find(|job| job.name == "test") else {
        violations.push("the workflow must define a test job".to_owned());
        return;
    };

    let test_step = step_index(&job.steps, "run", "just test");
    let selection_step = step_index(&job.steps, "run", "just test-selection");
    let net_step = step_index(&job.steps, "name", "net-negative");
    let ordered = matches!(
        (test_step, selection_step, net_step),
        (Some(test), Some(selection), Some(net)) if test < selection && selection < net
    );
    if !ordered {
        violations.push(
            "the test job must run just test, then just test-selection, then net-negative"
                .to_owned(),
        );
    }

    if let Some(index) = selection_step {
        let guard = field(&job.steps[index], "if").unwrap_or("");
        if !guard.contains("!cancelled()") || !guard.contains("runner.os == 'Linux'") {
            violations.push(
                "just test-selection must carry if: ${{ !cancelled() && runner.os == 'Linux' }}"
                    .to_owned(),
            );
        }
    }

    if let Some(index) = net_step
        && field(&job.steps[index], "if") != Some("${{ !cancelled() }}")
    {
        violations.push("net-negative must carry if: ${{ !cancelled() }}".to_owned());
    }

    for (needle, message) in [
        ("/mnt/target", "the test job must not mount /mnt/target"),
        (
            "CARGO_TARGET_DIR",
            "the test job must not set CARGO_TARGET_DIR",
        ),
        (
            "build test artifacts on the large volume",
            "the test job must not move its build to a large volume",
        ),
    ] {
        if job.body.contains(needle) {
            violations.push(message.to_owned());
        }
    }
}

fn check_cache_inputs(workflow: &str, violations: &mut Vec<String>) {
    for input in FORBIDDEN_CACHE_INPUTS {
        if workflow.contains(input) {
            violations.push(format!("the workflow must not pass {input} to rust-cache"));
        }
    }
}

fn check_cache_save_guard(jobs: &[Job], violations: &mut Vec<String>) {
    let cache_step = jobs.iter().find(|job| job.name == "test").and_then(|job| {
        job.steps
            .iter()
            .find(|step| step.contains("Swatinem/rust-cache@v2"))
    });
    let saves_from_main = cache_step
        .and_then(|step| field(step, "save-if"))
        .is_some_and(|value| {
            value.contains("github.event_name == 'push'")
                && value.contains("github.ref == 'refs/heads/main'")
        });
    if !saves_from_main {
        violations.push("the test job's rust-cache must save only on pushes to main".to_owned());
    }
}

fn check_gate(jobs: &[Job], violations: &mut Vec<String>) {
    let Some(job) = jobs.iter().find(|job| job.name == "gate") else {
        violations.push("the workflow must define a gate job".to_owned());
        return;
    };

    let needs = field(&job.body, "needs").unwrap_or("");
    for required in ["changes", "static", "lint", "test", "msrv", "windows-build"] {
        if !needs.contains(required) {
            violations.push(format!("the gate must need the {required} job"));
        }
    }
    if needs.contains("selection") {
        violations.push("the gate must not need the selection job".to_owned());
    }
    if job.body.contains("SELECTION") {
        violations.push("the gate must not read a SELECTION result".to_owned());
    }
    let for_entry = job
        .body
        .lines()
        .find(|line| line.trim_start().starts_with("for entry in"));
    if let Some(line) = for_entry
        && line.contains("selection:")
    {
        violations.push("the gate must not check a selection entry".to_owned());
    }
    if !job.body.contains("\"${CHANGES}\" != \"success\"") {
        violations.push("the gate must require a successful changes job".to_owned());
    }
}

/// A top-level job key is a two-space-indented `name:` line. Comments, top-level
/// workflow keys and deeper keys (`timeout-minutes`, `os`, ...) do not qualify.
fn job_header(line: &str) -> Option<&str> {
    let rest = line.strip_prefix("  ")?;
    if rest.starts_with(' ') || rest.starts_with('#') {
        return None;
    }
    let name = rest.strip_suffix(':')?;
    if name.is_empty() || name.contains(' ') {
        return None;
    }
    Some(name)
}

fn split_jobs(workflow: &str) -> Vec<Job> {
    let mut jobs: Vec<Job> = Vec::new();
    let mut in_jobs = false;
    for line in workflow.lines() {
        // Top-level keys like `on:` carry two-space-indented children of their
        // own (`  push:`, `  pull_request:`); only the `jobs:` section defines
        // jobs, so nothing before it qualifies.
        if line == "jobs:" {
            in_jobs = true;
            continue;
        }
        if !in_jobs {
            continue;
        }
        match job_header(line) {
            Some(name) => jobs.push(Job {
                name: name.to_owned(),
                body: String::new(),
                steps: Vec::new(),
            }),
            None => {
                if let Some(job) = jobs.last_mut() {
                    job.body.push_str(line);
                    job.body.push('\n');
                }
            }
        }
    }
    for job in &mut jobs {
        job.steps = split_steps(&job.body);
    }
    jobs
}

/// Steps are the `      - ` items of a job body; deeper lines belong to the
/// step that opened them, so a multi-line `run: |` block stays one step.
fn split_steps(body: &str) -> Vec<String> {
    let mut steps: Vec<String> = Vec::new();
    for line in body.lines() {
        if line.starts_with("      - ") {
            steps.push(String::new());
        }
        if let Some(step) = steps.last_mut() {
            step.push_str(line);
            step.push('\n');
        }
    }
    steps
}

/// The value of `name:` in a step or job block, trimmed. A leading `- ` is
/// stripped so the first line of a step item reads the same as the rest.
fn field<'a>(block: &'a str, name: &str) -> Option<&'a str> {
    block.lines().find_map(|line| {
        let line = line.trim_start();
        let line = line.strip_prefix("- ").unwrap_or(line);
        let rest = line.strip_prefix(name)?.strip_prefix(':')?;
        Some(rest.trim())
    })
}

fn step_index(steps: &[String], name: &str, value: &str) -> Option<usize> {
    steps
        .iter()
        .position(|step| field(step, name) == Some(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jobs_are_sliced_by_two_space_headers() {
        let workflow = "name: ci\non:\n  push:\n    branches: [main]\n  pull_request:\njobs:\n  alpha:\n    runs-on: ubuntu-latest\n    steps:\n      - run: just test\n  beta:\n    needs: alpha\n";
        let jobs = split_jobs(workflow);
        let names: Vec<&str> = jobs.iter().map(|job| job.name.as_str()).collect();
        assert_eq!(names, ["alpha", "beta"]);
        assert_eq!(jobs[0].steps.len(), 1);
        assert_eq!(field(&jobs[0].steps[0], "run"), Some("just test"));
    }

    #[test]
    fn a_multiline_run_block_stays_one_step() {
        let workflow = "jobs:\n  alpha:\n    steps:\n      - name: install\n        run: |\n          sudo apt-get update\n          - not a step\n      - run: just test\n";
        let jobs = split_jobs(workflow);
        assert_eq!(jobs[0].steps.len(), 2);
        assert!(jobs[0].steps[0].contains("- not a step"));
        assert_eq!(field(&jobs[0].steps[1], "run"), Some("just test"));
    }
}
