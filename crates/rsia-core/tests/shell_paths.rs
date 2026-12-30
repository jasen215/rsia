#![allow(dead_code, unused_imports)]
//! Shell path classification tests (spec 52 rule 5).

mod support;

use std::path::Path;

use rsia_core::tools::shell::{PathChecker, resolve_candidate};
use support::shell::fixture;

#[test]
fn cwd_inside_a_root_resolves_to_the_canonical_path() {
    let fixture = fixture();
    let canonical = std::fs::canonicalize(&fixture.rw).unwrap();
    let checker = PathChecker::new(&fixture.policy);
    assert_eq!(checker.check_cwd(&fixture.rw).unwrap(), canonical);
}

#[test]
fn cwd_outside_every_root_is_denied() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let finding = checker.check_cwd(Path::new("/")).unwrap_err();
    assert_eq!(finding.rule_id, "shell.path.cwd_outside_roots");
}

#[test]
fn a_write_inside_a_read_write_root_is_allowed() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let target = fixture.rw.join("build/a.txt");
    assert_eq!(
        checker
            .check_write(target.to_str().unwrap(), &fixture.rw)
            .unwrap(),
        unwritten(&target)
    );
}

#[test]
fn a_write_inside_a_read_only_root_is_denied() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let target = fixture.ro.join("x");
    let finding = checker
        .check_write(target.to_str().unwrap(), &fixture.ro)
        .unwrap_err();
    assert_eq!(finding.rule_id, "shell.path.read_only_write");
}

#[test]
fn a_write_outside_every_root_is_left_to_the_rule_layer() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let outside = fixture.temp.path().join("outside/x");
    assert_eq!(
        checker
            .check_write(outside.to_str().unwrap(), fixture.temp.path())
            .unwrap(),
        unwritten(&outside)
    );
}

#[test]
fn a_read_inside_read_allow_is_allowed() {
    let fixture = fixture();
    let allowed = fixture.temp.path().join("allow");
    std::fs::create_dir_all(&allowed).unwrap();
    let file = allowed.join("runtime");
    std::fs::write(&file, "x").unwrap();
    let mut policy = fixture.policy;
    policy.read_allow.push(allowed);
    let checker = PathChecker::new(&policy);
    assert!(
        checker
            .check_read(file.to_str().unwrap(), &fixture.rw)
            .is_ok()
    );
}

#[test]
fn a_read_outside_every_root_is_left_to_the_rule_layer() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let outside = fixture.temp.path().join("outside/read");
    std::fs::create_dir_all(outside.parent().unwrap()).unwrap();
    std::fs::write(&outside, "x").unwrap();
    assert_eq!(
        checker
            .check_read(outside.to_str().unwrap(), fixture.temp.path())
            .unwrap(),
        std::fs::canonicalize(&outside).unwrap()
    );
}

#[test]
fn safe_sinks_are_recognized_and_devices_are_not() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    assert!(checker.is_safe_sink(Path::new("/dev/null")));
    assert!(!checker.is_safe_sink(Path::new("/dev/sda")));
}

#[test]
fn a_device_write_is_denied() {
    let fixture = fixture();
    let checker = PathChecker::new(&fixture.policy);
    let finding = checker.check_write("/dev/sda", &fixture.rw).unwrap_err();
    assert_eq!(finding.rule_id, "shell.path.device_write");
}

#[test]
fn a_missing_target_resolves_through_its_nearest_existing_ancestor() {
    let fixture = fixture();
    let expected = fixture.rw.join("a/b/c.txt");
    assert_eq!(
        resolve_candidate(&fixture.rw, "a/b/c.txt").unwrap(),
        unwritten(&expected)
    );
}

#[test]
fn dot_dot_is_normalized_and_a_write_outside_the_roots_is_left_to_the_rule_layer() {
    let fixture = fixture();
    let outside = fixture.temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let checker = PathChecker::new(&fixture.policy);
    assert_eq!(
        checker.check_write("../outside/x", &fixture.rw).unwrap(),
        unwritten(&outside.join("x"))
    );
    assert_eq!(
        resolve_candidate(&fixture.rw, "~/x").unwrap(),
        unwritten(&fixture.rw.join("~/x"))
    );
}

#[test]
fn a_nul_target_is_unresolvable() {
    let fixture = fixture();
    assert!(resolve_candidate(&fixture.rw, "a\0b").is_none());
}

#[test]
#[cfg(unix)]
fn dot_dot_after_a_symlink_resolves_from_the_link_target() {
    let fixture = fixture();
    let outside = fixture.temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    std::os::unix::fs::symlink(&outside, fixture.rw.join("link")).unwrap();
    let checker = PathChecker::new(&fixture.policy);
    assert_eq!(
        checker.check_write("link/../evil", &fixture.rw).unwrap(),
        unwritten(&fixture.temp.path().join("evil"))
    );
}

#[test]
#[cfg(unix)]
fn a_broken_symlink_write_is_unresolvable() {
    let fixture = fixture();
    let link = fixture.rw.join("broken");
    std::os::unix::fs::symlink(fixture.rw.join("missing"), &link).unwrap();
    let checker = PathChecker::new(&fixture.policy);
    let finding = checker
        .check_write(link.to_str().unwrap(), &fixture.rw)
        .unwrap_err();
    assert_eq!(finding.rule_id, "shell.path.unresolvable_write");
}

#[test]
#[cfg(unix)]
fn a_file_symlink_resolves_to_its_target_inside_the_root() {
    let fixture = fixture();
    let target = fixture.rw.join("target.txt");
    std::fs::write(&target, "x").unwrap();
    let link = fixture.rw.join("link.txt");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    let checker = PathChecker::new(&fixture.policy);
    assert_eq!(
        checker
            .check_write(link.to_str().unwrap(), &fixture.rw)
            .unwrap(),
        std::fs::canonicalize(&target).unwrap()
    );
}

fn unwritten(path: &Path) -> std::path::PathBuf {
    // The nearest existing ancestor is canonical; append the missing suffix.
    let mut ancestor = path;
    while !ancestor.exists() {
        ancestor = ancestor.parent().expect("existing ancestor");
    }
    let canonical = std::fs::canonicalize(ancestor).unwrap();
    let suffix = path.strip_prefix(ancestor).unwrap();
    canonical.join(suffix)
}

#[test]
fn a_plan_keeps_the_first_unwrapped_segment() {
    let fixture = fixture();
    // `grep PATTERN FILE`: the pattern is not a path, so the plan publishes
    // exactly the workspace file operand.
    let plan = rsia_core::tools::shell::evaluate(
        &rsia_core::tools::shell::ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: Some(vec!["grep".into(), "x".into(), "y".into()]),
            command: None,
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &fixture.policy,
        &fixture.rw,
        None,
    )
    .unwrap();
    assert_eq!(
        plan.unwrapped
            .as_ref()
            .map(|unwrapped| unwrapped.program.as_str()),
        Some("grep")
    );
    assert_eq!(plan.paths.len(), 1);
    assert_eq!(
        plan.paths[0].value,
        std::fs::canonicalize(&fixture.rw)
            .unwrap()
            .join("y")
            .to_string_lossy()
    );
}

#[test]
fn a_safe_sink_redirect_publishes_no_path() {
    let fixture = fixture();
    let policy = fixture.policy.clone();
    let plan = rsia_core::tools::shell::evaluate(
        &rsia_core::tools::shell::ShellRequest {
            yield_ms: None,
            persist: None,
            pty: None,
            argv: None,
            command: Some("echo x > /dev/null".into()),
            cwd: None,
            timeout_ms: None,
            escalate: None,
            wait_for_previous: false,
        },
        &policy,
        &fixture.rw,
        None,
    )
    .unwrap();
    assert!(
        plan.paths.is_empty(),
        "a safe sink is never a boundary target: {:?}",
        plan.paths
    );
}
