//! The delete-channel safe set (spec 45.7 §3.5, AC-7, AC-13, AC-14).

mod support;

use rsia_core::tools::shell::{
    Plan, RiskLevel, SafeScope, SandboxCapabilities, WriteApproval, evaluate, exempts,
};
use support::shell::{Fixture, request};

fn plan(argv: &[&str]) -> (Plan, Fixture) {
    let fixture = support::shell::fixture();
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::enforced();
    let plan = evaluate(&request(argv), &policy, &fixture.rw, None).expect("the command evaluates");
    (plan, fixture)
}

#[test]
fn safe_deletions_are_contained_under_enforced() {
    for argv in [
        vec!["rm", "-rf", ".rsia-tmp"],
        vec!["rm", "tmp-draft.md"],
        vec!["rm", "a.tmp"],
        vec!["rm", "b.bak"],
        vec!["rm", "c.swp"],
        vec!["rm", "note~"],
        vec!["rm", "#note#"],
        vec!["rm", "-rf", "build"],
        vec!["rm", "-rf", "node_modules"],
        vec!["rm", "-rf", "target"],
        vec!["rm", ".DS_Store"],
        vec!["find", "target", "-delete"],
        vec!["sed", "-i", "s/a/b/", "x.tmp"],
    ] {
        let (plan, _fixture) = plan(&argv);
        assert_eq!(plan.verdict.level, RiskLevel::Contained, "{argv:?}");
    }
}

#[test]
fn unsafe_deletions_stay_confirm_under_enforced() {
    for argv in [
        vec!["rm", "src/main.rs"],
        vec!["rm", "*.tmp"],
        vec!["rm", "dir?.x"],
        vec!["rm", ".env.local"],
        vec!["find", ".", "-delete"],
        vec!["rm", "-rf", "/tmp/outside-workspace"],
        vec!["rm"],
    ] {
        let (plan, _fixture) = plan(&argv);
        assert_eq!(plan.verdict.level, RiskLevel::Confirm, "{argv:?}");
    }
}

#[test]
fn a_recursive_delete_of_the_workspace_root_is_hardline_denied() {
    // 45.7 keeps the 52 hardline: an unqualified `rm -rf .` normalizes to the
    // filesystem root and is refused before any safe-set decision.
    let fixture = support::shell::fixture();
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::enforced();
    let error = evaluate(&request(&["rm", "-rf", "."]), &policy, &fixture.rw, None)
        .expect_err("the root removal is denied");
    let rsia_core::tools::shell::ShellError::Blocked { verdict } = error else {
        panic!("the root removal must be blocked")
    };
    assert_eq!(verdict.level, RiskLevel::Deny);
}

#[test]
fn one_unsafe_target_keeps_the_whole_command_confirm() {
    let (plan, _fixture) = plan(&["rm", "-rf", "build", "src"]);
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn a_workspace_under_a_temp_root_does_not_exempt_its_own_files() {
    // Every `tempfile` fixture lives under `$TMPDIR`. Without the cwd guard in
    // `in_temp`, the temp arm would exempt every relative target. (`.` is the
    // hardline root removal, covered separately.)
    let (plan, _fixture) = plan(&["rm", "-rf", "src"]);
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn a_write_approval_all_still_raises_a_safe_delete() {
    let fixture = support::shell::fixture();
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::enforced();
    policy.write_approval = WriteApproval::All;
    let plan = evaluate(
        &request(&["rm", "-rf", "build"]),
        &policy,
        &fixture.rw,
        None,
    )
    .expect("the command evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn a_proxy_safe_delete_is_contained_and_an_allow_delete_asks() {
    let fixture = support::shell::fixture();
    // The fixture workspace lives under `$TMPDIR`, so the temp-root arm is
    // deliberately inert inside `cwd`; the scratch-name arm is what exempts
    // `tmp-*` here (spec 45.7 §3.5).
    let target = fixture.rw.join("tmp-rsia-45-9.txt");
    std::fs::write(&target, "x").expect("the scratch target");

    for (caps, expected) in [
        (
            SandboxCapabilities::files_only_proxy(),
            RiskLevel::Contained,
        ),
        (SandboxCapabilities::files_only_allow(), RiskLevel::Confirm),
    ] {
        let mut policy = fixture.policy.clone();
        policy.capabilities = caps;
        let plan = evaluate(
            &request(&["rm", target.to_str().expect("utf8")]),
            &policy,
            &fixture.rw,
            None,
        )
        .expect("the delete evaluates");
        assert_eq!(plan.verdict.level, expected, "{caps:?}");
    }
}

#[test]
fn the_safe_set_is_write_root_and_temp_root_scoped() {
    let temp = tempfile::tempdir().expect("temp dir");
    let rw = temp.path().join("rw");
    std::fs::create_dir_all(&rw).expect("create rw");
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("create outside");
    let scope = SafeScope {
        cwd: &rw,
        write_roots: std::slice::from_ref(&rw),
        temp_roots: std::slice::from_ref(&outside),
    };
    assert!(exempts(&["x.tmp".to_owned()], &scope));
    assert!(!exempts(&[outside.join("y").display().to_string()], &scope));
    assert!(!exempts(
        &[".rsia-tmp".to_owned()],
        &SafeScope {
            write_roots: &[],
            ..scope
        }
    ));
}

#[test]
fn the_gitignore_hint_fails_closed_outside_a_repository() {
    let dir = tempfile::tempdir().expect("temp dir");
    assert!(!rsia_core::tools::shell::gitignored(
        dir.path(),
        &dir.path().join("x")
    ));
}

#[test]
fn an_artifact_named_ancestor_does_not_exempt_the_workspace_contents() {
    // A checkout that lives inside a build tree (`<repo>/target/tmp/ws`) must
    // not turn every delete below it into an artifact delete.
    let temp = tempfile::tempdir().expect("temp dir");
    let cwd = temp.path().join("target").join("ws");
    std::fs::create_dir_all(&cwd).expect("create the workspace");
    std::fs::create_dir_all(cwd.join("src")).expect("create src");
    let scope = SafeScope {
        cwd: &cwd,
        write_roots: std::slice::from_ref(&cwd),
        temp_roots: &[],
    };
    assert!(!exempts(&["src".to_owned()], &scope));
    assert!(exempts(&["target".to_owned()], &scope));
}
