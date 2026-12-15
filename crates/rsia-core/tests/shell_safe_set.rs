#![allow(dead_code, unused_imports)]
//! The delete-channel safe set (spec 45.7 §3.5, AC-7, AC-13, AC-14).

mod support;

use rsia_core::tools::shell::{
    BoundedScope, Plan, PolicyPathSet, RiskLevel, SafeScope, SandboxCapabilities,
    WorkspaceBoundExecution, WriteApproval, evaluate, exempts, exempts_bounded,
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

fn posture_for(data_root: &std::path::Path, home: &std::path::Path) -> WorkspaceBoundExecution {
    WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root, home),
        workspace_generation: 1,
        authorization_id: Some("grant-276".to_owned()),
    }
}

#[test]
fn an_ordinary_file_in_a_writable_root_is_exempt_under_the_posture() {
    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(workspace.join("src")).expect("create src");
    std::fs::create_dir_all(&data_root).expect("create data_root");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::write(workspace.join("src/old.rs"), "fn old() {}").expect("create old.rs");

    let posture = posture_for(&data_root, &home);
    let target = ["src/old.rs".to_owned()];
    assert!(!exempts(
        &target,
        &SafeScope {
            cwd: &workspace,
            write_roots: std::slice::from_ref(&workspace),
            temp_roots: &[],
        }
    ));
    assert!(exempts_bounded(
        &target,
        &BoundedScope {
            scope: SafeScope {
                cwd: &workspace,
                write_roots: std::slice::from_ref(&workspace),
                temp_roots: &[],
            },
            posture: &posture,
            private_temp: None,
        }
    ));
}

#[test]
fn deleting_the_writable_root_itself_is_not_exempt() {
    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    std::fs::create_dir_all(&data_root).expect("create data_root");
    std::fs::create_dir_all(&home).expect("create home");

    let posture = posture_for(&data_root, &home);
    assert!(!exempts_bounded(
        &[workspace.display().to_string()],
        &BoundedScope {
            scope: SafeScope {
                cwd: &workspace,
                write_roots: std::slice::from_ref(&workspace),
                temp_roots: &[],
            },
            posture: &posture,
            private_temp: None,
        }
    ));
}

#[test]
fn a_protected_target_is_never_exempt_under_the_posture() {
    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(workspace.join(".git")).expect("create .git");
    std::fs::create_dir_all(&data_root).expect("create data_root");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::write(workspace.join(".git/HEAD"), "ref: refs/heads/main\n").expect("create HEAD");
    std::fs::write(workspace.join("AGENTS.md"), "# rules\n").expect("create AGENTS.md");
    std::fs::write(data_root.join("x"), "secret").expect("create data_root/x");

    let posture = posture_for(&data_root, &home);
    let scope = BoundedScope {
        scope: SafeScope {
            cwd: &workspace,
            write_roots: &[workspace.clone(), data_root.clone()],
            temp_roots: &[],
        },
        posture: &posture,
        private_temp: None,
    };
    for target in [
        vec![".git/HEAD".to_owned()],
        vec!["AGENTS.md".to_owned()],
        vec![data_root.join("x").display().to_string()],
    ] {
        assert!(!exempts_bounded(&target, &scope), "{target:?}");
    }
}

#[test]
fn the_private_temp_stays_exempt_inside_the_data_root() {
    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    let private_temp = data_root.join("tmp/exec/call-1");
    std::fs::create_dir_all(&workspace).expect("create workspace");
    std::fs::create_dir_all(&private_temp).expect("create private_temp");
    std::fs::create_dir_all(&home).expect("create home");

    let posture = posture_for(&data_root, &home);
    assert!(exempts_bounded(
        &[private_temp.join("scratch.txt").display().to_string()],
        &BoundedScope {
            scope: SafeScope {
                cwd: &workspace,
                write_roots: std::slice::from_ref(&data_root),
                temp_roots: std::slice::from_ref(&private_temp),
            },
            posture: &posture,
            private_temp: Some(&private_temp),
        }
    ));
}

#[test]
fn a_workspace_under_a_temp_root_does_not_exempt_protected_paths_under_the_posture() {
    // Mirror the `in_temp` guard: when `cwd` lives under a system temp root
    // (as every `tempfile` workspace does), `temp_roots` containing that
    // ancestor must not exempt protected files or the workspace root under
    // `cwd`.
    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(workspace.join(".git")).expect("create .git");
    std::fs::create_dir_all(&data_root).expect("create data_root");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::write(workspace.join(".git/HEAD"), "ref: refs/heads/main\n").expect("create HEAD");
    std::fs::write(workspace.join("AGENTS.md"), "# rules\n").expect("create AGENTS.md");
    std::fs::write(workspace.join("src.rs"), "fn main() {}\n").expect("create src.rs");

    let posture = posture_for(&data_root, &home);
    let temp_root = temp.path().to_path_buf();
    let scope = BoundedScope {
        scope: SafeScope {
            cwd: &workspace,
            write_roots: std::slice::from_ref(&workspace),
            temp_roots: std::slice::from_ref(&temp_root),
        },
        posture: &posture,
        private_temp: None,
    };
    for target in [
        vec![".git/HEAD".to_owned()],
        vec!["AGENTS.md".to_owned()],
        vec![workspace.display().to_string()],
    ] {
        assert!(
            !exempts_bounded(&target, &scope),
            "workspace under temp root must not exempt {target:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn globs_unresolved_paths_and_special_files_are_not_exempt() {
    use std::os::unix::net::UnixListener;

    let temp = tempfile::tempdir().expect("temp dir");
    let workspace = temp.path().join("workspace");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(workspace.join("src")).expect("create src");
    std::fs::create_dir_all(&data_root).expect("create data_root");
    std::fs::create_dir_all(&home).expect("create home");

    let posture = posture_for(&data_root, &home);
    let scope = BoundedScope {
        scope: SafeScope {
            cwd: &workspace,
            write_roots: std::slice::from_ref(&workspace),
            temp_roots: &[],
        },
        posture: &posture,
        private_temp: None,
    };

    assert!(!exempts_bounded(&["src/*.rs".to_owned()], &scope));
    assert!(!exempts_bounded(
        &["missing-dir/../../escape.rs".to_owned()],
        &scope
    ));
    assert!(!exempts_bounded(&[], &scope));

    let socket_path = workspace.join("src/test.sock");
    let _listener = UnixListener::bind(&socket_path).expect("bind unix socket");
    assert!(!exempts_bounded(&["src/test.sock".to_owned()], &scope));
}

#[test]
fn no_posture_means_no_bounded_exemption() {
    let fixture = support::shell::fixture();
    std::fs::create_dir_all(fixture.rw.join("src")).expect("create src");
    std::fs::write(fixture.rw.join("src/old.rs"), "fn old() {}").expect("create old.rs");
    let mut policy = fixture.policy.clone();
    policy.capabilities = SandboxCapabilities::enforced();
    let plan =
        evaluate(&request(&["rm", "src/old.rs"]), &policy, &fixture.rw, None).expect("evaluates");
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
}

#[test]
fn a_private_temp_delete_is_exempt_when_cwd_is_its_ancestor() {
    let temp = tempfile::tempdir().expect("temp root");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    let private_temp = data_root.join("tmp/exec/call");
    std::fs::create_dir_all(&private_temp).expect("private temp");
    std::fs::create_dir_all(&home).expect("home");
    let posture = posture_for(&data_root, &home);
    assert!(exempts_bounded(
        &[private_temp.join("ordinary.txt").display().to_string()],
        &BoundedScope {
            scope: SafeScope {
                cwd: &data_root,
                write_roots: std::slice::from_ref(&data_root),
                temp_roots: std::slice::from_ref(&private_temp),
            },
            posture: &posture,
            private_temp: Some(&private_temp),
        }
    ));
}

#[cfg(unix)]
#[test]
fn a_private_temp_socket_is_never_exempt_under_the_posture() {
    use std::os::unix::net::UnixListener;
    let temp = tempfile::tempdir().expect("temp root");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    let private_temp = data_root.join("tmp/exec/call");
    std::fs::create_dir_all(&private_temp).expect("private temp");
    std::fs::create_dir_all(&home).expect("home");
    let socket = private_temp.join("tool.sock");
    let _listener = UnixListener::bind(&socket).expect("bind socket");
    let posture = posture_for(&data_root, &home);
    assert!(!exempts_bounded(
        &[socket.display().to_string()],
        &BoundedScope {
            scope: SafeScope {
                cwd: &home,
                write_roots: std::slice::from_ref(&data_root),
                temp_roots: std::slice::from_ref(&private_temp),
            },
            posture: &posture,
            private_temp: Some(&private_temp),
        }
    ));
}

#[test]
fn a_shared_temp_root_delete_is_never_exempt_under_the_posture() {
    // `temp_roots` may carry shared system temp roots next to the private
    // temp; only the private temp exempts under the bounded posture.
    let temp = tempfile::tempdir().expect("temp root");
    let data_root = temp.path().join("data");
    let home = temp.path().join("home");
    let shared_temp = temp.path().join("shared-tmp");
    let private_temp = data_root.join("tmp/exec/call");
    std::fs::create_dir_all(&private_temp).expect("private temp");
    std::fs::create_dir_all(&shared_temp).expect("shared temp");
    std::fs::create_dir_all(&home).expect("home");
    let posture = posture_for(&data_root, &home);
    let temp_roots = [shared_temp.clone(), private_temp.clone()];
    let scope = BoundedScope {
        scope: SafeScope {
            cwd: &home,
            write_roots: std::slice::from_ref(&data_root),
            temp_roots: &temp_roots,
        },
        posture: &posture,
        private_temp: Some(&private_temp),
    };
    assert!(!exempts_bounded(
        &[shared_temp.join("victim.txt").display().to_string()],
        &scope
    ));
    assert!(exempts_bounded(
        &[private_temp.join("ordinary.txt").display().to_string()],
        &scope
    ));
}
