//! Frozen protected-write policy tests (spec 278 Task 1).
//!
//! Pure policy tests: no bubblewrap or OS mount namespace required.

use std::path::{Path, PathBuf};

use rsia_core::sandbox::protected_fs::policy::{
    MAX_PROTECTED_ENTRIES, PlanError, freeze, writable_symlink_component,
};
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::tools::shell::{
    PROJECT_PROTECTED_DIRS, PROJECT_PROTECTED_FILES, PolicyPathSet, WorkspaceBoundExecution,
};
use rsia_extension::{ApprovedPath, ProtectedKind};
use rsia_protocol::{RootMode, SandboxMode, ToolCallId};
use tempfile::TempDir;

fn mkdir_canonical(path: &Path) -> PathBuf {
    std::fs::create_dir_all(path).expect("create_dir_all");
    std::fs::canonicalize(path).expect("canonicalize")
}

fn make_posture(data_root: &Path, home: &Path, generation: u64) -> WorkspaceBoundExecution {
    WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root, home),
        workspace_generation: generation,
        authorization_id: None,
    }
}

fn make_writable(roots: &[PathBuf]) -> EffectiveWritableRoots {
    let workspace = roots
        .iter()
        .map(|path| rsia_core::domain::WorkspaceRoot {
            path: path.clone(),
            mode: RootMode::Rw,
            primary: false,
        })
        .collect::<Vec<_>>();
    EffectiveWritableRoots::resolve(&workspace, SandboxMode::WorkspaceWrite, &[], &[], None)
}

fn entry_for<'a>(
    plan: &'a rsia_extension::ProtectedWritePlan,
    path: &Path,
) -> Option<&'a rsia_extension::ProtectedEntry> {
    let path_str = path.to_string_lossy();
    plan.entries.iter().find(|entry| entry.path == path_str)
}

#[test]
fn the_frozen_view_covers_git_rsia_top_files_data_and_home() {
    let temp = TempDir::new().expect("temp");
    let ws = mkdir_canonical(&temp.path().join("workspace"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh");

    let posture = make_posture(&data, &home, 7);
    let writable = make_writable(std::slice::from_ref(&ws));
    let call_id = ToolCallId::new();
    let plan = freeze(&posture, &writable, &call_id, &[]).expect("freeze");

    assert_eq!(plan.workspace_generation, 7);
    assert_eq!(plan.roots_fingerprint, writable.fingerprint);
    assert_eq!(
        plan.protected_fingerprint,
        posture.protected.protected_fingerprint()
    );
    assert_eq!(plan.call_id, call_id.to_string());
    assert!(plan.approved.is_empty());

    assert_eq!(
        entry_for(&plan, &ws.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &ws.join(".rsia")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    for file in PROJECT_PROTECTED_FILES {
        assert_eq!(
            entry_for(&plan, &ws.join(file)).map(|e| e.kind),
            Some(ProtectedKind::File),
            "{file} should be a protected File entry"
        );
    }
    assert_eq!(
        entry_for(&plan, &data).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &home.join(".ssh")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    // Missing HOME policy path (.netrc) is still enumerated as a Dir entry (AC-4).
    assert_eq!(
        entry_for(&plan, &home.join(".netrc")).map(|e| e.kind),
        Some(ProtectedKind::Dir)
    );
}

#[test]
fn existing_targets_canonicalize_and_missing_targets_keep_the_resolved_tail() {
    let temp = TempDir::new().expect("temp");
    let real_ws = mkdir_canonical(&temp.path().join("real_ws"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));

    let link_ws = temp.path().join("link_ws");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&real_ws, &link_ws).expect("symlink");

    // Missing directory beneath a symlinked parent: parent resolves to real_ws,
    // tail `missing_ws` is preserved.
    let missing_under_link = link_ws.join("missing_ws");
    let expected_canonical = real_ws.join("missing_ws");
    let expected_existing = real_ws;

    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(&[missing_under_link, expected_existing.clone()]);
    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");

    // Existing target resolved to canonical path.
    assert_eq!(
        entry_for(&plan, &expected_existing.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
    // Missing target kept the resolved parent + tail.
    assert_eq!(
        entry_for(&plan, &expected_canonical.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
}

#[test]
fn an_unresolvable_target_refuses_the_call() {
    let temp = TempDir::new().expect("temp");
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));

    let missing_chain = PathBuf::from("no_such_parent/no_such_child");
    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(&[missing_chain]);

    let err = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect_err("must fail closed");
    assert!(
        matches!(err, PlanError::Unresolvable(_)),
        "expected Unresolvable, got {err:?}"
    );
}

#[test]
fn a_protected_path_below_a_writable_symlink_refuses_the_call() {
    let temp = TempDir::new().expect("temp");
    let ws = mkdir_canonical(&temp.path().join("workspace"));
    let elsewhere = mkdir_canonical(&temp.path().join("elsewhere"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));

    // Direct unit check of writable_symlink_component:
    // <ws>/link -> <elsewhere>, target <ws>/link/x crosses <ws>/link.
    let link = ws.join("link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&elsewhere, &link).expect("symlink");
    let roots = vec![ws.clone()];
    assert_eq!(
        writable_symlink_component(&link.join("x"), &roots),
        Some(link.clone())
    );
    // Without a symlink, the same shape returns None.
    assert_eq!(writable_symlink_component(&ws.join("link/x"), &[]), None);

    // End-to-end freeze check: <ws>/AGENTS.md is a live symlink inside
    // writable root <ws> (its target exists, so canonicalization alone
    // would resolve the entry outside the root without refusing).
    std::fs::write(elsewhere.join("AGENTS.md"), b"real\n").expect("write target");
    let agents_link = ws.join("AGENTS.md");
    #[cfg(unix)]
    std::os::unix::fs::symlink(elsewhere.join("AGENTS.md"), &agents_link).expect("symlink");

    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(std::slice::from_ref(&ws));
    let err = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect_err("must refuse");
    assert!(
        matches!(err, PlanError::SymlinkBoundary { .. }),
        "expected SymlinkBoundary, got {err:?}"
    );

    // Replacing the symlink with a regular file succeeds.
    std::fs::remove_file(&agents_link).expect("remove symlink");
    std::fs::write(&agents_link, b"# agents\n").expect("write regular file");
    let ok_plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze ok");
    assert!(entry_for(&ok_plan, &agents_link).is_some());
}

#[test]
fn approved_targets_subtract_only_the_exact_file_or_declared_subtree() {
    let temp = TempDir::new().expect("temp");
    let ws = mkdir_canonical(&temp.path().join("workspace"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    std::fs::create_dir_all(ws.join(".git")).expect(".git");
    std::fs::create_dir_all(ws.join(".rsia")).expect(".rsia");

    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(std::slice::from_ref(&ws));
    let git_head = ws.join(".git/HEAD");
    let rsia_dir = ws.join(".rsia");
    let agents = ws.join("AGENTS.md");

    let approved = vec![
        ApprovedPath {
            path: git_head.to_string_lossy().into_owned(),
            subtree: false,
        },
        ApprovedPath {
            path: rsia_dir.to_string_lossy().into_owned(),
            subtree: true,
        },
        ApprovedPath {
            path: agents.to_string_lossy().into_owned(),
            subtree: false,
        },
    ];

    let plan = freeze(&posture, &writable, &ToolCallId::new(), &approved).expect("freeze");

    // .git stays masked as Subtree, and .git/HEAD is carried in approved (AC-6).
    assert_eq!(
        entry_for(&plan, &ws.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(plan.approved.len(), 1);
    assert_eq!(plan.approved[0].path, git_head.to_string_lossy());
    assert!(!plan.approved[0].subtree);

    // Declared subtree .rsia and exact file AGENTS.md disappear from entries.
    assert!(entry_for(&plan, &rsia_dir).is_none());
    assert!(entry_for(&plan, &agents).is_none());

    // A non-subtree approval naming .git does NOT remove .git from entries.
    let mismatched = vec![ApprovedPath {
        path: ws.join(".git").to_string_lossy().into_owned(),
        subtree: false,
    }];
    let plan2 = freeze(&posture, &writable, &ToolCallId::new(), &mismatched).expect("freeze");
    assert!(entry_for(&plan2, &ws.join(".git")).is_some());
}

#[test]
fn the_entry_budget_fails_closed() {
    let temp = TempDir::new().expect("temp");
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));

    let root_count = (MAX_PROTECTED_ENTRIES
        / (PROJECT_PROTECTED_FILES.len() + PROJECT_PROTECTED_DIRS.len()))
        + 4;
    let mut roots = Vec::with_capacity(root_count);
    for i in 0..root_count {
        let dir = temp.path().join(format!("ws-{i}"));
        std::fs::create_dir_all(&dir).expect("ws dir");
        roots.push(dir);
    }

    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(&roots);
    let err = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect_err("budget exceeded");
    assert_eq!(err, PlanError::BudgetExceeded);
}

#[test]
fn nested_writable_roots_keep_the_outer_protection() {
    let temp = TempDir::new().expect("temp");
    let outer = mkdir_canonical(&temp.path().join("outer"));
    let nested = mkdir_canonical(&outer.join("nested"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));

    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(&[outer.clone(), nested.clone()]);
    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");

    assert_eq!(
        entry_for(&plan, &outer.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &outer.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
    assert_eq!(
        entry_for(&plan, &nested.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &nested.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
}

#[test]
fn the_daemon_flow_reaches_the_reopen_argv_for_an_approved_git_head() {
    // Replicates the daemon turn: a real git workspace, the real
    // PolicyPathSet, an approved `.git/HEAD` target, then freeze + build.
    // The argv must carry the read-only `.git` mask AND the writable reopen
    // of exactly `.git/HEAD` (spec 278 §4.2).
    let ws = tempfile::tempdir().expect("temp");
    let data = tempfile::tempdir().expect("temp");
    let home = tempfile::tempdir().expect("temp");
    let status = std::process::Command::new("git")
        .args(["init", "-q"])
        .current_dir(ws.path())
        .status()
        .expect("git init");
    assert!(status.success());

    let protected = PolicyPathSet::from_environment(data.path(), home.path());
    let posture = WorkspaceBoundExecution {
        protected,
        workspace_generation: 1,
        authorization_id: Some("grant".to_owned()),
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: ws.path().to_path_buf(),
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        rsia_protocol::SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let head = std::fs::canonicalize(ws.path().join(".git/HEAD")).expect("canonical HEAD");
    let approved = vec![rsia_extension::ApprovedPath {
        path: head.to_string_lossy().into_owned(),
        subtree: false,
    }];
    let call_id = ToolCallId::new();
    let carrier = freeze(&posture, &writable, &call_id, &approved).expect("freeze");
    assert_eq!(carrier.approved.len(), 1, "{:?}", carrier.approved);
    assert_eq!(carrier.approved[0].path, head.to_string_lossy());
    assert!(!carrier.approved[0].subtree);

    let plan =
        rsia_core::sandbox::protected_fs::mount_plan::build(&carrier, &writable.write_roots())
            .expect("build");
    let head_str = head.to_string_lossy().into_owned();
    let git_str = head
        .parent()
        .expect("HEAD parent")
        .to_string_lossy()
        .into_owned();
    let scratch_root = plan.scratch.as_ref().expect("scratch tree").root.clone();
    let scratch_0 = scratch_root.join("0").to_string_lossy().into_owned();
    let window_index = |needle: &[&str]| {
        plan.args
            .windows(needle.len())
            .position(|window| window == needle)
    };

    // The reopen sources from a host-side scratch view of the masked
    // ancestor: a bind mount inherits its source mount's read-only flag, so
    // binding the masked path itself would reopen read-only.
    let scratch_view = window_index(&["--bind", &git_str, &scratch_0])
        .expect("the masked ancestor must get a scratch view");
    let mask =
        window_index(&["--ro-bind", &git_str, &git_str]).expect("the .git mask must be emitted");
    let reopen = window_index(&["--bind", &format!("{scratch_0}/HEAD"), &head_str])
        .expect("the approved .git/HEAD must be reopened from the scratch view");
    let scratch_mask = window_index(&["--tmpfs", &scratch_root.to_string_lossy()])
        .expect("the scratch tree must be covered read-only after the reopen");
    assert!(
        scratch_view < mask && mask < reopen && reopen < scratch_mask,
        "argv order must be scratch view, mask, reopen, scratch mask: {:?}",
        plan.args
    );
}
