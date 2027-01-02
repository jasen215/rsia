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
    make_posture_with_extra(data_root, home, generation, None)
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
    std::fs::create_dir_all(ws.join(".git/hooks")).expect(".git");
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
        Some(ProtectedKind::Node)
    );
    // The git floor is enumerated under a real git directory (spec 337 C1).
    assert_eq!(
        entry_for(&plan, &ws.join(".git/hooks")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &ws.join(".git/info")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &ws.join(".git/config")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
    assert_eq!(
        entry_for(&plan, &ws.join(".git/config.worktree")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
    // Git data entries are ordinary workspace data, not protected entries.
    assert!(entry_for(&plan, &ws.join(".git/HEAD")).is_none());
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
    let git_hook = ws.join(".git/hooks/pre-commit");
    let rsia_dir = ws.join(".rsia");
    let agents = ws.join("AGENTS.md");

    let approved = vec![
        ApprovedPath {
            path: git_hook.to_string_lossy().into_owned(),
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

    // .git stays masked as Node and the floor entries stay masked; the
    // approved child inside .git/hooks is carried in approved (AC-6).
    assert_eq!(
        entry_for(&plan, &ws.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Node)
    );
    assert_eq!(
        entry_for(&plan, &ws.join(".git/hooks")).map(|e| e.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(plan.approved.len(), 1);
    assert_eq!(plan.approved[0].path, git_hook.to_string_lossy());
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
        Some(ProtectedKind::Node)
    );
    assert_eq!(
        entry_for(&plan, &outer.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
    assert_eq!(
        entry_for(&plan, &nested.join(".git")).map(|e| e.kind),
        Some(ProtectedKind::Node)
    );
    assert_eq!(
        entry_for(&plan, &nested.join("AGENTS.md")).map(|e| e.kind),
        Some(ProtectedKind::File)
    );
}

#[test]
fn the_daemon_flow_reaches_the_reopen_argv_for_an_approved_git_hook() {
    // Replicates the daemon turn: a real git workspace, the real
    // PolicyPathSet, an approved `.git/hooks/pre-commit` target, then freeze +
    // build. The argv must pin `.git` as a node, mask the git floor AND
    // reopen exactly the approved hook file (spec 278 §4.2, spec 337 C1).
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
    let hook = ws.path().join(".git/hooks/pre-commit");
    std::fs::write(&hook, b"#!/bin/sh\n").expect("hook");
    let hook = std::fs::canonicalize(&hook).expect("canonical hook");
    let approved = vec![rsia_extension::ApprovedPath {
        path: hook.to_string_lossy().into_owned(),
        subtree: false,
    }];
    let call_id = ToolCallId::new();
    let carrier = freeze(&posture, &writable, &call_id, &approved).expect("freeze");
    assert_eq!(carrier.approved.len(), 1, "{:?}", carrier.approved);
    assert_eq!(carrier.approved[0].path, hook.to_string_lossy());
    assert!(!carrier.approved[0].subtree);

    let plan =
        rsia_core::sandbox::protected_fs::mount_plan::build(&carrier, &writable.write_roots())
            .expect("build");
    let hook_str = hook.to_string_lossy().into_owned();
    let hooks_str = hook
        .parent()
        .expect("hooks parent")
        .to_string_lossy()
        .into_owned();
    let git_str = hook
        .parent()
        .and_then(|hooks| hooks.parent())
        .expect(".git parent")
        .to_string_lossy()
        .into_owned();
    let window_index = |needle: &[&str]| {
        plan.args
            .windows(needle.len())
            .position(|window| window == needle)
    };

    // .git is pinned by a self-bind so its data entries stay writable.
    assert!(
        window_index(&["--bind", &git_str, &git_str]).is_some(),
        "the .git node must be pinned by a self-bind: {:?}",
        plan.args
    );
    // .git/hooks is expanded: its non-approved children are individually
    // ro-bound, and the approved child (pre-commit) is left unmasked so it
    // inherits the workspace's writable bind.
    assert!(
        window_index(&["--ro-bind", &hook_str, &hook_str]).is_none(),
        "the approved hook must not be ro-bound: {:?}",
        plan.args
    );
    assert!(
        window_index(&["--ro-bind", &hooks_str, &hooks_str]).is_none(),
        "the protected hooks directory must not be ro-bound as a whole: {:?}",
        plan.args
    );
    // At least one sibling hook must be ro-bound (git init writes *.sample).
    let has_sibling_mask = plan.args.windows(3).any(|w| {
        w[0] == "--ro-bind" && w[1].starts_with(&hooks_str) && w[1] != hook_str && w[1] == w[2]
    });
    assert!(
        has_sibling_mask,
        "at least one non-approved child of .git/hooks must be ro-bound: {:?}",
        plan.args
    );
}

fn write_worktree_layout(main: &Path, wt: &Path) -> (PathBuf, PathBuf) {
    let common = main.join(".git");
    let gitdir = common.join("worktrees/wt");
    std::fs::create_dir_all(wt).expect("worktree root");
    std::fs::create_dir_all(&gitdir).expect("gitdir");
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", gitdir.display()))
        .expect("worktree pointer");
    std::fs::write(
        gitdir.join("gitdir"),
        format!("{}\n", wt.join(".git").display()),
    )
    .expect("backlink");
    std::fs::write(gitdir.join("commondir"), "../..\n").expect("commondir");
    (mkdir_canonical(&gitdir), mkdir_canonical(&common))
}

#[test]
fn worktree_metadata_inside_a_writable_root_is_a_protected_node() {
    let temp = TempDir::new().expect("temp");
    let main = mkdir_canonical(&temp.path().join("main"));
    let wt = main.join("wt");
    let (gitdir, common) = write_worktree_layout(&main, &wt);
    let wt = mkdir_canonical(&wt);
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(&[main.clone(), wt]);

    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");
    assert_eq!(
        entry_for(&plan, &gitdir).map(|entry| entry.kind),
        Some(ProtectedKind::Node)
    );
    assert_eq!(
        entry_for(&plan, &common).map(|entry| entry.kind),
        Some(ProtectedKind::Node)
    );
    assert_eq!(
        entry_for(&plan, &gitdir.join("hooks")).map(|entry| entry.kind),
        Some(ProtectedKind::Subtree)
    );
    assert_eq!(
        entry_for(&plan, &common.join("config")).map(|entry| entry.kind),
        Some(ProtectedKind::File)
    );
    let duplicates = plan
        .entries
        .iter()
        .filter(|entry| entry.path == gitdir.to_string_lossy().as_ref())
        .count();
    assert_eq!(duplicates, 1);
}

#[test]
fn a_forged_worktree_layout_adds_no_plan_entry() {
    let temp = TempDir::new().expect("temp");
    let wt = mkdir_canonical(&temp.path().join("wt"));
    let forged = mkdir_canonical(&wt.join("forged"));
    std::fs::write(wt.join(".git"), format!("gitdir: {}\n", forged.display()))
        .expect("forged pointer");
    std::fs::write(forged.join("gitdir"), "../elsewhere/.git\n").expect("forged backlink");
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(std::slice::from_ref(&wt));

    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");
    assert!(
        entry_for(&plan, &forged).is_none(),
        "a forged layout must not add an entry"
    );
    assert_eq!(
        entry_for(&plan, &wt.join(".git")).map(|entry| entry.kind),
        Some(ProtectedKind::Node)
    );
}

#[test]
fn worktree_metadata_outside_every_write_root_is_not_added_to_the_plan() {
    let temp = TempDir::new().expect("temp");
    let main = mkdir_canonical(&temp.path().join("main"));
    let wt = mkdir_canonical(&temp.path().join("wt"));
    let (gitdir, common) = write_worktree_layout(&main, &wt);
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    let posture = make_posture(&data, &home, 1);
    let writable = make_writable(std::slice::from_ref(&wt));

    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");
    assert!(entry_for(&plan, &gitdir).is_none());
    assert!(entry_for(&plan, &common).is_none());
    assert_eq!(
        entry_for(&plan, &wt.join(".git")).map(|entry| entry.kind),
        Some(ProtectedKind::Node)
    );
}

fn make_posture_with_extra(
    data_root: &Path,
    home: &Path,
    generation: u64,
    extra: Option<&Path>,
) -> WorkspaceBoundExecution {
    let protected = PolicyPathSet::from_environment(data_root, home);
    let protected = match extra {
        Some(path) => protected.with_extra_protected_file(path.to_path_buf()),
        None => protected,
    };
    WorkspaceBoundExecution {
        protected,
        workspace_generation: generation,
    }
}

#[test]
fn an_extra_protected_file_freezes_as_a_file_entry() {
    let temp = TempDir::new().expect("temp");
    let ws = mkdir_canonical(&temp.path().join("workspace"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    let debug = ws.join("target/debug");
    std::fs::create_dir_all(&debug).expect("debug dir");
    let binary = debug.join("rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let canonical = std::fs::canonicalize(&binary).expect("canonical binary");

    let posture = make_posture_with_extra(&data, &home, 3, Some(&canonical));
    let writable = make_writable(std::slice::from_ref(&ws));
    let plan = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("freeze");

    assert_eq!(
        entry_for(&plan, &canonical).map(|entry| entry.kind),
        Some(ProtectedKind::File)
    );
    assert!(entry_for(&plan, &debug.join("other")).is_none());
    assert!(entry_for(&plan, &debug).is_none());
    assert!(entry_for(&plan, &ws.join("target")).is_none());
    assert_eq!(
        plan.protected_fingerprint,
        posture.protected.protected_fingerprint()
    );
}

#[test]
fn an_extra_protected_file_is_subtracted_by_a_target_approval() {
    let temp = TempDir::new().expect("temp");
    let ws = mkdir_canonical(&temp.path().join("workspace"));
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    std::fs::create_dir_all(ws.join("target/debug")).expect("debug dir");
    let binary = ws.join("target/debug/rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let canonical = std::fs::canonicalize(&binary).expect("canonical binary");

    let posture = make_posture_with_extra(&data, &home, 1, Some(&canonical));
    let writable = make_writable(std::slice::from_ref(&ws));
    let approved = vec![ApprovedPath {
        path: canonical.to_string_lossy().into_owned(),
        subtree: false,
    }];
    let plan = freeze(&posture, &writable, &ToolCallId::new(), &approved).expect("freeze");
    assert!(entry_for(&plan, &canonical).is_none());
    assert!(plan.approved.is_empty());
}

#[test]
fn an_extra_protected_file_counts_toward_the_entry_budget() {
    let temp = TempDir::new().expect("temp");
    let data = mkdir_canonical(&temp.path().join("data"));
    let home = mkdir_canonical(&temp.path().join("home"));
    // 1 data-root entry + 6 per root + 4 per real `.git` directory + 5 per
    // nested git directory: 1 + 6*83 + 4*2 + 5*1 == MAX_PROTECTED_ENTRIES.
    let mut roots = Vec::with_capacity(83);
    for index in 0..83 {
        let dir = temp.path().join(format!("ws-{index}"));
        std::fs::create_dir_all(&dir).expect("ws dir");
        roots.push(dir);
    }
    for index in [0usize, 1] {
        std::fs::create_dir_all(roots[index].join(".git")).expect(".git dir");
    }
    std::fs::create_dir_all(roots[0].join(".git/modules/sub")).expect("nested git dir");
    let writable = make_writable(&roots);

    let posture = make_posture(&data, &home, 1);
    let full = freeze(&posture, &writable, &ToolCallId::new(), &[]).expect("full plan");
    assert_eq!(
        full.entries.len(),
        MAX_PROTECTED_ENTRIES,
        "the root count must land exactly on the budget"
    );

    let binary = mkdir_canonical(&temp.path().join("ws-2")).join("rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let with_extra = make_posture_with_extra(&data, &home, 1, Some(&binary));
    let error = freeze(&with_extra, &writable, &ToolCallId::new(), &[])
        .expect_err("one more protected file exceeds the budget");
    assert_eq!(error, PlanError::BudgetExceeded);
}
