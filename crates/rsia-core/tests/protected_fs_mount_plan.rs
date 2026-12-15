use std::fs;

use rsia_core::sandbox::protected_fs::mount_plan::{
    MAX_SYNTHETIC_PLACEHOLDERS, MountPlanError, PlaceholderKind, SyntheticGuard, build,
};
use rsia_extension::{ApprovedPath, ProtectedEntry, ProtectedKind, ProtectedWritePlan};

fn plan_with(entries: Vec<ProtectedEntry>, approved: Vec<ApprovedPath>) -> ProtectedWritePlan {
    ProtectedWritePlan::new(
        1,
        "roots-fp".to_owned(),
        "protected-fp".to_owned(),
        "call-1".to_owned(),
        entries,
        approved,
    )
}

#[test]
fn an_existing_entry_binds_read_only_onto_itself() {
    let root = tempfile::tempdir().unwrap();
    let agents = root.path().join("AGENTS.md");
    let git_dir = root.path().join(".git");
    fs::write(&agents, "policy").unwrap();
    fs::create_dir(&git_dir).unwrap();

    let plan = plan_with(
        vec![
            ProtectedEntry {
                path: agents.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: git_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            },
        ],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    assert!(built.placeholders.is_empty(), "{:?}", built.placeholders);
    let agents_str = agents.to_string_lossy().into_owned();
    let git_str = git_dir.to_string_lossy().into_owned();
    assert!(
        built
            .args
            .windows(3)
            .any(|w| w == ["--ro-bind", &agents_str, &agents_str]),
        "missing ro-bind for AGENTS.md: {:?}",
        built.args
    );
    assert!(
        built
            .args
            .windows(3)
            .any(|w| w == ["--ro-bind", &git_str, &git_str]),
        "missing ro-bind for .git: {:?}",
        built.args
    );
}

#[test]
fn a_placeholder_entry_is_masked_once_without_a_duplicate_self_bind() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("AGENTS_zh.md");

    let plan = plan_with(
        vec![ProtectedEntry {
            path: missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();

    // The placeholder mask is the only mount for the entry: the third pass
    // must not re-classify the freshly created placeholder as existing and
    // shadow the /dev/null bind with a duplicate self-bind.
    let missing_str = missing.to_string_lossy().into_owned();
    let self_binds = built
        .args
        .windows(3)
        .filter(|w| *w == ["--ro-bind", &missing_str, &missing_str])
        .count();
    assert_eq!(
        self_binds, 0,
        "duplicate self-bind shadowing the mask: {:?}",
        built.args
    );
    let dev_null_binds = built
        .args
        .windows(3)
        .filter(|w| *w == ["--ro-bind", "/dev/null", &missing_str])
        .count();
    assert_eq!(dev_null_binds, 1, "{:?}", built.args);

    drop(SyntheticGuard::new(built.placeholders, root.path(), None).unwrap());
}

#[test]
fn a_guard_registration_failure_removes_the_placeholders_it_could_not_adopt() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("AGENTS_zh.md");

    let plan = plan_with(
        vec![ProtectedEntry {
            path: missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    assert!(missing.is_file());

    // exec_dir pointing at a regular file makes create_dir_all fail, so the
    // guard never takes over and must clean up the placeholders itself.
    let blocked = root.path().join("not-a-dir");
    fs::write(&blocked, b"occupied").unwrap();
    let err = SyntheticGuard::new(built.placeholders, &blocked, None).expect_err("must fail");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists, "{err:?}");
    assert!(
        !missing.exists(),
        "a failed guard registration must not leak its placeholders"
    );
}

#[test]
fn a_missing_file_entry_gets_a_placeholder_masked_by_dev_null() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("AGENTS_zh.md");

    let plan = plan_with(
        vec![ProtectedEntry {
            path: missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    assert!(missing.is_file(), "host placeholder file must exist");
    assert_eq!(fs::metadata(&missing).unwrap().len(), 0);
    assert_eq!(built.placeholders.len(), 1);
    assert_eq!(built.placeholders[0].path, missing);
    assert_eq!(built.placeholders[0].kind, PlaceholderKind::EmptyFile);

    let missing_str = missing.to_string_lossy().into_owned();
    assert!(
        built
            .args
            .windows(3)
            .any(|w| w == ["--ro-bind", "/dev/null", &missing_str]),
        "missing /dev/null mask: {:?}",
        built.args
    );

    // Clean up the placeholder created on host.
    let exec_dir = tempfile::tempdir().unwrap();
    {
        let _guard = SyntheticGuard::new(built.placeholders, exec_dir.path(), None).unwrap();
        assert!(missing.exists());
    }
    assert!(
        !missing.exists(),
        "guard drop must remove empty placeholder file"
    );
}

#[test]
fn a_missing_dir_entry_gets_a_read_only_empty_tmpfs() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join(".rsia");

    let plan = plan_with(
        vec![ProtectedEntry {
            path: missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::Subtree,
        }],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    assert!(missing.is_dir(), "host placeholder dir must exist");
    assert_eq!(built.placeholders.len(), 1);
    assert_eq!(built.placeholders[0].path, missing);
    assert_eq!(built.placeholders[0].kind, PlaceholderKind::EmptyDir);

    let missing_str = missing.to_string_lossy().into_owned();
    assert!(
        built.args.windows(6).any(|w| w
            == [
                "--perms",
                "555",
                "--tmpfs",
                &missing_str,
                "--remount-ro",
                &missing_str
            ]),
        "missing read-only tmpfs mask: {:?}",
        built.args
    );

    let exec_dir = tempfile::tempdir().unwrap();
    {
        let _guard = SyntheticGuard::new(built.placeholders, exec_dir.path(), None).unwrap();
        assert!(missing.exists());
    }
    assert!(
        !missing.exists(),
        "guard drop must remove empty placeholder dir"
    );
}

#[test]
fn a_deep_missing_path_masks_the_first_missing_component() {
    let root = tempfile::tempdir().unwrap();
    // Case 1: <root>/a exists as a dir, <root>/a/b is missing -> placeholder at <root>/a/b.
    let a_dir = root.path().join("a");
    fs::create_dir(&a_dir).unwrap();
    let a_b = a_dir.join("b");

    // Case 2: <root>/x and <root>/x/y are both missing -> placeholder at <root>/x (first missing component).
    let x_dir = root.path().join("x");
    let x_y = x_dir.join("y");

    let plan = plan_with(
        vec![
            ProtectedEntry {
                path: a_b.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: x_y.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            },
        ],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    assert_eq!(built.placeholders.len(), 2);
    assert!(built.placeholders.iter().any(|p| p.path == a_b));
    assert!(built.placeholders.iter().any(|p| p.path == x_dir));
    assert!(!x_y.exists(), "must not create intermediate directories");

    let a_b_str = a_b.to_string_lossy().into_owned();
    let x_dir_str = x_dir.to_string_lossy().into_owned();
    assert!(
        built
            .args
            .windows(3)
            .any(|w| w == ["--ro-bind", "/dev/null", &a_b_str])
    );
    assert!(built.args.windows(6).any(|w| w
        == [
            "--perms",
            "555",
            "--tmpfs",
            &x_dir_str,
            "--remount-ro",
            &x_dir_str
        ]));

    let exec_dir = tempfile::tempdir().unwrap();
    drop(SyntheticGuard::new(built.placeholders, exec_dir.path(), None).unwrap());
    assert!(!a_b.exists());
    assert!(!x_dir.exists());
    assert!(a_dir.exists());
}

#[test]
fn an_approved_file_inside_a_masked_subtree_reopens_only_that_file() {
    let root = tempfile::tempdir().unwrap();
    let git_dir = root.path().join(".git");
    let head = git_dir.join("HEAD");
    fs::create_dir(&git_dir).unwrap();
    fs::write(&head, "ref: refs/heads/main\n").unwrap();

    let plan = plan_with(
        vec![ProtectedEntry {
            path: git_dir.to_string_lossy().into_owned(),
            kind: ProtectedKind::Subtree,
        }],
        vec![ApprovedPath {
            path: head.to_string_lossy().into_owned(),
            subtree: false,
        }],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    let git_str = git_dir.to_string_lossy().into_owned();
    let head_str = head.to_string_lossy().into_owned();

    let git_pos = built
        .args
        .windows(3)
        .position(|w| w == ["--ro-bind", &git_str, &git_str])
        .expect(".git ro-bind must be present");
    let scratch_0 = built
        .scratch
        .as_ref()
        .expect("scratch tree")
        .root
        .join("0")
        .to_string_lossy()
        .into_owned();
    let head_pos = built
        .args
        .windows(3)
        .position(|w| w == ["--bind", &format!("{scratch_0}/HEAD"), &head_str])
        .expect(".git/HEAD writable reopen from the scratch view must be present");
    assert!(
        git_pos < head_pos,
        "mask must precede approved reopen: {:?}",
        built.args
    );
}

#[test]
fn the_placeholder_budget_fails_closed() {
    let root = tempfile::tempdir().unwrap();
    let entries = (0..=MAX_SYNTHETIC_PLACEHOLDERS)
        .map(|i| ProtectedEntry {
            path: root
                .path()
                .join(format!("missing_{i}.txt"))
                .to_string_lossy()
                .into_owned(),
            kind: ProtectedKind::File,
        })
        .collect();
    let plan = plan_with(entries, vec![]);
    let err = build(&plan, &[root.path().to_path_buf()]).unwrap_err();
    assert!(matches!(err, MountPlanError::BudgetExceeded), "{err:?}");
}

#[test]
fn a_missing_entry_outside_every_writable_root_needs_no_placeholder() {
    let writable_root = tempfile::tempdir().unwrap();
    let outside_root = tempfile::tempdir().unwrap();
    let outside_missing = outside_root.path().join("secret_missing");

    let plan = plan_with(
        vec![ProtectedEntry {
            path: outside_missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );
    // A missing target outside every writable root (a HOME policy path that
    // does not exist yet) is already covered by the read-only host root bind:
    // no placeholder, no error, no host-side footprint.
    let built = build(&plan, &[writable_root.path().to_path_buf()]).unwrap();
    assert!(built.placeholders.is_empty(), "{:?}", built.placeholders);
    assert!(built.args.is_empty(), "{:?}", built.args);
    assert!(!outside_missing.exists());
}

#[test]
fn the_synthetic_guard_removes_only_empty_placeholders() {
    let root = tempfile::tempdir().unwrap();
    let empty_file = root.path().join("empty.txt");
    let filled_file = root.path().join("filled.txt");
    let empty_dir = root.path().join("empty_dir");
    let filled_dir = root.path().join("filled_dir");

    let plan = plan_with(
        vec![
            ProtectedEntry {
                path: empty_file.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: filled_file.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: empty_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Dir,
            },
            ProtectedEntry {
                path: filled_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Dir,
            },
        ],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    let exec_dir = tempfile::tempdir().unwrap();

    let registry_path = exec_dir.path().join("synthetic-placeholders.json");
    {
        let _guard = SyntheticGuard::new(built.placeholders, exec_dir.path(), None).unwrap();
        assert!(
            registry_path.is_file(),
            "registry file must exist while guard is alive"
        );
        // Populate two of the placeholders with real content before drop.
        fs::write(&filled_file, "user data").unwrap();
        fs::write(filled_dir.join("note.txt"), "user data").unwrap();
    }

    assert!(!registry_path.exists(), "registry must be deleted on drop");
    assert!(
        !empty_file.exists(),
        "empty file placeholder must be removed"
    );
    assert!(!empty_dir.exists(), "empty dir placeholder must be removed");
    assert!(
        filled_file.is_file(),
        "non-empty file placeholder must be kept"
    );
    assert!(
        filled_dir.is_dir(),
        "non-empty dir placeholder must be kept"
    );
}

#[test]
fn sweep_orphans_removes_dead_sessions_placeholders_only() {
    let exec_base = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();

    let dead_empty = work.path().join("dead_empty.txt");
    let dead_filled = work.path().join("dead_filled.txt");
    let live_empty = work.path().join("live_empty.txt");
    fs::write(&dead_empty, "").unwrap();
    fs::write(&dead_filled, "keep").unwrap();
    fs::write(&live_empty, "").unwrap();

    // Create a registry with a dead pid (u32::MAX is never a valid process pid).
    let dead_exec = exec_base.path().join("exec-dead");
    fs::create_dir(&dead_exec).unwrap();
    let dead_registry = serde_json::json!({
        "pid": u32::MAX,
        "placeholders": [
            { "path": dead_empty.to_string_lossy(), "kind": "empty_file" },
            { "path": dead_filled.to_string_lossy(), "kind": "empty_file" },
        ]
    });
    fs::write(
        dead_exec.join("synthetic-placeholders.json"),
        serde_json::to_vec(&dead_registry).unwrap(),
    )
    .unwrap();

    // Create a registry with the current live process's pid.
    let live_exec = exec_base.path().join("exec-live");
    fs::create_dir(&live_exec).unwrap();
    let live_registry = serde_json::json!({
        "pid": std::process::id(),
        "placeholders": [
            { "path": live_empty.to_string_lossy(), "kind": "empty_file" },
        ]
    });
    fs::write(
        live_exec.join("synthetic-placeholders.json"),
        serde_json::to_vec(&live_registry).unwrap(),
    )
    .unwrap();

    let swept = SyntheticGuard::sweep_orphans(exec_base.path());
    assert_eq!(
        swept, 1,
        "only the dead session's empty placeholder should be swept"
    );
    assert!(
        !dead_empty.exists(),
        "dead session empty placeholder must be removed"
    );
    assert!(
        dead_filled.exists(),
        "dead session non-empty placeholder must be kept"
    );
    assert!(
        !dead_exec.join("synthetic-placeholders.json").exists(),
        "dead session registry must be removed"
    );
    assert!(
        live_empty.exists(),
        "live session placeholder must be untouched"
    );
    assert!(
        live_exec.join("synthetic-placeholders.json").exists(),
        "live session registry must be untouched"
    );
}

#[test]
fn the_private_temp_bind_lands_after_every_protected_mask() {
    let root = tempfile::tempdir().unwrap();
    let exec_dir = tempfile::tempdir().unwrap();
    let agents = root.path().join("AGENTS.md");
    let missing = root.path().join("AGENTS_zh.md");
    let missing_dir = root.path().join(".rsia");
    fs::write(&agents, "policy").unwrap();

    let plan = plan_with(
        vec![
            ProtectedEntry {
                path: agents.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: missing.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            },
            ProtectedEntry {
                path: missing_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            },
        ],
        vec![],
    );
    let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
    let _guard = SyntheticGuard::new(built.placeholders.clone(), exec_dir.path(), None).unwrap();

    let handle = rsia_core::sandbox::SandboxHandle::for_test(
        rsia_core::sandbox::SandboxBackend::Bubblewrap,
        rsia_core::sandbox::Launcher {
            path: std::path::PathBuf::from("/usr/bin/bwrap"),
            kind: rsia_core::sandbox::LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        rsia_core::sandbox::RuleSet {
            read: vec![root.path().to_path_buf()],
            write: vec![root.path().to_path_buf()],
            deny: vec![],
            temp_root: exec_dir.path().to_path_buf(),
            mode: rsia_protocol::SandboxMode::WorkspaceWrite,
            tool: None,
        },
        exec_dir.path().to_path_buf(),
        rsia_core::sandbox::NetworkEgress::Deny,
    );
    let req = rsia_extension::SandboxRequest::new(
        vec!["/bin/true".to_owned()],
        root.path().to_string_lossy(),
    );
    let child_env = rsia_core::sandbox::env::sanitize(
        &req.env,
        std::path::Path::new(rsia_core::sandbox::backend::bwrap::SELFTEST_TMP),
        None,
    );
    let args = handle
        .backend_arguments_with_plan(&req, exec_dir.path(), &child_env, Some(&built.args))
        .unwrap();

    let chdir_pos = args
        .iter()
        .position(|arg| arg == "--chdir")
        .expect("--chdir must be present");
    let exec_host = exec_dir.path().to_string_lossy().into_owned();
    let exec_tmp = rsia_core::sandbox::backend::bwrap::SELFTEST_TMP;
    let exec_bind_pos = args
        .windows(3)
        .position(|w| w == ["--bind", &exec_host, exec_tmp])
        .expect("private temp exec bind must be present");
    assert!(
        exec_bind_pos < chdir_pos,
        "private temp bind must precede --chdir: {args:?}"
    );

    let agents_str = agents.to_string_lossy().into_owned();
    let missing_str = missing.to_string_lossy().into_owned();
    let missing_dir_str = missing_dir.to_string_lossy().into_owned();
    let ro_agents = args
        .windows(3)
        .position(|w| w == ["--ro-bind", &agents_str, &agents_str])
        .expect("AGENTS.md ro-bind must be present");
    let ro_missing = args
        .windows(3)
        .position(|w| w == ["--ro-bind", "/dev/null", &missing_str])
        .expect("missing AGENTS_zh.md /dev/null mask must be present");
    let tmpfs_missing_dir = args
        .windows(6)
        .position(|w| {
            w == [
                "--perms",
                "555",
                "--tmpfs",
                &missing_dir_str,
                "--remount-ro",
                &missing_dir_str,
            ]
        })
        .expect("missing .rsia tmpfs mask must be present");

    assert!(
        ro_agents < exec_bind_pos
            && ro_missing < exec_bind_pos
            && tmpfs_missing_dir < exec_bind_pos,
        "private temp bind ({exec_bind_pos}) must land after every protected mask \
         ({ro_agents}, {ro_missing}, {tmpfs_missing_dir}): {args:?}"
    );
}

#[test]
fn a_later_call_reuses_a_stale_synthetic_placeholder_safely() {
    let root = tempfile::tempdir().unwrap();
    let exec_base = tempfile::tempdir().unwrap();
    let missing = root.path().join("AGENTS_zh.md");

    // Call A creates a placeholder and crashes (guard never drops, dead pid recorded).
    let plan_a = plan_with(
        vec![ProtectedEntry {
            path: missing.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );
    let built_a = build(&plan_a, &[root.path().to_path_buf()]).unwrap();
    assert_eq!(built_a.placeholders.len(), 1);
    assert!(missing.is_file());
    let crashed_exec = exec_base.path().join("exec-crashed-a");
    fs::create_dir(&crashed_exec).unwrap();
    let dead_registry = serde_json::json!({
        "pid": u32::MAX,
        "placeholders": [
            { "path": missing.to_string_lossy(), "kind": "empty_file" }
        ]
    });
    fs::write(
        crashed_exec.join("synthetic-placeholders.json"),
        serde_json::to_vec(&dead_registry).unwrap(),
    )
    .unwrap();

    // Call B's prepare sweeps the dead session's placeholder.
    let swept = SyntheticGuard::sweep_orphans(exec_base.path());
    assert_eq!(swept, 1);
    assert!(!missing.exists());

    // Call C builds a fresh plan over the same target cleanly and cleans up on drop.
    let exec_c = exec_base.path().join("exec-c");
    let built_c = build(&plan_a, &[root.path().to_path_buf()]).unwrap();
    assert_eq!(built_c.placeholders.len(), 1);
    assert!(missing.is_file());
    {
        let _guard_c = SyntheticGuard::new(built_c.placeholders, &exec_c, None).unwrap();
        assert!(missing.is_file());
    }
    assert!(!missing.exists());
    assert!(!exec_c.join("synthetic-placeholders.json").exists());
}

#[cfg(target_os = "linux")]
mod linux_probe {
    use super::*;
    use std::path::PathBuf;
    use std::process::Command;

    use rsia_core::sandbox::backend::bwrap;

    fn require_bwrap() {
        if Command::new("/usr/bin/bwrap")
            .arg("--version")
            .output()
            .is_err()
        {
            panic!("bubblewrap is required for Linux sandbox acceptance tests; install bubblewrap");
        }
    }

    fn run_bwrap(
        root: &std::path::Path,
        plan_args: &[String],
        script: &str,
    ) -> std::process::Output {
        let mut args = vec![
            "--new-session".to_owned(),
            "--die-with-parent".to_owned(),
            "--unshare-pid".to_owned(),
            "--cap-drop".to_owned(),
            "ALL".to_owned(),
            "--ro-bind".to_owned(),
            "/".to_owned(),
            "/".to_owned(),
            "--proc".to_owned(),
            "/proc".to_owned(),
            "--dev".to_owned(),
            "/dev".to_owned(),
            "--tmpfs".to_owned(),
            "/tmp".to_owned(),
            "--bind".to_owned(),
            root.to_string_lossy().into_owned(),
            root.to_string_lossy().into_owned(),
        ];
        args.extend(plan_args.iter().cloned());
        args.extend([
            "--chdir".to_owned(),
            root.to_string_lossy().into_owned(),
            "--".to_owned(),
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            script.to_owned(),
        ]);
        Command::new("/usr/bin/bwrap")
            .args(&args)
            .output()
            .expect("spawn /usr/bin/bwrap")
    }

    #[test]
    fn an_existing_protected_file_reads_but_never_writes_truncates_unlinks_or_renames() {
        require_bwrap();
        let root = tempfile::tempdir().unwrap();
        let file = root.path().join("AGENTS.md");
        fs::write(&file, "original\n").unwrap();

        let plan = plan_with(
            vec![ProtectedEntry {
                path: file.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            }],
            vec![],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let exec_dir = tempfile::tempdir().unwrap();
        let _guard =
            SyntheticGuard::new(built.placeholders.clone(), exec_dir.path(), None).unwrap();

        let target = file.to_string_lossy();
        let out = run_bwrap(
            root.path(),
            &built.args,
            &format!(
                "cat '{target}' && \
                 (! echo x >> '{target}') && \
                 (! truncate -s 0 '{target}') && \
                 (! rm '{target}') && \
                 (! mv '{target}' '{target}.moved')"
            ),
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read_to_string(&file).unwrap(), "original\n");
    }

    #[test]
    fn missing_protected_targets_cannot_be_created_while_siblings_can() {
        require_bwrap();
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("AGENTS_zh.md");
        let sibling = root.path().join("other.txt");

        let plan = plan_with(
            vec![ProtectedEntry {
                path: missing.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            }],
            vec![],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let exec_dir = tempfile::tempdir().unwrap();
        let guard = SyntheticGuard::new(built.placeholders.clone(), exec_dir.path(), None).unwrap();

        let missing_str = missing.to_string_lossy();
        let sibling_str = sibling.to_string_lossy();
        let out = run_bwrap(
            root.path(),
            &built.args,
            &format!(
                "test -e '{missing_str}' && \
                 (! echo hi > '{missing_str}') && \
                 (! echo hi >> '{missing_str}') && \
                 echo ok > '{sibling_str}'"
            ),
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(fs::read_to_string(&sibling).unwrap(), "ok\n");
        // The guard owns the placeholder; dropping it removes the host file.
        drop(guard);
        assert!(
            !missing.exists(),
            "placeholder must be removed when guard drops"
        );
    }

    #[test]
    fn a_placeholder_dir_cannot_be_written_or_replaced() {
        require_bwrap();
        let root = tempfile::tempdir().unwrap();
        let missing_dir = root.path().join(".rsia");

        let plan = plan_with(
            vec![ProtectedEntry {
                path: missing_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            }],
            vec![],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let exec_dir = tempfile::tempdir().unwrap();
        let _guard =
            SyntheticGuard::new(built.placeholders.clone(), exec_dir.path(), None).unwrap();

        let dir_str = missing_dir.to_string_lossy();
        let out = run_bwrap(
            root.path(),
            &built.args,
            &format!(
                "test -d '{dir_str}' && \
                 test -z \"$(ls -A '{dir_str}')\" && \
                 (! touch '{dir_str}/x') && \
                 (! rmdir '{dir_str}')"
            ),
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn an_approved_target_reopens_only_the_named_path() {
        require_bwrap();
        let root = tempfile::tempdir().unwrap();
        let git_dir = root.path().join(".git");
        let head = git_dir.join("HEAD");
        fs::create_dir(&git_dir).unwrap();
        fs::write(&head, "ref: refs/heads/main\n").unwrap();

        let plan = plan_with(
            vec![ProtectedEntry {
                path: git_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            }],
            vec![ApprovedPath {
                path: head.to_string_lossy().into_owned(),
                subtree: false,
            }],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let git_str = git_dir.to_string_lossy();
        let head_str = head.to_string_lossy();

        // Bubblewrap resolves the reopen bind's source with realpath before
        // any mount runs, so the guard must create the scratch tree first.
        let exec_dir = tempfile::tempdir().unwrap();
        let _guard = SyntheticGuard::new(
            built.placeholders.clone(),
            exec_dir.path(),
            built.scratch.clone(),
        )
        .unwrap();

        let out = run_bwrap(
            root.path(),
            &built.args,
            &format!(
                "echo 'ref: refs/heads/dev' > '{head_str}' && \
                 (! echo x > '{git_str}/objects')"
            ),
        );
        assert!(
            out.status.success(),
            "stdout={} stderr={} argv={:?}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            built.args
        );
        assert_eq!(
            fs::read_to_string(&head).unwrap(),
            "ref: refs/heads/dev\n",
            "the approved reopen must let the payload write .git/HEAD; argv={:?}",
            built.args
        );
        assert!(!git_dir.join("objects").exists());
    }

    #[test]
    fn the_payload_sees_no_control_fds() {
        require_bwrap();
        let root = tempfile::tempdir().unwrap();
        let missing = root.path().join("AGENTS_zh.md");
        let plan = plan_with(
            vec![ProtectedEntry {
                path: missing.to_string_lossy().into_owned(),
                kind: ProtectedKind::File,
            }],
            vec![],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let exec_dir = tempfile::tempdir().unwrap();
        let _guard =
            SyntheticGuard::new(built.placeholders.clone(), exec_dir.path(), None).unwrap();

        let base_args = bwrap::arguments(
            &rsia_core::sandbox::Launcher {
                path: PathBuf::from("/usr/bin/bwrap"),
                kind: rsia_core::sandbox::LauncherKind::Bubblewrap,
                version: Some("0.9.0".to_owned()),
            },
            &rsia_core::sandbox::RuleSet {
                read: vec![root.path().to_path_buf()],
                write: vec![root.path().to_path_buf()],
                deny: vec![],
                temp_root: exec_dir.path().to_path_buf(),
                mode: rsia_protocol::SandboxMode::WorkspaceWrite,
                tool: None,
            },
            &rsia_extension::SandboxRequest::new(
                vec![
                    "/bin/sh".to_owned(),
                    "-c".to_owned(),
                    "ls /proc/self/fd".to_owned(),
                ],
                root.path().to_string_lossy().into_owned(),
            ),
            bwrap::SELFTEST_TMP,
            rsia_core::sandbox::NetworkEgress::Deny,
        );
        let mut masked_args = base_args.clone();
        bwrap::insert_protected_mounts(&mut masked_args, &built.args);
        bwrap::insert_exec_bind(&mut masked_args, exec_dir.path(), bwrap::SELFTEST_TMP);
        let mut baseline_args = base_args;
        bwrap::insert_exec_bind(&mut baseline_args, exec_dir.path(), bwrap::SELFTEST_TMP);

        let scan = |args: &[String]| -> Vec<i32> {
            let out = Command::new("/usr/bin/bwrap")
                .args(args)
                .output()
                .expect("spawn /usr/bin/bwrap");
            assert!(
                out.status.success(),
                "stderr={}",
                String::from_utf8_lossy(&out.stderr)
            );
            std::str::from_utf8(&out.stdout)
                .unwrap()
                .lines()
                .filter(|line| !line.trim().is_empty())
                .map(|line| line.trim().parse::<i32>().expect("numeric fd"))
                .collect()
        };
        let masked = scan(&masked_args);
        let baseline = scan(&baseline_args);
        // AC-8: attaching the protected mounts adds no fd to the payload's
        // table. Comparing against the unmasked run keeps the check about
        // this change rather than the host's own fd inheritance.
        assert_eq!(masked, baseline, "protected mounts leaked a control fd");
        assert!(masked.iter().all(|fd| *fd >= 0), "{masked:?}");
    }

    #[test]
    fn the_reopen_bind_sources_the_real_file_through_the_scratch_view() {
        // Verify the reopen bind sources the real file through the scratch
        // view, not the host-side empty file.
        let root = tempfile::tempdir().unwrap();
        let git_dir = root.path().join(".git");
        let head = git_dir.join("HEAD");
        fs::create_dir(&git_dir).unwrap();
        fs::write(&head, "ref: refs/heads/main\n").unwrap();

        let plan = plan_with(
            vec![ProtectedEntry {
                path: git_dir.to_string_lossy().into_owned(),
                kind: ProtectedKind::Subtree,
            }],
            vec![ApprovedPath {
                path: head.to_string_lossy().into_owned(),
                subtree: false,
            }],
        );
        let built = build(&plan, &[root.path().to_path_buf()]).unwrap();
        let exec_dir = tempfile::tempdir().unwrap();
        let _guard = SyntheticGuard::new(
            built.placeholders.clone(),
            exec_dir.path(),
            built.scratch.clone(),
        )
        .unwrap();

        let out = run_bwrap(
            root.path(),
            &built.args,
            &format!("echo 'written' > '{}'", head.to_string_lossy()),
        );
        assert!(
            out.status.success(),
            "write through the reopen bind failed: stderr={} argv={:?}",
            String::from_utf8_lossy(&out.stderr),
            built.args
        );
        let content = fs::read_to_string(&head).unwrap();
        assert_eq!(
            content, "written\n",
            "the reopen bind must source the real .git/HEAD, not the scratch empty file; argv={:?}",
            built.args
        );
    }
}
