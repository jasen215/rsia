#![allow(dead_code, unused_imports)]
//! Policy-carrying path classification (spec 268 §8).

use std::path::PathBuf;

use rsia_core::tools::shell::{
    Access, CommandPolicy, GIT_DIR_PROTECTED_ENTRIES, PROJECT_PROTECTED_DIRS,
    PROJECT_PROTECTED_FILES, PolicyFingerprint, PolicyPathKind, PolicyPathSet,
    changed_fingerprints, evaluable_writable_roots, legacy_changed_fingerprints,
};

fn set(temp: &tempfile::TempDir) -> PolicyPathSet {
    let data = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&data).expect("data root");
    std::fs::create_dir_all(&home).expect("home");
    PolicyPathSet::from_environment(&data, &home)
}

#[test]
fn a_write_below_the_data_root_is_a_policy_path() {
    let temp = tempfile::tempdir().expect("temp");
    let set = set(&temp);
    let path = temp.path().join("data/config.toml");
    assert_eq!(
        set.classifies(&path, Access::Write),
        PolicyPathKind::WritePolicyPath
    );
    assert_eq!(
        set.classifies(&path, Access::Read),
        PolicyPathKind::NotPolicy,
        "reading policy is not a policy write"
    );
}

#[test]
fn a_write_below_dot_ssh_is_a_policy_path() {
    let temp = tempfile::tempdir().expect("temp");
    let ssh = temp.path().join("home/.ssh");
    std::fs::create_dir_all(&ssh).expect("ssh dir");
    let set = set(&temp);
    assert_eq!(
        set.classifies(&ssh.join("config"), Access::Write),
        PolicyPathKind::WritePolicyPath
    );
}

#[test]
fn a_symlink_out_of_a_policy_root_is_not_a_policy_path() {
    let temp = tempfile::tempdir().expect("temp");
    let set = set(&temp);
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).expect("outside dir");
    let link = temp.path().join("data/link");
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, &link).expect("symlink");
    #[cfg(not(unix))]
    std::fs::create_dir_all(&outside).expect("outside dir");
    assert_eq!(
        set.classifies(&link.join("file"), Access::Write),
        PolicyPathKind::NotPolicy,
        "a symlink escape resolves to its real target"
    );
}

#[test]
fn a_normal_workspace_write_is_not_a_policy_path() {
    let temp = tempfile::tempdir().expect("temp");
    let set = set(&temp);
    let workspace = temp.path().join("workspace/src/main.rs");
    assert_eq!(
        set.classifies(&workspace, Access::Write),
        PolicyPathKind::NotPolicy
    );
}

#[test]
fn an_agent_write_to_a_policy_path_needs_confirmation() {
    use rsia_core::tools::shell::{CommandPolicy, RiskLevel, ShellOrigin, ShellRequest, evaluate};
    let temp = tempfile::tempdir().expect("temp");
    let data = temp.path().join("data");
    std::fs::create_dir_all(&data).expect("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let mut policy = CommandPolicy::new(
        vec![temp.path().to_path_buf()],
        vec![temp.path().to_path_buf()],
        Vec::new(),
    );
    policy.policy_paths = PolicyPathSet::from_environment(&data, &home);
    policy.origin = ShellOrigin::Agent;
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec![
            "touch".to_owned(),
            data.join("config.toml").to_string_lossy().into_owned(),
        ]),
        command: None,
        cwd: None,
        timeout_ms: None,
        escalate: None,
        wait_for_previous: false,
    };
    let plan = evaluate(&request, &policy, temp.path(), None).expect("evaluation");
    assert_eq!(plan.verdict.level, RiskLevel::Confirm);
    assert_eq!(plan.policy_writes.len(), 1);
    assert!(
        plan.verdict
            .rule_ids()
            .iter()
            .any(|rule| rule == "shell.policy_path.write")
    );
}

#[test]
fn a_request_cannot_choose_the_execution_backend() {
    let error =
        serde_json::from_value::<rsia_core::tools::shell::ShellRequest>(serde_json::json!({
            "argv": ["true"],
            "backend": "host"
        }))
        .expect_err("the request shape has no backend field");
    assert!(error.to_string().contains("unknown field"), "{error}");
}

#[test]
fn the_policy_baseline_covers_rule_files_but_not_runtime_state() {
    let temp = tempfile::tempdir().expect("a temp root");
    let data = temp.path().join(".rsia");
    std::fs::create_dir_all(data.join("workspaces/ws-1")).expect("workspace dir");
    std::fs::write(data.join("permissions.toml"), b"schema = 1\n").expect("user rules");
    std::fs::write(
        data.join("workspaces/ws-1/PERMISSIONS.toml"),
        b"schema = 1\n",
    )
    .expect("project rules");
    std::fs::write(data.join("daemon.log"), b"a runtime write").expect("a runtime file");
    let set = rsia_core::tools::shell::PolicyPathSet::baseline_from_environment(&data, temp.path());
    assert!(!set.roots().contains(&data));
    assert!(!set.roots().iter().any(|root| root.ends_with("daemon.log")));
    let baseline = set.fingerprints().expect("the baseline");
    assert!(
        baseline
            .iter()
            .any(|entry| entry.path.ends_with("permissions.toml"))
    );
    assert!(
        baseline
            .iter()
            .any(|entry| entry.path.ends_with("workspaces/ws-1/PERMISSIONS.toml"))
    );
    assert!(
        baseline
            .iter()
            .all(|entry| !entry.path.ends_with("daemon.log"))
    );
    // A project rule created after the baseline is still detected, because
    // the set is resolved again on every check (spec 325 §3.1.6).
    std::fs::create_dir_all(data.join("workspaces/ws-2")).expect("a new workspace dir");
    std::fs::write(
        data.join("workspaces/ws-2/PERMISSIONS.toml"),
        b"schema = 2\n",
    )
    .expect("a new project rule");
    let resolved = PolicyPathSet::baseline_from_environment(&data, temp.path());
    let current = resolved.fingerprints().expect("a fresh scan");
    assert_ne!(baseline, current);
    assert!(
        current
            .iter()
            .any(|entry| entry.path.ends_with("workspaces/ws-2/PERMISSIONS.toml")),
        "the new project rule is in the resolved set"
    );
}

#[test]
fn git_data_root_and_project_policy_paths_are_protected() {
    let temp = tempfile::tempdir().expect("temp");
    let data = temp.path().join("data");
    let home = temp.path().join("home");
    let root = temp.path().join("repo");
    std::fs::create_dir_all(&data).expect("data");
    std::fs::create_dir_all(home.join(".ssh")).expect("ssh");
    std::fs::create_dir_all(root.join(".git/hooks")).expect("hooks");
    std::fs::create_dir_all(root.join(".git/info")).expect("info");
    std::fs::create_dir_all(root.join(".git/objects")).expect("objects");
    std::fs::create_dir_all(root.join(".git/refs/heads")).expect("refs");
    std::fs::create_dir_all(root.join(".git/modules/sub/hooks")).expect("submodule git dir");
    std::fs::create_dir_all(root.join(".git/worktrees/wt/hooks")).expect("worktree git dir");
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::write(root.join(".git/config"), "[core]\n").expect("config");
    let set = set(&temp);
    let write_roots = vec![root.clone()];

    for protected in [
        root.join(".git"),
        root.join(".git/hooks/pre-commit"),
        root.join(".git/info/exclude"),
        root.join(".git/config"),
        root.join(".git/config.worktree"),
        root.join(".git/modules"),
        root.join(".git/modules/sub/config"),
        root.join(".git/modules/sub/hooks/pre-commit"),
        root.join(".git/worktrees"),
        root.join(".git/worktrees/wt/config"),
        root.join(".git/worktrees/wt/hooks/post-checkout"),
        root.join(".rsia/x"),
        root.join("AGENTS.md"),
        root.join("AGENTS_zh.md"),
        root.join("PERMISSIONS.toml"),
        root.join("config.toml"),
        data.join("state/x"),
        home.join(".ssh/id_ed25519"),
    ] {
        assert!(
            set.protects(&protected, &write_roots),
            "{} should be protected",
            protected.display()
        );
    }
    assert!(PROJECT_PROTECTED_FILES.contains(&"AGENTS.md"));
    assert!(!PROJECT_PROTECTED_DIRS.contains(&".git"));
    assert!(PROJECT_PROTECTED_DIRS.contains(&".rsia"));
    assert!(GIT_DIR_PROTECTED_ENTRIES.contains(&"hooks"));
    assert!(GIT_DIR_PROTECTED_ENTRIES.contains(&"info"));
    assert!(GIT_DIR_PROTECTED_ENTRIES.contains(&"config"));
    assert!(GIT_DIR_PROTECTED_ENTRIES.contains(&"config.worktree"));
}

#[test]
fn ordinary_workspace_paths_are_not_protected() {
    let temp = tempfile::tempdir().expect("temp");
    let root = temp.path().join("repo");
    std::fs::create_dir_all(root.join("src")).expect("src");
    std::fs::create_dir_all(root.join("target/debug")).expect("target/debug");
    std::fs::create_dir_all(root.join("docs")).expect("docs");
    std::fs::create_dir_all(root.join(".git/objects/ab")).expect("objects");
    std::fs::create_dir_all(root.join(".git/refs/heads")).expect("refs");
    std::fs::create_dir_all(root.join(".git/logs")).expect("logs");
    std::fs::create_dir_all(root.join(".git/worktrees/wt")).expect("worktrees");
    std::fs::create_dir_all(root.join(".git/modules/sub")).expect("submodule git dir");
    std::fs::create_dir_all(root.join(".git/hooksx")).expect("hooksx");
    std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    std::fs::write(root.join(".git/index"), b"").expect("index");
    std::fs::write(root.join(".git/objects/ab/cd"), b"").expect("object");
    std::fs::write(root.join(".git/refs/heads/main"), "abc\n").expect("ref");
    std::fs::write(root.join(".git/logs/HEAD"), b"").expect("reflog");
    std::fs::write(root.join(".git/worktrees/wt/HEAD"), "ref: refs/heads/wt\n").expect("wt HEAD");
    std::fs::write(root.join(".git/modules/sub/HEAD"), "ref: refs/heads/sub\n")
        .expect("submodule HEAD");
    std::fs::write(root.join(".git/config.bak"), b"").expect("config backup");
    let set = set(&temp);
    let write_roots = vec![root.clone()];

    for ordinary in [
        root.join("src/main.rs"),
        root.join("target/debug/x"),
        root.join("AGENTS.md.bak"),
        root.join("docs/AGENTS.md"),
        root.join("x.git"),
        // Git data entries are ordinary workspace data (spec 337 C1).
        root.join(".git/HEAD"),
        root.join(".git/index"),
        root.join(".git/objects/ab/cd"),
        root.join(".git/refs/heads/main"),
        root.join(".git/logs/HEAD"),
        root.join(".git/worktrees/wt/HEAD"),
        root.join(".git/modules/sub/HEAD"),
        root.join(".git/hooksx"),
        root.join(".git/config.bak"),
    ] {
        assert!(
            !set.protects(&ordinary, &write_roots),
            "{} should not be protected",
            ordinary.display()
        );
    }
}

#[test]
fn the_protected_fingerprint_covers_the_git_floor_constants() {
    let temp = tempfile::tempdir().expect("temp");
    let set = set(&temp);
    let roots: Vec<String> = set
        .roots()
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let digest = |material: serde_json::Value| {
        rsia_core::context::blob_of(rsia_core::context::canonical_json(&material).as_bytes())
            .as_str()
            .to_owned()
    };
    let with_floor = digest(serde_json::json!({
        "roots": roots,
        "project_protected_files": PROJECT_PROTECTED_FILES,
        "project_protected_dirs": PROJECT_PROTECTED_DIRS,
        "git_dir_protected_entries": GIT_DIR_PROTECTED_ENTRIES,
    }));
    let without_floor = digest(serde_json::json!({
        "roots": roots,
        "project_protected_files": PROJECT_PROTECTED_FILES,
        "project_protected_dirs": PROJECT_PROTECTED_DIRS,
    }));
    assert_eq!(set.protected_fingerprint(), with_floor);
    assert_ne!(
        set.protected_fingerprint(),
        without_floor,
        "the git floor list must take part in the protected fingerprint"
    );
}

#[test]
fn an_unresolvable_target_is_protected() {
    let temp = tempfile::tempdir().expect("temp");
    let set = set(&temp);
    let unresolvable = temp.path().join("missing-parent/file.txt");
    let write_roots: Vec<PathBuf> = Vec::new();
    assert!(set.protects(&unresolvable, &write_roots));
}

#[test]
fn the_integrity_check_receives_the_evaluable_writable_roots() {
    let temp = tempfile::tempdir().expect("temp");
    let workspace = temp.path().join("workspace");
    let extra = temp.path().join("extra");
    let external = temp.path().join("external");
    let scratch = temp.path().join("tmp").join("call-1");
    for directory in [&workspace, &extra, &external, &scratch] {
        std::fs::create_dir_all(directory).expect("a root");
    }
    let mut policy = CommandPolicy::new(
        vec![workspace.clone()],
        vec![
            workspace.clone(),
            extra.clone(),
            external.clone(),
            scratch.clone(),
        ],
        Vec::new(),
    );
    policy.temp_roots = vec![scratch.clone()];

    let roots = evaluable_writable_roots(&policy);
    assert!(roots.contains(&workspace), "{roots:?}");
    assert!(roots.contains(&extra), "{roots:?}");
    assert!(roots.contains(&external), "{roots:?}");
    assert!(
        !roots.contains(&scratch),
        "the private temp is not a store root"
    );
}

fn home_file(home: &std::path::Path, relative: &str, bytes: &[u8]) -> std::path::PathBuf {
    let path = home.join(relative);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).expect("parent dir");
    }
    std::fs::write(&path, bytes).expect("file");
    path
}

fn relative_paths(fingerprints: &[PolicyFingerprint], root: &std::path::Path) -> Vec<String> {
    let mut out: Vec<String> = fingerprints
        .iter()
        .map(|entry| {
            entry
                .path
                .strip_prefix(root)
                .unwrap_or(&entry.path)
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    out.sort();
    out
}

fn changed_paths(changed: &[PolicyFingerprint]) -> Vec<String> {
    changed
        .iter()
        .map(|entry| entry.path.to_string_lossy().replace('\\', "/"))
        .collect()
}

fn baseline_pair(temp: &tempfile::TempDir) -> (std::path::PathBuf, std::path::PathBuf) {
    let data = temp.path().join("data");
    let home = temp.path().join("home");
    std::fs::create_dir_all(&data).expect("data root");
    std::fs::create_dir_all(&home).expect("home");
    (data, home)
}

#[cfg(unix)]
fn set_modified(path: &std::path::Path, time: std::time::SystemTime) {
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .expect("open for mtime");
    file.set_modified(time).expect("set mtime");
}

#[test]
fn b01_a_baseline_ignores_an_mtime_only_rewrite() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let ssh = home_file(&home, ".ssh/config", b"Host example\n");
    let npmrc = home_file(&home, ".npmrc", b"//registry/\n");
    let set = PolicyPathSet::baseline_from_environment(&data, &home);
    let baseline = set.fingerprints().expect("baseline");

    #[cfg(unix)]
    set_modified(
        &ssh,
        std::time::SystemTime::now() + std::time::Duration::from_secs(5),
    );
    #[cfg(not(unix))]
    std::fs::write(&ssh, b"Host example\n").expect("rewrite");
    let touched = set.fingerprints().expect("after touch");
    assert!(
        changed_fingerprints(&baseline, touched).is_empty(),
        "an mtime-only rewrite is not a change"
    );

    std::fs::write(&ssh, b"Host example\n# rewritten\n").expect("rewrite content");
    std::fs::remove_file(&npmrc).expect("remove");
    let after = set.fingerprints().expect("after edit");
    let changed = changed_fingerprints(&baseline, after);
    let paths = changed_paths(&changed);
    assert!(
        paths.iter().any(|path| path.ends_with(".ssh/config")),
        "{paths:?}"
    );
    let removed = changed
        .iter()
        .find(|entry| entry.path.ends_with(".npmrc"))
        .expect("the removed file is reported");
    assert!(
        removed.digest.is_empty(),
        "a removed file has an empty digest"
    );
    assert_eq!(removed.size, 0);
}

#[test]
fn b02_a_baseline_reports_a_content_change_and_a_removed_file() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let ssh = home_file(&home, ".ssh/config", b"Host example\n");
    let netrc = home_file(&home, ".netrc", b"machine example\n");
    let set = PolicyPathSet::baseline_from_environment(&data, &home);
    let baseline = set.fingerprints().expect("baseline");
    std::fs::write(&ssh, b"Host example\n# changed bytes\n").expect("rewrite");
    std::fs::remove_file(&netrc).expect("remove");
    let changed = changed_fingerprints(&baseline, set.fingerprints().expect("after"));
    let paths = changed_paths(&changed);
    let mut sorted = paths.clone();
    sorted.sort();
    assert_eq!(paths, sorted, "the changed paths are sorted");
    assert_eq!(paths.len(), 2, "{paths:?}");
    for entry in &changed {
        assert!(
            !entry.digest.contains("Host") && !entry.digest.contains("machine"),
            "no file contents in a fingerprint"
        );
    }
}

#[test]
fn b03_a_same_size_same_mtime_rewrite_is_judged_by_content() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let netrc = home_file(&home, ".netrc", b"aaaa");
    let set = PolicyPathSet::baseline_from_environment(&data, &home);
    let baseline = set.fingerprints().expect("baseline");
    let original = std::fs::metadata(&netrc)
        .expect("metadata")
        .modified()
        .expect("mtime");

    std::fs::write(&netrc, b"bbbb").expect("same-size rewrite");
    #[cfg(unix)]
    set_modified(&netrc, original);
    let after = set.fingerprints().expect("after rewrite");
    let changed = changed_fingerprints(&baseline, after);
    assert_eq!(changed.len(), 1, "the content decides: {changed:?}");
    assert!(changed[0].path.ends_with(".netrc"));
    assert_ne!(changed[0].digest, baseline[0].digest);

    std::fs::write(&netrc, b"aaaa").expect("restore bytes");
    #[cfg(unix)]
    set_modified(&netrc, original);
    let restored = set.fingerprints().expect("after restore");
    assert!(
        changed_fingerprints(&baseline, restored).is_empty(),
        "the same bytes at the same mtime are unchanged"
    );
}

#[test]
fn b04_a_baseline_is_credentials_and_rule_files_without_volatile_state() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    home_file(&home, ".ssh/config", b"Host example\n");
    home_file(&home, ".ssh/id_ed25519", b"private key\n");
    home_file(&home, ".ssh/known_hosts", b"host key\n");
    home_file(&home, ".ssh/known_hosts.old", b"old host key\n");
    home_file(&home, ".ssh/id_ed25519.pub", b"public key\n");
    home_file(&home, ".docker/config.json", b"{}\n");
    home_file(&home, ".docker/buildx/activity", b"activity\n");
    home_file(&home, ".docker/buildx/refs/current", b"refs\n");
    home_file(&home, ".kube/config", b"apiVersion: v1\n");
    home_file(&home, ".npmrc", b"//registry/\n");
    home_file(&home, ".gitconfig", b"[core]\n");
    home_file(&home, ".config/git/config", b"[core]\n");
    home_file(&home, ".config/git/credentials", b"https://example\n");
    home_file(&home, ".config/rsia/x", b"state\n");
    home_file(&home, ".rsia/x", b"state\n");
    home_file(&home, ".gnupg/pubring.kbx", b"keyring\n");
    home_file(&home, ".gnupg/random_seed", b"seed\n");
    home_file(&home, ".gnupg/S.gpg-agent", b"socket\n");
    home_file(&home, ".gnupg/private-keys.lock", b"lock\n");
    home_file(&data, "permissions.toml", b"schema = 1\n");
    home_file(&data, "workspaces/ws-1/PERMISSIONS.toml", b"schema = 1\n");
    home_file(&data, "workspaces/ws-1/WORKSPACE.md", b"# workspace\n");

    let root = std::fs::canonicalize(temp.path()).expect("canonical temp");
    let set = PolicyPathSet::baseline_from_environment(&data, &home);
    let baseline = set.fingerprints().expect("baseline");
    let paths = relative_paths(&baseline, &root);
    assert_eq!(
        paths,
        vec![
            "data/permissions.toml".to_owned(),
            "data/workspaces/ws-1/PERMISSIONS.toml".to_owned(),
            "data/workspaces/ws-1/WORKSPACE.md".to_owned(),
            "home/.config/git/credentials".to_owned(),
            "home/.docker/config.json".to_owned(),
            "home/.gnupg/pubring.kbx".to_owned(),
            "home/.kube/config".to_owned(),
            "home/.npmrc".to_owned(),
            "home/.ssh/config".to_owned(),
            "home/.ssh/id_ed25519".to_owned(),
        ]
    );
}

#[test]
fn b05_a_volatile_file_is_still_a_write_policy_path() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let known_hosts = home_file(&home, ".ssh/known_hosts", b"host key\n");
    let buildx = home_file(&home, ".docker/buildx/activity", b"activity\n");
    let gitconfig = home_file(&home, ".gitconfig", b"[core]\n");
    let git_config = home_file(&home, ".config/git/config", b"[core]\n");

    let protected = PolicyPathSet::from_environment(&data, &home);
    for path in [&known_hosts, &gitconfig, &git_config] {
        assert_eq!(
            protected.classifies(path, Access::Write),
            PolicyPathKind::WritePolicyPath,
            "{} is still write-protected",
            path.display()
        );
    }
    // `~/.docker` is not a write-protection root: the gate's credential set
    // and the sandbox ruleset deny it, and both are unchanged by the baseline
    // exclusion (spec 325 §3.1.5).
    assert_eq!(
        protected.classifies(&buildx, Access::Write),
        PolicyPathKind::NotPolicy
    );

    let baseline = PolicyPathSet::baseline_from_environment(&data, &home);
    for excluded in [".gitconfig", ".config/rsia", ".rsia"] {
        assert!(
            !baseline.roots().iter().any(|root| root.ends_with(excluded)),
            "{excluded} is not a baseline root"
        );
    }
}

#[test]
fn b06_a_baseline_root_created_after_the_freeze_is_reported_as_new() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let set = PolicyPathSet::baseline_from_environment(&data, &home);
    let baseline = set.fingerprints().expect("baseline");
    assert!(baseline.is_empty(), "{baseline:?}");

    home_file(&home, ".kube/config", b"apiVersion: v1\n");
    home_file(&data, "permissions.toml", b"schema = 1\n");
    let resolved = PolicyPathSet::baseline_from_environment(&data, &home);
    let current = resolved.fingerprints().expect("after creation");
    let changed = changed_fingerprints(&baseline, current);
    let paths = changed_paths(&changed);
    assert!(
        paths.iter().any(|path| path.ends_with(".kube/config")),
        "{paths:?}"
    );
    assert!(
        paths.iter().any(|path| path.ends_with("permissions.toml")),
        "{paths:?}"
    );
}

#[test]
fn b07_a_legacy_baseline_keeps_the_home_policy_set() {
    let temp = tempfile::tempdir().expect("temp");
    let (data, home) = baseline_pair(&temp);
    let known_hosts = home_file(&home, ".ssh/known_hosts", b"host key\n");
    home_file(&home, ".gitconfig", b"[core]\n");
    home_file(&home, ".config/rsia/x", b"state\n");
    home_file(&home, ".rsia/x", b"state\n");
    home_file(&data, "permissions.toml", b"schema = 1\n");
    home_file(&data, "workspaces/ws-1/PERMISSIONS.toml", b"schema = 1\n");

    let set = PolicyPathSet::legacy_baseline_from_environment(&data, &home);
    for relative in [".gitconfig", ".config/rsia", ".rsia"] {
        assert!(
            set.roots().iter().any(|root| root.ends_with(relative)),
            "{relative} is a legacy baseline root"
        );
    }
    let baseline = set.fingerprints().expect("baseline");
    let paths = changed_paths(&baseline);
    assert!(
        paths.iter().any(|path| path.ends_with("known_hosts")),
        "{paths:?}"
    );
    assert!(
        paths.iter().any(|path| path.ends_with(".gitconfig")),
        "{paths:?}"
    );
    assert!(
        paths
            .iter()
            .any(|path| path.ends_with("workspaces/ws-1/PERMISSIONS.toml")),
        "{paths:?}"
    );

    // The reuse cache returns the recorded digest while (size, mtime) match.
    let mut marked = baseline.clone();
    let index = marked
        .iter()
        .position(|entry| entry.path.ends_with(".ssh/known_hosts"))
        .expect("the host key entry");
    marked[index].digest = "recorded".to_owned();
    let reused = set.fingerprints_reusing(&marked).expect("reused scan");
    let entry = reused
        .iter()
        .find(|entry| entry.path.ends_with(".ssh/known_hosts"))
        .expect("the host key entry");
    assert_eq!(entry.digest, "recorded");

    // A metadata-only rewrite counts as a change under the legacy rule.
    #[cfg(unix)]
    set_modified(
        &known_hosts,
        std::time::SystemTime::now() + std::time::Duration::from_secs(5),
    );
    let after = set.fingerprints().expect("after touch");
    let changed = legacy_changed_fingerprints(&baseline, after);
    assert!(
        changed_paths(&changed)
            .iter()
            .any(|path| path.ends_with(".ssh/known_hosts")),
        "{changed:?}"
    );
}

#[test]
fn an_extra_protected_file_is_protected_exactly_and_not_by_subtree() {
    let temp = tempfile::tempdir().expect("temp");
    let workspace = temp.path().join("workspace");
    let debug = workspace.join("target/debug");
    std::fs::create_dir_all(&debug).expect("debug dir");
    let binary = debug.join("rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let canonical = std::fs::canonicalize(&binary).expect("canonical binary");
    let workspace = std::fs::canonicalize(&workspace).expect("canonical workspace");
    let set = set(&temp).with_extra_protected_file(canonical.clone());
    let write_roots = [workspace.clone()];
    assert!(set.protects(&canonical, &write_roots));
    assert!(
        !set.protects(&debug.join("other"), &write_roots),
        "a sibling of the extra file stays ordinary"
    );
    assert!(
        !set.protects(&debug, &write_roots),
        "the parent directory is not covered"
    );
    assert!(
        !set.protects(&workspace.join("target"), &write_roots),
        "the ancestor directory is not covered"
    );
}

#[test]
fn an_extra_protected_file_is_not_a_policy_write_path() {
    let temp = tempfile::tempdir().expect("temp");
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let binary = workspace.join("rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let canonical = std::fs::canonicalize(&binary).expect("canonical binary");
    let set = set(&temp).with_extra_protected_file(canonical.clone());
    assert_eq!(
        set.extra_protected_files(),
        std::slice::from_ref(&canonical)
    );
    assert!(
        !set.roots().contains(&canonical),
        "the extra file is not a policy root"
    );
    assert_eq!(
        set.classifies(&canonical, Access::Write),
        PolicyPathKind::NotPolicy
    );
}

#[test]
fn the_protected_fingerprint_covers_extra_protected_files_only_when_present() {
    let temp = tempfile::tempdir().expect("temp");
    let empty = set(&temp);
    let workspace = temp.path().join("workspace");
    std::fs::create_dir_all(&workspace).expect("workspace");
    let binary = workspace.join("rsia");
    std::fs::write(&binary, b"binary").expect("binary");
    let canonical = std::fs::canonicalize(&binary).expect("canonical binary");
    let with_extra = empty.clone().with_extra_protected_file(canonical.clone());
    let roots: Vec<String> = empty
        .roots()
        .iter()
        .map(|path| path.to_string_lossy().into_owned())
        .collect();
    let digest = |material: serde_json::Value| {
        rsia_core::context::blob_of(rsia_core::context::canonical_json(&material).as_bytes())
            .as_str()
            .to_owned()
    };
    let base = digest(serde_json::json!({
        "roots": roots,
        "project_protected_files": PROJECT_PROTECTED_FILES,
        "project_protected_dirs": PROJECT_PROTECTED_DIRS,
        "git_dir_protected_entries": GIT_DIR_PROTECTED_ENTRIES,
    }));
    assert_eq!(empty.protected_fingerprint(), base);
    let with_key = digest(serde_json::json!({
        "roots": roots,
        "project_protected_files": PROJECT_PROTECTED_FILES,
        "project_protected_dirs": PROJECT_PROTECTED_DIRS,
        "git_dir_protected_entries": GIT_DIR_PROTECTED_ENTRIES,
        "extra_protected_files": [canonical.to_string_lossy().into_owned()],
    }));
    assert_eq!(with_extra.protected_fingerprint(), with_key);
    assert_ne!(with_extra.protected_fingerprint(), base);
}
