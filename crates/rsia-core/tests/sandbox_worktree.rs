//! Worktree metadata layout parsing and sandbox read-root alignment (spec 303).

use std::path::{Component, Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::ruleset::git_worktree_layout;
use rsia_core::sandbox::{
    EnvView, NetworkEgress, PathAccess, RuleSet, SandboxConfig, SandboxPaths,
};
use rsia_protocol::{RootMode, SandboxMode};

fn write_file(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn canonical(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap()
}

fn relative(from_dir: &Path, to: &Path) -> String {
    let from: Vec<_> = from_dir.components().collect();
    let to: Vec<_> = to.components().collect();
    let mut shared = 0;
    while shared < from.len() && shared < to.len() && from[shared] == to[shared] {
        shared += 1;
    }
    let mut relative = PathBuf::new();
    for _ in shared..from.len() {
        relative.push("..");
    }
    for component in &to[shared..] {
        if let Component::Normal(part) = component {
            relative.push(part);
        }
    }
    relative.to_string_lossy().into_owned()
}

struct WorktreeFixture {
    root: PathBuf,
    gitdir: PathBuf,
    common: PathBuf,
}

fn worktree_fixture(base: &Path) -> WorktreeFixture {
    let base = canonical(base);
    let main = base.join("main");
    let common = main.join(".git");
    let gitdir = common.join("worktrees").join("wt");
    let root = base.join("wt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", gitdir.display()),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", root.join(".git").display()),
    );
    write_file(&gitdir.join("commondir"), "../..\n");
    WorktreeFixture {
        root: canonical(&root),
        gitdir: canonical(&gitdir),
        common: canonical(&common),
    }
}

#[test]
fn a_worktree_pointer_file_resolves_gitdir_and_commondir_through_relative_paths() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let main = base.join("main");
    let common = main.join(".git");
    let gitdir = common.join("worktrees").join("wt");
    let root = base.join("wt");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(
        &root.join(".git"),
        &format!("  gitdir: {} \r\ntrailing junk\n", relative(&root, &gitdir)),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", relative(&gitdir, &root.join(".git"))),
    );
    write_file(&gitdir.join("commondir"), "  ../..  \n");

    let layout = git_worktree_layout(&root).expect("a valid worktree layout");
    let root = canonical(&root);
    assert_eq!(layout.dotgit_file, root.join(".git"));
    assert_eq!(layout.gitdir, canonical(&gitdir));
    assert_eq!(layout.common_dir, Some(canonical(&common)));
}

#[test]
fn a_directory_dotgit_is_not_a_worktree_layout() {
    let temp = tempfile::tempdir().unwrap();
    let root = canonical(temp.path());
    std::fs::create_dir_all(root.join(".git")).unwrap();
    assert!(git_worktree_layout(&root).is_none());

    let empty = tempfile::tempdir().unwrap();
    assert!(git_worktree_layout(&canonical(empty.path())).is_none());

    let blank = tempfile::tempdir().unwrap();
    let root = canonical(blank.path());
    write_file(&root.join(".git"), "gitdir:\n");
    assert!(git_worktree_layout(&root).is_none());
}

#[test]
fn a_symlinked_dotgit_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    let mirror = tempfile::tempdir().unwrap();
    let link_root = canonical(mirror.path());
    std::os::unix::fs::symlink(fixture.root.join(".git"), link_root.join(".git")).unwrap();
    assert!(git_worktree_layout(&link_root).is_none());

    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    let commondir_target = fixture.common.join("commondir-target");
    std::fs::create_dir_all(&commondir_target).unwrap();
    let real = fixture.gitdir.join("commondir");
    std::fs::remove_file(&real).unwrap();
    std::os::unix::fs::symlink(&commondir_target, &real).unwrap();
    assert!(git_worktree_layout(&fixture.root).is_none());
}

#[test]
fn an_overlong_nul_or_malformed_pointer_line_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());

    let overlong = "a".repeat(4097);
    write_file(&fixture.root.join(".git"), &format!("gitdir: {overlong}\n"));
    assert!(git_worktree_layout(&fixture.root).is_none());

    write_file(&fixture.root.join(".git"), "gitdir: /tmp/bad\0path\n");
    assert!(git_worktree_layout(&fixture.root).is_none());

    write_file(&fixture.root.join(".git"), "gitdir /tmp/bad\n");
    assert!(git_worktree_layout(&fixture.root).is_none());

    std::fs::write(fixture.root.join(".git"), b"gitdir: \xff\xfe\n").unwrap();
    assert!(git_worktree_layout(&fixture.root).is_none());

    write_file(
        &fixture.root.join(".git"),
        "gitdir: /definitely/not/a/real/worktree/dir\n",
    );
    assert!(git_worktree_layout(&fixture.root).is_none());

    write_file(&fixture.root.join(".git"), "gitdir: ../elsewhere\n");
    std::fs::create_dir_all(fixture.root.parent().unwrap().join("elsewhere")).unwrap();
    assert!(git_worktree_layout(&fixture.root).is_none());
}

#[test]
fn a_missing_or_mismatched_backlink_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    write_file(&fixture.gitdir.join("config"), "[core]\n\tbare = false\n");
    std::fs::remove_file(fixture.gitdir.join("gitdir")).unwrap();
    assert!(git_worktree_layout(&fixture.root).is_none());

    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    let other = fixture.root.parent().unwrap().join("other/.git");
    write_file(
        &fixture.gitdir.join("gitdir"),
        &format!("{}\n", other.display()),
    );
    write_file(
        &fixture.gitdir.join("config"),
        &format!("[core]\n\tworktree = {}\n", fixture.root.display()),
    );
    assert!(git_worktree_layout(&fixture.root).is_none());

    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    let real = fixture.gitdir.join("gitdir");
    std::fs::remove_file(&real).unwrap();
    std::os::unix::fs::symlink(fixture.root.join(".git"), &real).unwrap();
    assert!(git_worktree_layout(&fixture.root).is_none());
}

#[test]
fn a_submodule_config_worktree_backlink_is_accepted() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let super_root = base.join("super");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(&root.join(".git"), "gitdir: ../.git/modules/sub\n");
    write_file(
        &gitdir.join("config"),
        &format!(
            "[core]\n\trepositoryformatversion = 0\n\tworktree = {}\n",
            relative(&gitdir, &root)
        ),
    );
    let layout = git_worktree_layout(&root).expect("a submodule layout");
    assert_eq!(layout.gitdir, canonical(&gitdir));
    assert_eq!(layout.common_dir, None);

    let super_root = base.join("super2");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/a/modules/b");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", relative(&root, &gitdir)),
    );
    write_file(
        &gitdir.join("config"),
        &format!("[core]\n\tworktree = {}\n", relative(&gitdir, &root)),
    );
    let layout = git_worktree_layout(&root).expect("a nested submodule layout");
    assert_eq!(layout.common_dir, None);

    let super_root = base.join("super3");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(&root.join(".git"), "gitdir: ../.git/modules/sub\n");
    write_file(
        &gitdir.join("config"),
        &format!("[CORE]\n\tWorktree = \"{}\"\n", relative(&gitdir, &root)),
    );
    assert!(git_worktree_layout(&root).is_some());
}

#[test]
fn a_commondir_outside_the_worktrees_shape_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    write_file(&fixture.gitdir.join("commondir"), "../..\n");
    // Backlink is valid, but `gitdir` is not directly under `<common>/worktrees`.
    let nested_gitdir = fixture.common.join("worktrees/a/b");
    std::fs::create_dir_all(&nested_gitdir).unwrap();
    write_file(
        &nested_gitdir.join("gitdir"),
        &format!("{}\n", fixture.root.join(".git").display()),
    );
    write_file(&nested_gitdir.join("commondir"), "../../..\n");
    write_file(
        &fixture.root.join(".git"),
        &format!("gitdir: {}\n", relative(&fixture.root, &nested_gitdir)),
    );
    assert!(git_worktree_layout(&fixture.root).is_none());
}

#[test]
fn a_missing_commondir_without_the_modules_shape_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let root = base.join("wt");
    let gitdir = base.join("gitdir");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", relative(&root, &gitdir)),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", relative(&gitdir, &root.join(".git"))),
    );
    assert!(git_worktree_layout(&root).is_none());
}

#[test]
fn a_commondir_that_is_missing_or_malformed_is_ignored_without_a_false_positive() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    write_file(&fixture.gitdir.join("commondir"), &"a".repeat(4097));
    assert!(git_worktree_layout(&fixture.root).is_none());

    write_file(&fixture.gitdir.join("commondir"), ".\0x\n");
    assert!(git_worktree_layout(&fixture.root).is_none());

    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let super_root = base.join("super");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(&root.join(".git"), "gitdir: ../.git/modules/sub\n");
    write_file(
        &gitdir.join("config"),
        &format!("[core]\n\tworktree = {}\n", relative(&gitdir, &root)),
    );
    let layout = git_worktree_layout(&root).expect("submodule layout has no commondir");
    assert_eq!(layout.common_dir, None);
}

#[test]
fn the_config_fallback_is_bounded_and_ignores_other_sections() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let super_root = base.join("super");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(&root.join(".git"), "gitdir: ../.git/modules/sub\n");
    let config = gitdir.join("config");
    write_file(
        &config,
        &format!("[core]\n\tworktree = {}\n", relative(&gitdir, &root)),
    );

    let mut oversized = std::fs::read_to_string(&config).unwrap();
    oversized.push_str(&"# padding\n".repeat(70 * 1024 / 9));
    write_file(&config, &oversized);
    assert!(git_worktree_layout(&root).is_none());

    write_file(
        &config,
        &format!(
            "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\tworktree = {}\n",
            relative(&gitdir, &root)
        ),
    );
    assert!(git_worktree_layout(&root).is_none());

    write_file(
        &config,
        &format!(
            "[core]\n\tworktree = {}\n\tworktree = {}\n",
            relative(&gitdir, &base.join("wrong")),
            relative(&gitdir, &root)
        ),
    );
    assert!(git_worktree_layout(&root).is_some());
}

#[test]
fn a_relative_backlink_resolves_against_the_gitdir_not_the_root() {
    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    let main = fixture.common.parent().unwrap();
    write_file(
        &fixture.gitdir.join("gitdir"),
        &format!("{}\n", relative(main, &fixture.root.join(".git"))),
    );
    assert!(git_worktree_layout(&fixture.root).is_none());

    let temp = tempfile::tempdir().unwrap();
    let fixture = worktree_fixture(temp.path());
    write_file(
        &fixture.gitdir.join("gitdir"),
        &format!(
            "{}\n",
            relative(&fixture.gitdir, &fixture.root.join(".git"))
        ),
    );
    assert!(git_worktree_layout(&fixture.root).is_some());
}

fn run_git(cwd: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .env("GIT_AUTHOR_NAME", "Test")
        .env("GIT_AUTHOR_EMAIL", "test@example.com")
        .env("GIT_COMMITTER_NAME", "Test")
        .env("GIT_COMMITTER_EMAIL", "test@example.com")
        .status()
        .expect("git runs");
    assert!(status.success(), "git {args:?} failed in {cwd:?}");
}

#[test]
fn the_parser_accepts_a_real_git_worktree_layout() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let main = base.join("main");
    std::fs::create_dir_all(&main).unwrap();
    run_git(&main, &["init", "-q"]);
    write_file(&main.join("README.md"), "hello\n");
    run_git(&main, &["add", "README.md"]);
    run_git(&main, &["commit", "-q", "-m", "initial"]);
    let wt = base.join("wt");
    run_git(
        &main,
        &["worktree", "add", "-q", wt.to_str().unwrap(), "-b", "wt"],
    );

    let layout = git_worktree_layout(&wt).expect("real git worktree layout");
    assert_eq!(layout.common_dir, Some(canonical(&main.join(".git"))));
    assert!(
        layout
            .gitdir
            .starts_with(canonical(&main.join(".git/worktrees")))
    );
}

struct FakeEnv {
    home: PathBuf,
    path: Vec<PathBuf>,
    vars: Vec<(String, PathBuf)>,
}

impl EnvView for FakeEnv {
    fn var_os(&self, name: &str) -> Option<std::ffi::OsString> {
        self.vars
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone().into())
    }

    fn home(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        self.path.clone()
    }
}

fn env_with_home(home: PathBuf) -> FakeEnv {
    FakeEnv {
        home,
        path: Vec::new(),
        vars: Vec::new(),
    }
}

fn base_config() -> SandboxConfig {
    SandboxConfig {
        network_egress: NetworkEgress::Deny,
        ..SandboxConfig::default()
    }
}

fn build_without_external(
    config: &SandboxConfig,
    workspace: &Path,
    mode: SandboxMode,
    base: &Path,
    env: &FakeEnv,
) -> RuleSet {
    let roots = vec![WorkspaceRoot {
        path: workspace.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let paths = SandboxPaths {
        data_root: base.join("data"),
        socket: base.join("data/sock"),
    };
    RuleSet::build(config, &roots, mode, &paths, env).unwrap()
}

#[test]
fn a_worktree_workspace_adds_gitdir_and_common_dir_as_read_roots() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let fixture = worktree_fixture(&base);
    write_file(
        &fixture.common.parent().unwrap().join("working-file"),
        "main worktree\n",
    );
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);

    let set = build_without_external(
        &base_config(),
        &fixture.root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(set.read.contains(&fixture.gitdir));
    assert!(set.read.contains(&fixture.common));
    assert_eq!(set.write, vec![fixture.root.clone()]);
    assert_eq!(set.access(&fixture.gitdir), PathAccess::Read);
    assert_eq!(set.access(&fixture.common.join("config")), PathAccess::Read);
    let main_tree = fixture.common.parent().unwrap();
    assert!(!set.read.contains(&main_tree.to_path_buf()));
    assert_eq!(
        set.access(&main_tree.join("working-file")),
        PathAccess::None
    );
    let unique: std::collections::HashSet<_> = set.read.iter().collect();
    assert_eq!(
        unique.len(),
        set.read.len(),
        "read roots must be deduplicated"
    );
}

#[test]
fn a_forged_pointer_adds_no_read_root() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let root = base.join("wt");
    let evil = base.join("evil");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&evil).unwrap();
    write_file(&root.join(".git"), "gitdir: ../evil\n");
    write_file(&evil.join("marker"), "not metadata\n");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);

    let set = build_without_external(
        &base_config(),
        &root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(!set.read.contains(&evil));
    assert_eq!(set.access(&evil.join("marker")), PathAccess::None);
    assert_eq!(set.access(&root), PathAccess::Write);
}

#[test]
fn a_layout_target_hitting_a_forbidden_path_is_rejected() {
    // 1. A credential path as `common_dir`.
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let home = base.join("home");
    let ssh = home.join(".ssh");
    std::fs::create_dir_all(ssh.join("worktrees/wt")).unwrap();
    write_file(&ssh.join("config"), "ssh config\n");
    let root = base.join("wt");
    let gitdir = ssh.join("worktrees/wt");
    std::fs::create_dir_all(&root).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", gitdir.display()),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", root.join(".git").display()),
    );
    write_file(&gitdir.join("commondir"), "../..\n");
    let env = env_with_home(home.clone());
    let set = build_without_external(
        &base_config(),
        &root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(!set.read.contains(&ssh));
    assert!(!set.read.contains(&canonical(&gitdir)));
    assert_eq!(set.access(&ssh.join("config")), PathAccess::Denied);

    // 2. The data root as `common_dir`.
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let data = base.join("data");
    let gitdir = data.join("worktrees/wt");
    std::fs::create_dir_all(&gitdir).unwrap();
    let root = base.join("wt");
    std::fs::create_dir_all(&root).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", gitdir.display()),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", root.join(".git").display()),
    );
    write_file(&gitdir.join("commondir"), "../..\n");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);
    let set = build_without_external(
        &base_config(),
        &root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(!set.read.contains(&data));
    assert!(!set.read.contains(&canonical(&gitdir)));

    // 3. `$HOME` itself as `common_dir`.
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let home = base.join("home");
    let gitdir = home.join("worktrees/wt");
    std::fs::create_dir_all(&gitdir).unwrap();
    let root = base.join("wt");
    std::fs::create_dir_all(&root).unwrap();
    write_file(
        &root.join(".git"),
        &format!("gitdir: {}\n", gitdir.display()),
    );
    write_file(
        &gitdir.join("gitdir"),
        &format!("{}\n", root.join(".git").display()),
    );
    write_file(&gitdir.join("commondir"), "../..\n");
    let env = env_with_home(home.clone());
    let set = build_without_external(
        &base_config(),
        &root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(!set.read.contains(&home));
    assert!(!set.read.contains(&canonical(&gitdir)));
}

#[test]
fn a_read_only_workspace_worktree_still_gets_external_git_metadata() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let fixture = worktree_fixture(&base);
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);

    let set = build_without_external(
        &base_config(),
        &fixture.root,
        SandboxMode::ReadOnly,
        &base,
        &env,
    );
    assert!(set.write.is_empty());
    assert!(set.read.contains(&fixture.gitdir));
    assert!(set.read.contains(&fixture.common));
    assert_eq!(set.access(&fixture.gitdir), PathAccess::Read);
}

#[test]
fn git_metadata_inside_gitdir_and_common_dir_is_readable_without_enumeration() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let fixture = worktree_fixture(&base);
    write_file(&fixture.common.join("shallow"), "deadbeef\n");
    write_file(&fixture.common.join("reftable/tables.list"), "table\n");
    write_file(&fixture.common.join("modules/sub/file"), "module\n");
    write_file(&fixture.gitdir.join("index"), "index\n");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);
    let set = build_without_external(
        &base_config(),
        &fixture.root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    for path in [
        fixture.common.join("shallow"),
        fixture.common.join("reftable/tables.list"),
        fixture.common.join("modules/sub/file"),
        fixture.gitdir.join("index"),
    ] {
        assert_eq!(set.access(&path), PathAccess::Read, "{}", path.display());
    }
}

#[test]
fn an_extra_write_path_worktree_adds_its_metadata_read_roots() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let fixture = worktree_fixture(&base);
    let workspace = base.join("ws");
    std::fs::create_dir_all(&workspace).unwrap();
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);
    let config = SandboxConfig {
        extra_write_paths: vec![fixture.root.clone()],
        ..base_config()
    };

    let set = build_without_external(
        &config,
        &workspace,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(set.read.contains(&fixture.gitdir));
    assert!(set.read.contains(&fixture.common));
    assert!(set.write.contains(&fixture.root));
    assert_eq!(set.access(&fixture.root), PathAccess::Write);

    let read_only = build_without_external(&config, &workspace, SandboxMode::ReadOnly, &base, &env);
    assert!(read_only.write.is_empty());
    assert!(!read_only.read.contains(&fixture.gitdir));
    assert!(!read_only.read.contains(&fixture.common));
}

#[test]
fn a_submodule_workspace_root_gets_its_module_gitdir_read_root() {
    let temp = tempfile::tempdir().unwrap();
    let base = canonical(temp.path());
    let super_root = base.join("super");
    let root = super_root.join("sub");
    let gitdir = super_root.join(".git/modules/sub");
    std::fs::create_dir_all(&root).unwrap();
    std::fs::create_dir_all(&gitdir).unwrap();
    write_file(&root.join(".git"), "gitdir: ../.git/modules/sub\n");
    write_file(
        &gitdir.join("config"),
        &format!("[core]\n\tworktree = {}\n", relative(&gitdir, &root)),
    );
    write_file(&gitdir.join("HEAD"), "ref: refs/heads/main\n");
    let home = base.join("home");
    std::fs::create_dir_all(&home).unwrap();
    let env = env_with_home(home);

    let set = build_without_external(
        &base_config(),
        &root,
        SandboxMode::WorkspaceWrite,
        &base,
        &env,
    );
    assert!(set.read.contains(&canonical(&gitdir)));
    assert_eq!(
        set.access(&canonical(&gitdir).join("HEAD")),
        PathAccess::Read
    );
}
