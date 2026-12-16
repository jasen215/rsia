#![allow(dead_code, unused_imports)]
//! The single home-credential source (spec 231, extended by spec 233).

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    CREDENTIAL_PATHS, PathAccess as RulePathAccess, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, RuleAuthor, RuleEnvironment, RuleValidationError,
    validate_rule,
};
use rsia_core::sandbox::{DenyKind, EnvView, PathAccess, RuleSet, SandboxConfig, SandboxPaths};
use rsia_core::tools::policy::PathDenySet;
use rsia_protocol::{PermissionRuleId, RootMode, SandboxMode, Timestamp};

/// Every expected row, with the shape the fixture must create for it.
///
/// One table, not three: membership, the created tree, and the expected
/// `DenyKind` all read from here, so a new row is one edit.
const EXPECTED: &[(&str, DenyKind)] = &[
    (".ssh", DenyKind::Dir),
    (".aws", DenyKind::Dir),
    (".config/gcloud", DenyKind::Dir),
    (".netrc", DenyKind::File),
    (".git-credentials", DenyKind::File),
    (".cargo/credentials", DenyKind::File),
    (".cargo/credentials.toml", DenyKind::File),
    (".gnupg", DenyKind::Dir),
    (".docker", DenyKind::Dir),
    (".kube", DenyKind::Dir),
    (".config/gh/hosts.yml", DenyKind::File),
    (".npmrc", DenyKind::File),
    (".pypirc", DenyKind::File),
    (".config/git/credentials", DenyKind::File),
    (".terraform.d/credentials.tfrc.json", DenyKind::File),
];

/// Create `relative` under `home` with the shape `kind` describes.
fn create_entry(home: &Path, relative: &str, kind: DenyKind) {
    let target = home.join(relative);
    match kind {
        DenyKind::Dir => fs::create_dir_all(&target).unwrap(),
        DenyKind::File => {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, b"token").unwrap();
        }
    }
}

#[test]
fn credential_paths_cover_the_known_home_credentials() {
    for (expected, _) in EXPECTED {
        assert!(
            CREDENTIAL_PATHS.contains(expected),
            "CREDENTIAL_PATHS is missing {expected}"
        );
    }
    // The table may hold a row this list does not: the expectation pins the
    // rows a reader must find, not the table's size (spec 233 AC-1).
}

struct FakeEnv {
    home: PathBuf,
}

impl EnvView for FakeEnv {
    fn var_os(&self, _name: &str) -> Option<std::ffi::OsString> {
        None
    }

    fn home(&self) -> Option<PathBuf> {
        Some(self.home.clone())
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

struct NoHomeEnv;

impl EnvView for NoHomeEnv {
    fn var_os(&self, _name: &str) -> Option<std::ffi::OsString> {
        None
    }

    fn home(&self) -> Option<PathBuf> {
        None
    }

    fn path_entries(&self) -> Vec<PathBuf> {
        Vec::new()
    }
}

fn single_rule(path: PathBuf) -> PermissionRule {
    PermissionRule {
        id: PermissionRuleId::new(),
        effect: PermissionEffect::Allow,
        matcher: PermissionMatcher::Path {
            path,
            access: RulePathAccess::Read,
        },
        scope: PermissionScope::User,
        created_at: Timestamp::from_millis(1),
        created_by: RuleAuthor::User,
        source_session: None,
        expires_at: None,
    }
}

/// A ruleset over one writable workspace root, and the data root it denies.
///
/// `home` is `None` for the no-home case a container or a service account
/// produces.
fn ruleset_for(root: &Path, home: Option<&Path>) -> (RuleSet, PathBuf) {
    let rw = root.join("rw");
    fs::create_dir_all(&rw).unwrap();
    let data_root = root.join("data");
    // A deny entry is kept only when its path exists, so the helper materializes
    // the one data-root directory the tests assert on.
    fs::create_dir_all(data_root.join("secrets")).unwrap();
    let paths = SandboxPaths {
        data_root: data_root.clone(),
        socket: data_root.join("run/daemon.sock"),
    };
    let env: &dyn EnvView = match home {
        Some(home) => &FakeEnv {
            home: home.to_path_buf(),
        },
        None => &NoHomeEnv,
    };
    let set = RuleSet::build(
        &SandboxConfig::default(),
        &[WorkspaceRoot {
            path: rw,
            mode: RootMode::Rw,
            primary: true,
        }],
        SandboxMode::WorkspaceWrite,
        &paths,
        env,
    )
    .unwrap();
    (set, data_root)
}

#[test]
fn every_credential_path_is_denied_and_forbidden() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    for (relative, kind) in EXPECTED {
        create_entry(&home, relative, *kind);
    }

    let (set, data_root) = ruleset_for(root.path(), Some(&home));
    let rule_env = RuleEnvironment {
        data_root: &data_root,
        home: Some(&home),
        workspace_roots: &[],
    };
    let deny_set = PathDenySet::from_environment(&data_root, Some(&home));

    for (relative, kind) in EXPECTED {
        let target = home.join(relative);
        let canonical = fs::canonicalize(&target).unwrap();
        assert_eq!(set.access(&target), PathAccess::Denied, "{relative}");
        let entry = set
            .deny
            .iter()
            .find(|entry| entry.path == canonical)
            .unwrap_or_else(|| panic!("{relative} has no deny entry"));
        assert_eq!(entry.kind, *kind, "{relative}");
        assert!(
            deny_set.denies(&canonical),
            "{relative} escapes the hardline PathDenySet"
        );
        let error = validate_rule(&single_rule(target.clone()), &rule_env)
            .expect_err("a rule covering a credential path");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{relative}: {error:?}"
        );
    }
}

#[test]
fn a_directory_entry_denies_the_whole_tree() {
    const INSIDE: &[&str] = &[
        ".docker/config.json",
        ".docker/.token_seed",
        ".docker/contexts/meta/1.json",
        ".gnupg/private-keys-v1.d/KEY",
        ".kube/config",
    ];

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    for relative in INSIDE {
        let target = home.join(relative);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(&target, b"token").unwrap();
    }

    let (set, data_root) = ruleset_for(root.path(), Some(&home));
    let deny_set = PathDenySet::from_environment(&data_root, Some(&home));

    for relative in INSIDE {
        let target = fs::canonicalize(home.join(relative)).unwrap();
        assert_eq!(set.access(&target), PathAccess::Denied, "{relative}");
        assert!(deny_set.denies(&target), "{relative}");
    }
}

#[test]
fn a_missing_credential_path_adds_no_deny_entry() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    fs::create_dir_all(home.join(".ssh")).unwrap();

    let (set, _data_root) = ruleset_for(root.path(), Some(&home));

    // A mask over a path that does not exist would fail or create it, so an
    // absent row must contribute nothing at all.
    let ssh = fs::canonicalize(home.join(".ssh")).unwrap();
    assert!(set.deny.iter().any(|entry| entry.path == ssh));
    for (relative, _) in EXPECTED {
        if *relative == ".ssh" {
            continue;
        }
        assert!(
            !set.deny.iter().any(|entry| entry.path.ends_with(relative)),
            "{relative} produced a deny entry while absent"
        );
    }
    // A child that does not exist is still denied through the directory entry.
    assert_eq!(set.access(&ssh.join("id_rsa")), PathAccess::Denied);
}

#[test]
fn a_ruleset_without_a_home_has_no_credential_entries() {
    let root = tempfile::tempdir().unwrap();
    let (set, data_root) = ruleset_for(root.path(), None);
    // The deny entries are canonical, and macOS reaches a temporary directory
    // through the `/var` symlink, so compare against the canonical root.
    let canonical_root = fs::canonicalize(&data_root).unwrap();

    assert!(!set.deny.is_empty(), "the data root is still denied");
    assert!(
        set.deny
            .iter()
            .all(|entry| entry.path.starts_with(&canonical_root)),
        "a missing home contributes no credential entry: {:?}",
        set.deny
    );
}
