//! The single home-credential source (spec 231).

use std::fs;
use std::path::PathBuf;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{
    CREDENTIAL_PATHS, PathAccess as RulePathAccess, PermissionEffect, PermissionMatcher,
    PermissionRule, PermissionScope, RuleAuthor, RuleEnvironment, RuleValidationError,
    validate_rule,
};
use rsia_core::sandbox::{EnvView, PathAccess, RuleSet, SandboxConfig, SandboxPaths};
use rsia_protocol::{PermissionRuleId, RootMode, SandboxMode, Timestamp};

#[test]
fn credential_paths_cover_the_known_home_credentials() {
    for expected in [
        ".ssh",
        ".aws",
        ".config/gcloud",
        ".netrc",
        ".git-credentials",
        ".cargo/credentials",
        ".cargo/credentials.toml",
    ] {
        assert!(
            CREDENTIAL_PATHS.contains(&expected),
            "CREDENTIAL_PATHS is missing {expected}"
        );
    }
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

#[test]
fn every_credential_path_is_denied_and_forbidden() {
    const FILES: &[&str] = &[
        ".netrc",
        ".git-credentials",
        ".cargo/credentials",
        ".cargo/credentials.toml",
    ];

    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let data_root = root.path().join("data");
    fs::create_dir_all(&data_root).unwrap();
    for relative in CREDENTIAL_PATHS {
        let target = home.join(relative);
        if FILES.contains(relative) {
            fs::create_dir_all(target.parent().unwrap()).unwrap();
            fs::write(&target, b"token").unwrap();
        } else {
            fs::create_dir_all(&target).unwrap();
        }
    }

    let rw = root.path().join("rw");
    fs::create_dir_all(&rw).unwrap();
    let env = FakeEnv { home: home.clone() };
    let paths = SandboxPaths {
        data_root: data_root.clone(),
        socket: data_root.join("run/daemon.sock"),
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
        &env,
    )
    .unwrap();
    let rule_env = RuleEnvironment {
        data_root: &data_root,
        home: Some(&home),
        workspace_roots: &[],
    };

    for relative in CREDENTIAL_PATHS {
        let target = home.join(relative);
        assert_eq!(set.access(&target), PathAccess::Denied, "{relative}");
        let error = validate_rule(&single_rule(target.clone()), &rule_env)
            .expect_err("a rule covering a credential path");
        assert!(
            matches!(error, RuleValidationError::Forbidden { .. }),
            "{relative}: {error:?}"
        );
    }
}
