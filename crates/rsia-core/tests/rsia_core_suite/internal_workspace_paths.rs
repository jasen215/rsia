#![allow(dead_code, unused_imports)]
//! The internal workspace carve-out in the hardline path deny set
//! (spec 26.1 §3 rule 5, §7 AC-3).

use crate::support;

use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{PathClass, is_internal_workspace_root};
use rsia_core::tools::policy::{
    Access, PathCheck, PathDenySet, PathGuard, PolicyError, RootsGuard, WorkspaceRoots,
};
use rsia_protocol::RootMode;
use support::policy::turn_context;

fn base() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().expect("temp dir");
    let base = std::fs::canonicalize(dir.path()).expect("canonical temp dir");
    let data = base.join("data");
    let internal = data.join("workspaces").join("article");
    let other = data.join("workspaces").join("other");
    std::fs::create_dir_all(&internal).expect("internal root");
    std::fs::create_dir_all(&other).expect("other internal root");
    std::fs::write(data.join("config.toml"), b"secret\n").expect("config.toml");
    (dir, data, internal, other)
}

fn write(path: &Path) -> PathCheck {
    PathCheck {
        path: path.display().to_string(),
        access: Access::Write,
        escalated: false,
    }
}

fn root(path: &Path) -> WorkspaceRoot {
    WorkspaceRoot {
        path: path.to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }
}

#[test]
fn only_the_exact_internal_shape_is_an_internal_root() {
    let (_dir, data, internal, other) = base();

    assert!(is_internal_workspace_root(&internal, &data));
    assert!(is_internal_workspace_root(&other, &data));
    assert!(!is_internal_workspace_root(&data.join("workspaces"), &data));
    assert!(!is_internal_workspace_root(&internal.join("sub"), &data));
    assert!(!is_internal_workspace_root(
        &data.join("workspaces").join("e_0123456789abcdef"),
        &data
    ));
    assert!(!is_internal_workspace_root(
        &data.join("workspaces").join("Article"),
        &data
    ));
    assert!(!is_internal_workspace_root(&data, &data));
}

#[test]
fn a_bound_internal_root_allows_writes_and_the_rest_of_the_data_root_is_refused() {
    let (_dir, data, internal, other) = base();
    let bound = root(&internal);
    let guard = RootsGuard::with_deny_set(
        WorkspaceRoots::new(vec![bound]),
        PathDenySet::from_environment(&data, None),
    );
    let ctx = turn_context();

    let classified = guard
        .classify(&[write(&internal.join("SOUL.md"))], &ctx)
        .expect("a write inside the bound root");
    assert!(matches!(classified[0].class, PathClass::Workspace { .. }));

    for path in [data.join("config.toml"), other.join("note.txt")] {
        let error = guard
            .classify(&[write(&path)], &ctx)
            .expect_err("the rest of the data root stays refused");
        assert!(
            matches!(error, PolicyError::PathEscaped { .. }),
            "{}: {error:?}",
            path.display()
        );
    }
}

#[test]
fn registry_owned_paths_inside_an_internal_root_are_denied() {
    let (_dir, data, internal, _other) = base();
    let bound = root(&internal);
    let guard = RootsGuard::with_deny_set(
        WorkspaceRoots::new(vec![bound]),
        PathDenySet::from_environment(&data, None),
    );
    let ctx = turn_context();

    for path in [
        internal.join("PERMISSIONS.toml"),
        internal.join("generations").join("2.json"),
    ] {
        let error = guard
            .classify(&[write(&path)], &ctx)
            .expect_err("registry-owned path");
        assert!(
            matches!(error, PolicyError::PathEscaped { .. }),
            "{}: {error:?}",
            path.display()
        );
    }

    let allowed = guard
        .classify(&[write(&internal.join("MEMORY.md"))], &ctx)
        .expect("content files stay writable");
    assert!(matches!(allowed[0].class, PathClass::Workspace { .. }));
}

#[test]
fn an_escalated_system_read_is_classified_but_a_static_one_is_denied() {
    let data = tempfile::tempdir().expect("temp dir");
    let deny = PathDenySet::from_environment(data.path(), None);
    let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);

    let static_read = PathCheck {
        path: "/etc/hosts".into(),
        access: Access::Read,
        escalated: false,
    };
    assert!(matches!(
        guard.classify(&[static_read], &turn_context()),
        Err(PolicyError::PathEscaped { .. })
    ));

    let declared = PathCheck {
        path: "/etc/hosts".into(),
        access: Access::Read,
        escalated: true,
    };
    assert_eq!(
        guard
            .classify(&[declared], &turn_context())
            .expect("an escalated system read")
            .len(),
        1
    );
}

#[test]
fn an_escalated_credential_read_and_a_system_write_are_still_denied() {
    let (_dir, data, _internal, _other) = base();
    let home_dir = tempfile::tempdir().expect("temp home");
    let home = std::fs::canonicalize(home_dir.path()).expect("canonical home");
    std::fs::create_dir_all(home.join(".ssh")).expect("a credential dir");
    let deny = PathDenySet::from_environment(&data, Some(&home));
    let guard = RootsGuard::with_deny_set(WorkspaceRoots::default(), deny);
    for check in [
        PathCheck {
            path: home.join(".ssh/id_rsa").display().to_string(),
            access: Access::Read,
            escalated: true,
        },
        PathCheck {
            path: "/etc/hosts".into(),
            access: Access::Write,
            escalated: true,
        },
    ] {
        assert!(matches!(
            guard.classify(&[check], &turn_context()),
            Err(PolicyError::PathEscaped { .. })
        ));
    }
}
