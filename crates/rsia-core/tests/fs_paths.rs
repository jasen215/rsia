#![allow(dead_code, unused_imports)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{FsError, FsRoots};
use rsia_protocol::RootMode;

fn roots(base: &std::path::Path) -> FsRoots {
    FsRoots::new(vec![WorkspaceRoot {
        path: base.join("ws"),
        mode: RootMode::Rw,
        primary: true,
    }])
}

#[test]
fn relative_paths_resolve_under_cwd() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws/sub")).unwrap();
    fs::write(tmp.path().join("ws/sub/a.txt"), b"a").unwrap();
    let roots = roots(tmp.path());
    let resolved = roots.resolve(&tmp.path().join("ws/sub"), "a.txt").unwrap();
    assert_eq!(
        resolved.canonical,
        fs::canonicalize(tmp.path().join("ws/sub/a.txt")).unwrap()
    );
    assert!(resolved.exists);
}

#[test]
fn a_cwd_outside_every_root_falls_back_to_the_primary_root() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    fs::create_dir_all(tmp.path().join("elsewhere")).unwrap();
    let roots = roots(tmp.path());
    let resolved = roots
        .resolve(&tmp.path().join("elsewhere"), "a.txt")
        .unwrap();
    assert_eq!(
        resolved.canonical,
        fs::canonicalize(tmp.path().join("ws/a.txt")).unwrap()
    );
}

#[test]
fn parent_traversal_and_absolute_escapes_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = roots(tmp.path());
    let cases = ["../etc/passwd", "/etc/passwd"];
    for input in cases {
        let err = roots.resolve(&tmp.path().join("ws"), input).unwrap_err();
        assert!(
            matches!(err, FsError::PathEscaped { .. }),
            "{input}: {err:?}"
        );
    }
}

#[test]
fn a_string_prefix_neighbour_is_not_inside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::create_dir_all(tmp.path().join("ws2")).unwrap();
    fs::write(tmp.path().join("ws2/x"), b"x").unwrap();
    let roots = roots(tmp.path());
    let err = roots
        .resolve(&tmp.path().join("ws"), "../ws2/x")
        .unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }));
}

#[test]
fn a_missing_file_inside_the_root_is_not_found() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = roots(tmp.path());
    let err = roots
        .resolve(&tmp.path().join("ws"), "missing.txt")
        .unwrap_err();
    assert!(matches!(err, FsError::NotFound { .. }));
}

#[test]
fn a_missing_file_behind_an_outside_parent_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = roots(tmp.path());
    let err = roots
        .resolve(&tmp.path().join("ws"), "../outside/missing.txt")
        .unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }));
}

#[test]
#[cfg(unix)]
fn a_symlink_inside_the_root_is_allowed_and_outside_is_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    fs::write(tmp.path().join("outside.txt"), b"x").unwrap();
    symlink(tmp.path().join("ws/a.txt"), tmp.path().join("ws/in")).unwrap();
    symlink(tmp.path().join("outside.txt"), tmp.path().join("ws/out")).unwrap();
    let roots = roots(tmp.path());

    assert!(roots.resolve(&tmp.path().join("ws"), "in").unwrap().exists);
    let err = roots.resolve(&tmp.path().join("ws"), "out").unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }));
}

#[test]
fn a_nul_byte_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = roots(tmp.path());
    let err = roots.resolve(&tmp.path().join("ws"), "a\0b").unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }));
}
