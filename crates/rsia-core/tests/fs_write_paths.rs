#![allow(dead_code, unused_imports)]
use std::fs;
#[cfg(unix)]
use std::os::unix::fs::symlink;
use std::path::Path;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::tools::fs::{FsError, FsRoots};
use rsia_protocol::RootMode;

fn roots_with_mode(base: &Path, mode: RootMode) -> FsRoots {
    FsRoots::new(vec![WorkspaceRoot {
        path: base.join("ws"),
        mode,
        primary: true,
    }])
}

fn rw_roots(base: &Path) -> FsRoots {
    roots_with_mode(base, RootMode::Rw)
}

fn canonical(path: impl AsRef<Path>) -> std::path::PathBuf {
    fs::canonicalize(path).unwrap()
}

#[test]
fn an_existing_file_inside_a_read_write_root_resolves() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    let roots = rw_roots(tmp.path());

    let target = roots
        .resolve_write(&tmp.path().join("ws"), "a.txt")
        .unwrap();

    assert!(target.exists);
    assert_eq!(target.canonical, canonical(tmp.path().join("ws/a.txt")));
    assert_eq!(target.parent, canonical(tmp.path().join("ws")));
    assert_eq!(target.root, canonical(tmp.path().join("ws")));
    assert!(target.missing_dirs.is_empty());
}

#[test]
fn a_target_in_a_read_only_root_is_forbidden() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    let roots = roots_with_mode(tmp.path(), RootMode::Ro);

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "a.txt")
        .unwrap_err();

    assert!(
        matches!(err, FsError::Forbidden { ref path } if path == "a.txt"),
        "{err:?}"
    );
}

#[test]
fn a_target_outside_every_root_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "../outside.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
}

#[test]
fn a_missing_nested_target_reports_parents_and_creates_them() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let root = canonical(tmp.path().join("ws"));
    let roots = rw_roots(tmp.path());

    let target = roots
        .resolve_write(&tmp.path().join("ws"), "a/b/c.txt")
        .unwrap();

    assert!(!target.exists);
    assert_eq!(target.canonical, root.join("a/b/c.txt"));
    assert_eq!(target.parent, root.join("a/b"));
    assert_eq!(target.root, root);
    assert_eq!(target.missing_dirs, vec![root.join("a"), root.join("a/b")]);

    roots.ensure_parent_dirs(&target).unwrap();
    assert!(root.join("a").is_dir());
    assert!(root.join("a/b").is_dir());
    assert!(!root.join("a/b/c.txt").exists());

    roots.ensure_parent_dirs(&target).unwrap();
}

#[test]
#[cfg(unix)]
fn a_new_parent_directory_uses_the_process_umask() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());

    let control = tmp.path().join("control");
    fs::create_dir(&control).unwrap();

    let target = roots
        .resolve_write(&tmp.path().join("ws"), "newdir/file.txt")
        .unwrap();
    roots.ensure_parent_dirs(&target).unwrap();

    let control_mode = fs::metadata(&control).unwrap().permissions().mode();
    let created_mode = fs::metadata(tmp.path().join("ws/newdir"))
        .unwrap()
        .permissions()
        .mode();
    assert_eq!(created_mode & 0o777, control_mode & 0o777);
}

#[test]
#[cfg(unix)]
fn a_symlink_inside_the_root_writes_through_and_is_preserved() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/real.txt"), b"a").unwrap();
    symlink(
        tmp.path().join("ws/real.txt"),
        tmp.path().join("ws/link.txt"),
    )
    .unwrap();
    let roots = rw_roots(tmp.path());

    let target = roots
        .resolve_write(&tmp.path().join("ws"), "link.txt")
        .unwrap();

    assert!(target.exists);
    assert_eq!(target.canonical, canonical(tmp.path().join("ws/real.txt")));
    let link = fs::symlink_metadata(tmp.path().join("ws/link.txt")).unwrap();
    assert!(link.file_type().is_symlink());
    assert_eq!(
        fs::read_link(tmp.path().join("ws/link.txt")).unwrap(),
        tmp.path().join("ws/real.txt")
    );
}

#[test]
#[cfg(unix)]
fn a_symlink_to_outside_the_root_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("outside.txt"), b"x").unwrap();
    symlink(
        tmp.path().join("outside.txt"),
        tmp.path().join("ws/out.txt"),
    )
    .unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "out.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_broken_symlink_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    symlink(
        tmp.path().join("ws/missing.txt"),
        tmp.path().join("ws/broken.txt"),
    )
    .unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "broken.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_broken_symlink_in_a_missing_suffix_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    symlink(tmp.path().join("ws/missing"), tmp.path().join("ws/broken")).unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "broken/new.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
fn a_directory_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws/sub")).unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "sub")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_fifo_socket_or_device_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());

    let fifo = tmp.path().join("ws/pipe");
    mkfifo(&fifo);
    let fifo_err = roots
        .resolve_write(&tmp.path().join("ws"), "pipe")
        .unwrap_err();
    assert!(
        matches!(fifo_err, FsError::InvalidParams { .. }),
        "{fifo_err:?}"
    );

    let socket = tmp.path().join("ws/sock");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let socket_err = roots
        .resolve_write(&tmp.path().join("ws"), "sock")
        .unwrap_err();
    assert!(
        matches!(socket_err, FsError::InvalidParams { .. }),
        "{socket_err:?}"
    );

    // A character device is rejected as well; /dev/null exists on every Unix.
    let device_err = roots
        .resolve_write(&tmp.path().join("ws"), "/dev/null")
        .unwrap_err();
    assert!(
        matches!(device_err, FsError::InvalidParams { .. }),
        "{device_err:?}"
    );
}

#[cfg(unix)]
fn mkfifo(path: &Path) {
    let status = std::process::Command::new("mkfifo")
        .arg(path)
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn a_nul_path_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "a\0b")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
fn a_missing_suffix_containing_dot_dot_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());

    // Enough `..` to climb above the filesystem root, so the normalized
    // candidate still carries `..` components in its missing suffix.
    let err = roots
        .resolve_write(&tmp.path().join("ws"), "../../../../../missing.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_parent_directory_swapped_for_an_outside_symlink_is_path_escaped() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws/a/b")).unwrap();
    fs::create_dir_all(tmp.path().join("outside")).unwrap();
    fs::remove_dir_all(tmp.path().join("ws/a")).unwrap();
    symlink(tmp.path().join("outside"), tmp.path().join("ws/a")).unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "a/b/new.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_swapped_parent_cannot_create_a_directory_outside_the_root() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws/a")).unwrap();
    fs::create_dir_all(tmp.path().join("outside")).unwrap();
    let roots = rw_roots(tmp.path());
    let target = roots
        .resolve_write(&tmp.path().join("ws"), "a/b/c.txt")
        .unwrap();
    let root = canonical(tmp.path().join("ws"));
    assert_eq!(target.missing_dirs, vec![root.join("a/b")]);

    fs::remove_dir(tmp.path().join("ws/a")).unwrap();
    symlink(tmp.path().join("outside"), tmp.path().join("ws/a")).unwrap();

    let err = roots.ensure_parent_dirs(&target).unwrap_err();
    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
    assert!(!tmp.path().join("outside/b").exists());
}

#[test]
fn an_intermediate_non_directory_returns_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "a.txt/b/c.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
fn an_existing_non_directory_on_the_parent_path_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    let roots = rw_roots(tmp.path());
    let target = roots
        .resolve_write(&tmp.path().join("ws"), "a/b/c.txt")
        .unwrap();
    assert!(target.missing_dirs.len() == 2);

    // Simulate a race that creates a file where the first parent should be.
    fs::write(tmp.path().join("ws/a"), b"not a directory").unwrap();

    let err = roots.ensure_parent_dirs(&target).unwrap_err();
    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}

#[test]
fn a_dot_dot_candidate_is_rejected_by_the_component_guard() {
    // A root of "/" contains every canonical path, so containment cannot
    // reject `/..`. Only the parent-component guard can, which makes this the
    // differential case for that guard.
    let roots = FsRoots::new(vec![WorkspaceRoot {
        path: std::path::PathBuf::from("/"),
        mode: RootMode::Rw,
        primary: true,
    }]);

    let err = roots
        .resolve_write(Path::new("/"), "/../rsia-dotdot-guard-missing/x.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::PathEscaped { .. }), "{err:?}");
}

#[test]
#[cfg(unix)]
fn a_non_directory_ancestor_is_invalid_params() {
    let tmp = tempfile::tempdir().unwrap();
    fs::create_dir_all(tmp.path().join("ws")).unwrap();
    fs::write(tmp.path().join("ws/a.txt"), b"a").unwrap();
    let roots = rw_roots(tmp.path());

    let err = roots
        .resolve_write(&tmp.path().join("ws"), "a.txt/b.txt")
        .unwrap_err();

    assert!(matches!(err, FsError::InvalidParams { .. }), "{err:?}");
}
