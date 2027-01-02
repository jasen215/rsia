#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rsia_protocol::WorkspaceId;
use rsia_storage::paths::{LayoutError, LayoutWarning, PlatformFs, ensure_dirs};
use support::{paths_in, temp_dir};

fn mode_of(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

#[test]
fn creates_every_directory_with_0700() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    let warnings = ensure_dirs(&paths).unwrap();
    assert!(warnings.is_empty());
    assert_eq!(paths.directories().len(), 18);
    for path in paths.directories() {
        assert!(path.is_dir(), "{} is not a directory", path.display());
        assert_eq!(mode_of(path), 0o700, "{}", path.display());
    }
}

#[test]
fn the_layout_has_no_agents_directory() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    assert_eq!(paths.directories().len(), 18);
    assert!(
        paths
            .directories()
            .iter()
            .filter(|path| ***path != paths.root)
            .all(|p| p.file_name() != Some("agents".as_ref())),
        "{:?}",
        paths.directories()
    );
    ensure_dirs(&paths).unwrap();
    assert!(!paths.root.join("agents").exists());
}

#[test]
fn creates_no_file_paths() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    assert!(!paths.db.exists());
    assert!(!paths.lock.exists());
    assert!(!paths.socket.exists());
}

#[test]
fn permissive_root_warns_without_chmod() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    fs::create_dir(paths.root.clone()).unwrap();
    fs::set_permissions(&paths.root, fs::Permissions::from_mode(0o755)).unwrap();

    let warnings = ensure_dirs(&paths).unwrap();
    assert_eq!(
        warnings,
        vec![LayoutWarning::PermissiveRoot { mode: 0o755 }]
    );
    assert_eq!(mode_of(&paths.root), 0o755);
    assert_eq!(mode_of(&paths.sessions), 0o700);
}

#[test]
fn second_call_is_idempotent() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    assert!(ensure_dirs(&paths).unwrap().is_empty());
    assert!(ensure_dirs(&paths).unwrap().is_empty());
}

#[test]
fn root_occupied_by_a_file_is_an_error() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    fs::write(&paths.root, b"not a directory").unwrap();

    let error = ensure_dirs(&paths).unwrap_err();
    assert_eq!(
        error,
        LayoutError::PathIsNotDirectory {
            path: paths.root.clone()
        }
    );
    assert_eq!(error.exit_code(), 1);
    assert_eq!(fs::read(&paths.root).unwrap(), b"not a directory");
}

#[test]
fn atomic_write_replaces_content_and_leaves_no_temp_files() {
    let dir = temp_dir();
    let target = dir.path().join("state").join("current.json");
    PlatformFs::create_dir_private(target.parent().unwrap()).unwrap();
    PlatformFs::write_atomic(&target, b"one").unwrap();
    PlatformFs::write_atomic(&target, b"two").unwrap();

    assert_eq!(fs::read(&target).unwrap(), b"two");
    assert_eq!(mode_of(&target), 0o600);
    assert_eq!(mode_of(target.parent().unwrap()), 0o700);
    let leftovers: Vec<_> = fs::read_dir(target.parent().unwrap())
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .filter(|name| name.to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty(), "temp files left: {leftovers:?}");
}

#[test]
fn atomic_write_to_a_missing_parent_is_an_error() {
    let dir = temp_dir();
    let target = dir.path().join("absent").join("file.json");
    let error = PlatformFs::write_atomic(&target, b"x").unwrap_err();
    assert!(matches!(error, LayoutError::Io { .. }));
    assert!(!target.exists());
}

#[test]
fn workspace_content_files_live_under_the_workspace_directory() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    let id = WorkspaceId::parse("article").unwrap();
    let base = paths.workspaces.join("article");
    assert_eq!(paths.workspace_dir(id.clone()), base);
    assert_eq!(paths.workspace_soul(id.clone()), base.join("SOUL.md"));
    assert_eq!(paths.workspace_memory(id.clone()), base.join("MEMORY.md"));
    assert_eq!(paths.workspace_skills(id), base.join("skills"));
}

/// The child half of [`a_restrictive_umask_still_yields_0700`].
///
/// Meaningful only in the process the parent launches with `umask 0177`; under
/// the ambient umask there is nothing to observe, so it returns.
#[cfg(unix)]
#[test]
fn dir_mode_child_under_a_restrictive_umask() {
    if std::env::var_os("RSIA_UMASK_CHILD").is_none() {
        return;
    }

    let dir = temp_dir();
    // `tempfile` asks for `0700` and this umask masks it down to `0600`; a
    // directory without search permission cannot hold the child created below.
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();

    // Proof that the umask really is in force: an unrestricted `create_dir`
    // lands at `0600`, which is exactly the state `create_dir_private` must not
    // leave behind.
    let plain = dir.path().join("plain");
    fs::create_dir(&plain).unwrap();
    assert_eq!(mode_of(&plain), 0o600, "the child's umask is not 0177");
    fs::set_permissions(&plain, fs::Permissions::from_mode(0o700)).unwrap();

    let created = dir.path().join("created");
    PlatformFs::create_dir_private(&created).unwrap();
    assert_eq!(mode_of(&created), 0o700);
}

/// `create_dir_private` must yield `0700` even when the umask masks the bits it
/// asks for at creation time.
///
/// `umask` is per-process, so the assertion runs in a child process rather than
/// changing the umask this binary shares with its other test threads. Without
/// the restatement the requested `0700` would land as `0600`: a directory with
/// no search permission, and `ensure_dirs` would still report success.
#[cfg(unix)]
#[test]
fn a_restrictive_umask_still_yields_0700() {
    let exe = std::env::current_exe().unwrap();
    let output = std::process::Command::new("sh")
        .arg("-c")
        .arg(
            "umask 0177 && exec \"$0\" --exact \
             layout_dirs::dir_mode_child_under_a_restrictive_umask --nocapture",
        )
        .arg(&exe)
        .env("RSIA_UMASK_CHILD", "1")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        output.status.success(),
        "the child under umask 0177 failed: {}\n{stdout}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        stdout.contains("1 passed"),
        "the child ran no test:\n{stdout}"
    );
}
