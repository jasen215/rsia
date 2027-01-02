#![allow(dead_code, unused_imports)]
//! Resolution tests for the production launcher locator (spec 53 §4.1).
//!
//! These tests build real executable scripts in temp directories and inject
//! both the search list and the `PATH` view, so they never mutate the process
//! environment and never depend on a host-installed bwrap.

#![cfg(unix)]

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use rsia_core::sandbox::{Locator, MapEnv, Platform, RejectReason, SandboxBackend, SystemLocator};

fn write_script(path: &Path, body: &str, mode: u32) {
    fs::write(path, body).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn env_with_path(entries: &[&Path]) -> Arc<MapEnv> {
    let joined = std::env::join_paths(entries.iter().map(|entry| entry.to_path_buf())).unwrap();
    Arc::new(MapEnv::from_pairs(
        PathBuf::from("/nonexistent-home"),
        vec![("PATH".to_owned(), PathBuf::from(joined))],
    ))
}

fn empty_env() -> Arc<MapEnv> {
    Arc::new(MapEnv::from_pairs(
        PathBuf::from("/nonexistent-home"),
        Vec::new(),
    ))
}

fn locate(
    locator: &SystemLocator,
    workspace: &Path,
    timeout_ms: u64,
) -> Result<rsia_core::sandbox::Launcher, RejectReason> {
    locator.locate(
        SandboxBackend::Bubblewrap,
        Platform::Linux,
        workspace,
        timeout_ms,
    )
}

#[test]
fn a_workspace_local_bwrap_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let local = workspace.join("bwrap");
    write_script(&local, "#!/bin/sh\necho bwrap 9.9.9\n", 0o755);

    let locator = SystemLocator::with_bwrap_paths(empty_env(), vec![local]);
    let error = locate(&locator, &workspace, 1_000).unwrap_err();
    assert_eq!(error.code, "launcher_missing");
}

#[test]
fn a_symlink_into_the_workspace_is_rejected() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let local = workspace.join("bwrap");
    write_script(&local, "#!/bin/sh\necho bwrap 9.9.9\n", 0o755);
    let link = temp.path().join("outside-link");
    std::os::unix::fs::symlink(&local, &link).unwrap();

    let locator = SystemLocator::with_bwrap_paths(empty_env(), vec![link]);
    let error = locate(&locator, &workspace, 1_000).unwrap_err();
    assert_eq!(error.code, "launcher_missing");
}

#[test]
fn an_accepted_launcher_path_is_canonical_and_absolute() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let real = temp.path().join("bwrap");
    write_script(&real, "#!/bin/sh\necho bubblewrap 0.9.0\n", 0o755);
    let link = temp.path().join("bwrap-link");
    std::os::unix::fs::symlink(&real, &link).unwrap();

    let locator = SystemLocator::with_bwrap_paths(empty_env(), vec![link]);
    let launcher = locate(&locator, &workspace, 1_000).unwrap();
    assert!(launcher.path.is_absolute());
    assert_eq!(launcher.path, fs::canonicalize(&real).unwrap());
    assert_eq!(launcher.version.as_deref(), Some("0.9.0"));
}

#[test]
fn a_non_executable_candidate_is_skipped_and_path_fallback_finds_one() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let not_executable = temp.path().join("bwrap");
    write_script(&not_executable, "#!/bin/sh\necho bwrap 1.0.0\n", 0o644);
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let executable = bin.join("bwrap");
    write_script(&executable, "#!/bin/sh\necho bwrap 2.3.4\n", 0o755);

    let locator =
        SystemLocator::with_bwrap_paths(env_with_path(&[bin.as_path()]), vec![not_executable]);
    let launcher = locate(&locator, &workspace, 1_000).unwrap();
    assert_eq!(launcher.path, fs::canonicalize(&executable).unwrap());
    assert_eq!(launcher.version.as_deref(), Some("2.3.4"));
}

#[test]
fn path_fallback_finds_a_launcher_when_no_fixed_path_exists() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let bin = temp.path().join("bin");
    fs::create_dir(&bin).unwrap();
    let executable = bin.join("bwrap");
    write_script(&executable, "#!/bin/sh\necho bwrap 3.1.4\n", 0o755);

    let locator = SystemLocator::with_bwrap_paths(env_with_path(&[bin.as_path()]), Vec::new());
    let launcher = locate(&locator, &workspace, 1_000).unwrap();
    assert_eq!(launcher.version.as_deref(), Some("3.1.4"));
}

#[test]
fn a_hanging_version_check_is_killed_at_the_timeout() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let hanging = temp.path().join("bwrap");
    write_script(&hanging, "#!/bin/sh\nsleep 5\n", 0o755);

    let locator = SystemLocator::with_bwrap_paths(empty_env(), vec![hanging]);
    let started = Instant::now();
    let error = locate(&locator, &workspace, 50).unwrap_err();
    assert_eq!(error.code, "launcher_timeout");
    assert!(started.elapsed().as_millis() < 3_000);
}

#[test]
fn a_large_version_line_drains_without_hanging() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("workspace");
    fs::create_dir(&workspace).unwrap();
    let noisy = temp.path().join("bwrap");
    write_script(
        &noisy,
        "#!/bin/sh\ni=0\nwhile [ $i -lt 20000 ]; do printf 'aaaaaaaaaa'; i=$((i+1)); done\nprintf '\\n1.2.3\\n'\n",
        0o755,
    );

    let locator = SystemLocator::with_bwrap_paths(empty_env(), vec![noisy]);
    let started = Instant::now();
    let launcher = locate(&locator, &workspace, 2_000).unwrap();
    assert_eq!(launcher.version.as_deref(), Some("1.2.3"));
    assert!(started.elapsed().as_millis() < 2_000);
}
