#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};

use rsia_storage::paths::{
    LayoutError, MAX_SOCKET_PATH_BYTES, SocketState, check_socket_path, prepare_socket,
    set_socket_permissions,
};
use support::{paths_in, temp_dir};

fn free_socket(dir: &Path) -> PathBuf {
    dir.join("rsia.sock")
}

#[test]
fn an_absent_path_is_absent() {
    let dir = temp_dir();
    assert_eq!(
        prepare_socket(&free_socket(dir.path())).unwrap(),
        SocketState::Absent
    );
}

#[test]
fn live_socket_is_not_removed() {
    let dir = temp_dir();
    let path = free_socket(dir.path());
    let _listener = UnixListener::bind(&path).unwrap();

    assert_eq!(prepare_socket(&path).unwrap(), SocketState::Live);
    assert!(path.exists());
    assert!(fs::metadata(&path).unwrap().file_type().is_socket());
}

#[test]
fn stale_socket_is_removed() {
    let dir = temp_dir();
    let path = free_socket(dir.path());
    let listener = UnixListener::bind(&path).unwrap();
    drop(listener);

    assert_eq!(prepare_socket(&path).unwrap(), SocketState::Stale);
    assert!(!path.exists());
}

#[test]
fn regular_file_at_the_socket_path_is_not_removed() {
    let dir = temp_dir();
    let path = free_socket(dir.path());
    fs::write(&path, b"keep me").unwrap();

    let error = prepare_socket(&path).unwrap_err();
    assert_eq!(
        error,
        LayoutError::SocketPathOccupied { path: path.clone() }
    );
    assert_eq!(fs::read(&path).unwrap(), b"keep me");
}

#[test]
fn ac4_socket_permissions_are_0600() {
    let dir = temp_dir();
    let path = free_socket(dir.path());
    let _listener = UnixListener::bind(&path).unwrap();

    set_socket_permissions(&path).unwrap();
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn an_over_long_socket_path_is_rejected() {
    let dir = temp_dir();
    let long = dir.path().join("a".repeat(200));
    let error = check_socket_path(&long).unwrap_err();
    assert_eq!(
        error,
        LayoutError::SocketPathTooLong {
            len: long.as_os_str().len(),
            max: MAX_SOCKET_PATH_BYTES,
        }
    );
    assert_eq!(error.exit_code(), 1);
}

#[test]
fn a_path_at_the_limit_is_accepted() {
    let dir = temp_dir();
    let base = dir.path().as_os_str().len();
    let filler = "b".repeat(MAX_SOCKET_PATH_BYTES - base - 1);
    let path = dir.path().join(filler);
    assert_eq!(path.as_os_str().len(), MAX_SOCKET_PATH_BYTES);
    assert_eq!(check_socket_path(&path), Ok(()));
}

#[test]
fn the_resolved_default_socket_is_accepted() {
    let paths = paths_in("/tmp/rsia-plan-test");
    assert_eq!(check_socket_path(&paths.socket), Ok(()));
}
