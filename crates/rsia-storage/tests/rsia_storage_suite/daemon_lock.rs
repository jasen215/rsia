#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;

use rsia_storage::paths::{
    DataPaths, LAYOUT_VERSION, LockError, LockInfo, Platform, acquire_lock, ensure_dirs, read_lock,
};
use support::{env, paths_in, temp_dir};

fn info_for(paths: &DataPaths) -> LockInfo {
    LockInfo {
        pid: 7,
        started_at: 1_000,
        version: "0.1.0".into(),
        socket: paths.socket.clone(),
        layout_version: LAYOUT_VERSION,
    }
}

#[test]
fn the_lock_file_matches_the_contract() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let expected = info_for(&paths);
    assert_eq!(
        serde_json::to_string(&expected).unwrap(),
        format!(
            "{{\"pid\":7,\"started_at\":1000,\"version\":\"0.1.0\",\"socket\":\"{}\",\"layout_version\":2}}",
            paths.socket.display()
        )
    );
}

#[test]
fn acquiring_writes_the_lock_contents() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();

    let guard = acquire_lock(&paths).unwrap();
    assert_eq!(guard.info().pid, std::process::id());
    assert_eq!(guard.info().socket, paths.socket);
    assert_eq!(guard.info().layout_version, LAYOUT_VERSION);

    let on_disk: LockInfo = serde_json::from_slice(&fs::read(&paths.lock).unwrap()).unwrap();
    assert_eq!(&on_disk, guard.info());
    assert_eq!(read_lock(&paths).unwrap(), Some(on_disk));
}

#[test]
fn ac3_a_second_holder_is_refused_with_exit_code_6() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let _guard = acquire_lock(&paths).unwrap();

    let error = acquire_lock(&paths).unwrap_err();
    assert_eq!(error.exit_code(), 6);
    match error {
        LockError::Held {
            info: Some(info), ..
        } => assert_eq!(info.pid, std::process::id()),
        other => panic!("expected Held with holder info, got {other:?}"),
    }
}

#[test]
fn ac6_the_lock_is_released_on_drop() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();

    drop(acquire_lock(&paths).unwrap());
    let _again = acquire_lock(&paths).unwrap();
}

#[test]
fn lock_file_survives_release() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();

    drop(acquire_lock(&paths).unwrap());
    assert!(paths.lock.exists());
    assert!(read_lock(&paths).unwrap().is_some());
}

#[test]
fn stale_lock_contents_are_ignored_when_the_lock_is_free() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(
        &paths.lock,
        b"{\"pid\":4294967295,\"started_at\":1,\"version\":\"0.1.0\",\"socket\":\"/nonexistent.sock\",\"layout_version\":2}",
    )
    .unwrap();

    let guard = acquire_lock(&paths).unwrap();
    assert_eq!(guard.info().pid, std::process::id());
}

#[test]
fn read_lock_on_a_missing_file_is_none() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    assert_eq!(read_lock(&paths).unwrap(), None);
}

#[test]
fn a_corrupt_lock_file_is_reported() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(&paths.lock, b"not json").unwrap();

    let error = read_lock(&paths).unwrap_err();
    assert_eq!(
        error,
        LockError::Corrupt {
            path: paths.lock.clone()
        }
    );
    assert_eq!(error.exit_code(), 1);
}

#[test]
fn a_second_thread_is_refused() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let _guard = acquire_lock(&paths).unwrap();

    let other = paths.clone();
    let handle =
        std::thread::spawn(move || acquire_lock(&other).map(|_| ()).map_err(|e| e.exit_code()));
    assert_eq!(handle.join().unwrap(), Err(6));
}

#[test]
fn env_is_used_by_the_test_builder() {
    assert_eq!(env().platform, Platform::Unix);
}

#[test]
fn the_lock_file_holds_exactly_the_record_with_no_trailing_newline() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();

    let guard = acquire_lock(&paths).unwrap();
    let bytes = fs::read(&paths.lock).unwrap();
    assert_eq!(bytes, serde_json::to_vec(guard.info()).unwrap());
    assert!(!bytes.contains(&b'\n'), "the record carries a newline");
    assert!(
        !bytes.contains(&b'\r'),
        "the record carries a carriage return"
    );
}

#[test]
fn a_whitespace_only_lock_file_is_none() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(&paths.lock, b" \n\t\n ").unwrap();

    assert_eq!(read_lock(&paths).unwrap(), None);
}

#[test]
fn a_held_lock_with_an_unparsable_record_reports_no_info() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(&paths.lock, b"not json").unwrap();
    let holder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.lock)
        .unwrap();
    fs4::FileExt::try_lock(&holder).unwrap();

    let error = acquire_lock(&paths).unwrap_err();
    assert_eq!(error.exit_code(), 6);
    assert_eq!(
        error,
        LockError::Held {
            info: None,
            path: paths.lock.clone()
        }
    );

    fs4::FileExt::unlock(&holder).unwrap();
}

#[cfg(unix)]
fn running_as_root() -> bool {
    std::process::Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|stdout| stdout.trim().parse::<u32>().ok())
        == Some(0)
}

#[cfg(unix)]
#[test]
fn a_lock_in_a_read_only_root_fails_with_exit_code_1() {
    use std::os::unix::fs::PermissionsExt;

    // A privileged process ignores the directory mode; nothing to observe.
    if running_as_root() {
        return;
    }

    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::set_permissions(&paths.root, fs::Permissions::from_mode(0o500)).unwrap();

    let result = acquire_lock(&paths);
    // Restore before the temp dir is dropped, or its children cannot be removed.
    fs::set_permissions(&paths.root, fs::Permissions::from_mode(0o700)).unwrap();

    let error = result.unwrap_err();
    assert_eq!(error.exit_code(), 1);
    assert!(!paths.lock.exists());
}

#[cfg(unix)]
#[test]
fn a_refused_acquisition_leaves_the_holders_file_untouched() {
    use std::os::unix::fs::PermissionsExt;

    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let record = serde_json::to_vec(&info_for(&paths)).unwrap();
    fs::write(&paths.lock, &record).unwrap();
    fs::set_permissions(&paths.lock, fs::Permissions::from_mode(0o644)).unwrap();
    let holder = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&paths.lock)
        .unwrap();
    fs4::FileExt::try_lock(&holder).unwrap();

    let error = acquire_lock(&paths).unwrap_err();
    assert!(matches!(
        error,
        LockError::Held { info: Some(ref info), .. } if info == &info_for(&paths)
    ));
    assert_eq!(
        fs::read(&paths.lock).unwrap(),
        record,
        "the holder's record was rewritten"
    );
    assert_eq!(
        fs::metadata(&paths.lock).unwrap().permissions().mode() & 0o777,
        0o644,
        "the holder's file was re-chmoded"
    );

    fs4::FileExt::unlock(&holder).unwrap();
}
