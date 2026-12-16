#![allow(dead_code, unused_imports)]
//! `rsia-daemon gc`: argument parsing and the offline sweep.

use rsia_daemon::config::{Invocation, parse_args};
use rsia_daemon::gc::{GcError, run};
use rsia_storage::blob::BlobStore;
use rsia_storage::paths::{
    DataPaths, LockError, Overrides, Platform, PlatformEnv, acquire_lock, resolve_with,
};

fn paths() -> (tempfile::TempDir, DataPaths) {
    let temp = tempfile::tempdir().unwrap();
    let overrides = Overrides {
        root: Some(temp.path().to_path_buf()),
        socket: None,
    };
    let env = PlatformEnv {
        platform: Platform::Unix,
        home: None,
        local_app_data: None,
        rsia_home: None,
    };
    (temp, resolve_with(&overrides, &env).unwrap())
}

fn seed_payload(paths: &DataPaths, payload: &rsia_protocol::BlobRef) {
    let dir = paths
        .sessions
        .join(rsia_protocol::SessionId::new().to_string())
        .join("turn_contexts");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join("x.json"),
        serde_json::json!({"blob": payload.as_str()}).to_string(),
    )
    .unwrap();
}

#[test]
fn gc_subcommand_is_parsed() {
    let parsed = parse_args(
        ["gc", "--root", "/srv/rsia", "--dry-run"]
            .into_iter()
            .map(str::to_string),
    )
    .expect("gc parses");
    let Invocation::Gc(args) = parsed else {
        panic!("expected gc");
    };
    assert_eq!(args.overrides.root, Some("/srv/rsia".into()));
    assert!(args.dry_run);
}

#[test]
fn gc_refuses_a_running_daemon() {
    let (_temp, paths) = paths();
    let _guard = match acquire_lock(&paths) {
        Ok(guard) => guard,
        Err(LockError::Held { .. }) => return,
        Err(error) => panic!("lock: {error}"),
    };
    let error = run(&paths, false).expect_err("a held lock refuses the sweep");
    assert!(matches!(error, GcError::DaemonRunning));
}

#[test]
fn gc_json_reports_removed_and_kept() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let referenced = store.put(b"referenced").unwrap();
    let unused = store.put(b"unused").unwrap();
    seed_payload(&paths, &referenced);

    let report = run(&paths, false).expect("the sweep runs");
    assert_eq!(report.removed, 1);
    assert_eq!(report.kept, 1);
    assert!(!report.dry_run);
    assert!(store.get(&referenced).is_ok());
    assert!(store.get(&unused).is_err());
}

#[test]
fn gc_dry_run_deletes_nothing() {
    let (_temp, paths) = paths();
    let store = BlobStore::new(paths.clone());
    let referenced = store.put(b"referenced").unwrap();
    let unused = store.put(b"unused").unwrap();
    seed_payload(&paths, &referenced);

    let report = run(&paths, true).expect("the dry run reports");
    assert_eq!(report.removed, 1);
    assert_eq!(report.kept, 1);
    assert!(report.dry_run);
    assert!(store.get(&unused).is_ok());
}
