#![allow(dead_code, unused_imports)]
//! The acceptance suite for feature 19: one test per acceptance criterion.
//!
//! Each test restates a line of spec 19 §7 rather than a unit of the
//! implementation, so a change in shape that keeps the promise still passes.

use crate::support;

use std::fs;
use std::path::PathBuf;

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

use rsia_storage::paths::fs::{FsKind, FsProbe};
#[cfg(unix)]
use rsia_storage::paths::set_socket_permissions;
use rsia_storage::paths::{
    LAYOUT_VERSION, LayoutError, LayoutMeta, LayoutStatus, LockError, Overrides, Platform,
    PlatformEnv, SocketState, acquire_lock, check_or_migrate_at, check_socket_path, ensure_dirs,
    ensure_local_filesystem, prepare_socket, read_layout_meta, read_lock, resolve_with,
};
use rsia_storage::registry::{Registry, RegistryService};
use support::{paths_in, temp_dir};

fn env_with(home: &str, rsia_home: Option<PathBuf>) -> PlatformEnv {
    PlatformEnv {
        platform: Platform::Unix,
        home: Some(PathBuf::from(home)),
        local_app_data: None,
        rsia_home,
    }
}

#[test]
fn ac1_default_paths_are_platform_specific() {
    let unix = resolve_with(&Overrides::default(), &env_with("/home/u", None)).unwrap();
    assert_eq!(unix.root, PathBuf::from("/home/u/.rsia"));
    let windows = resolve_with(
        &Overrides::default(),
        &PlatformEnv {
            platform: Platform::Windows,
            home: Some(PathBuf::from("C:/Users/u")),
            local_app_data: Some(PathBuf::from("C:/Users/u/AppData/Local")),
            rsia_home: None,
        },
    )
    .unwrap();
    assert_eq!(windows.root, PathBuf::from("C:/Users/u/AppData/Local/rsia"));
}

#[test]
fn ac2_the_cli_override_wins() {
    let env = env_with("/home/u", Some(PathBuf::from("/env/rsia")));
    let overrides = Overrides {
        root: Some(PathBuf::from("/cli/rsia")),
        socket: None,
    };
    assert_eq!(
        resolve_with(&overrides, &env).unwrap().root,
        PathBuf::from("/cli/rsia")
    );
    assert_eq!(
        resolve_with(&Overrides::default(), &env).unwrap().root,
        PathBuf::from("/env/rsia")
    );
}

#[test]
fn ac3_a_second_instance_exits_6_with_the_holder_pid() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let _first = acquire_lock(&paths).unwrap();

    let error = acquire_lock(&paths).unwrap_err();
    assert_eq!(error.exit_code(), 6);
    assert!(
        matches!(error, LockError::Held { info: Some(ref i), .. } if i.pid == std::process::id())
    );
}

#[cfg(unix)]
#[test]
fn ac4_permissions_are_restrictive() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    for path in paths.directories() {
        assert_eq!(
            fs::metadata(path).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }

    let _listener = std::os::unix::net::UnixListener::bind(&paths.socket).unwrap();
    set_socket_permissions(&paths.socket).unwrap();
    assert_eq!(
        fs::metadata(&paths.socket).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[test]
fn ac5_relative_and_parent_paths_are_refused() {
    let env = env_with("/home/u", None);
    for raw in ["rel", "", "/home/u/../x"] {
        let overrides = Overrides {
            root: Some(PathBuf::from(raw)),
            socket: None,
        };
        let error = resolve_with(&overrides, &env).unwrap_err();
        assert_eq!(error.exit_code(), 2, "{raw:?}");
    }
}

#[test]
fn ac6_the_lock_is_released_when_the_process_exits() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let guard = acquire_lock(&paths).unwrap();
    drop(guard);
    let _again = acquire_lock(&paths).unwrap();
}

#[test]
fn ac7_a_network_mount_is_refused() {
    struct Network;
    impl FsProbe for Network {
        fn kind(&self, _: &std::path::Path) -> FsKind {
            FsKind::Network
        }
    }
    let dir = temp_dir();
    let error = ensure_local_filesystem(&dir.path().join("root"), &Network).unwrap_err();
    assert!(matches!(
        error,
        LayoutError::UnsupportedFilesystem {
            kind: FsKind::Network,
            ..
        }
    ));
}

#[test]
fn ac8_layout_migration_and_the_version_gate() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    assert_eq!(
        check_or_migrate_at(&paths.root, 1).unwrap(),
        LayoutStatus::Initialized
    );

    fs::write(
        paths.root.join("layout-version.json"),
        "{\"layout_version\":0}\n",
    )
    .unwrap();
    assert_eq!(
        check_or_migrate_at(&paths.root, 2).unwrap(),
        LayoutStatus::Migrated { from: 0 }
    );
    assert!(
        paths
            .backups
            .join("layout")
            .join("2")
            .join("layout-version.json")
            .exists()
    );
    assert_eq!(
        read_layout_meta(&paths.root).unwrap(),
        Some(LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from: Some(0),
        })
    );
    assert_eq!(
        fs::read_to_string(paths.root.join("layout-version.json")).unwrap(),
        "{\"layout_version\":2,\"migrated_from\":0}\n"
    );

    fs::write(
        paths.root.join("layout-version.json"),
        "{\"layout_version\":9}\n",
    )
    .unwrap();
    assert_eq!(
        check_or_migrate_at(&paths.root, 3).unwrap_err(),
        LayoutError::LayoutTooNew {
            found: 9,
            supported: LAYOUT_VERSION
        }
    );
}

#[test]
fn startup_sequence_in_order() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());

    assert_eq!(check_socket_path(&paths.socket), Ok(()));
    assert!(ensure_dirs(&paths).unwrap().is_empty());
    assert_eq!(
        check_or_migrate_at(&paths.root, 1).unwrap(),
        LayoutStatus::Initialized
    );
    let _guard = acquire_lock(&paths).unwrap();
    assert_eq!(
        read_lock(&paths).unwrap().unwrap().layout_version,
        LAYOUT_VERSION
    );
    assert_eq!(
        read_layout_meta(&paths.root)
            .unwrap()
            .unwrap()
            .layout_version,
        LAYOUT_VERSION
    );
    assert_eq!(prepare_socket(&paths.socket).unwrap(), SocketState::Absent);
}

#[test]
fn upgrading_from_v1_does_not_load_legacy_workspace_ids() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(
        paths.root.join("layout-version.json"),
        "{\"layout_version\":1}\n",
    )
    .unwrap();
    let list = r#"{
      "version": 1,
      "revision": 3,
      "workspaces": [
        {"workspace_id":"01JCE7Y8Z6QK4M2N8V3T5B9X20","name":"Old","primary_root":"/old","roots":[{"path":"/old","mode":"rw","primary":true}],"generation":1,"created_at":0},
        {"workspace_id":"kept","name":"Kept","primary_root":"/kept","roots":[{"path":"/kept","mode":"rw","primary":true}],"generation":1,"created_at":0}
      ]
    }"#;
    fs::write(paths.workspace_list(), list).unwrap();

    assert_eq!(
        check_or_migrate_at(&paths.root, 42).unwrap(),
        LayoutStatus::Migrated { from: 1 }
    );
    let registry = RegistryService::open(paths).expect("open");
    let page = registry.list_workspaces(None, 10).expect("list");
    assert_eq!(page.page.items.len(), 1);
    assert_eq!(page.page.items[0].id.as_str(), "kept");
}
