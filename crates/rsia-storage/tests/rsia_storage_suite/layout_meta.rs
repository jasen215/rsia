#![allow(dead_code, unused_imports)]
use crate::support;

use std::fs;

use rsia_storage::paths::{
    LAYOUT_META_FILE, LAYOUT_VERSION, LayoutError, LayoutMeta, LayoutStatus, check_or_migrate_at,
    ensure_dirs, read_layout_meta, write_layout_meta,
};
use support::{paths_in, temp_dir};

fn meta_path(root: &std::path::Path) -> std::path::PathBuf {
    root.join(LAYOUT_META_FILE)
}

#[test]
fn a_fresh_root_is_initialized() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();

    let status = check_or_migrate_at(&paths.root, 1_000).unwrap();
    assert_eq!(status, LayoutStatus::Initialized);
    assert_eq!(
        fs::read_to_string(meta_path(&paths.root)).unwrap(),
        "{\"layout_version\":2}\n"
    );
    assert_eq!(
        read_layout_meta(&paths.root).unwrap(),
        Some(LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from: None
        })
    );
}

#[test]
fn the_current_layout_is_unchanged() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    check_or_migrate_at(&paths.root, 1_000).unwrap();

    assert_eq!(
        check_or_migrate_at(&paths.root, 2_000).unwrap(),
        LayoutStatus::Current
    );
    assert_eq!(
        fs::read_to_string(meta_path(&paths.root)).unwrap(),
        "{\"layout_version\":2}\n"
    );
}

#[test]
fn an_older_layout_is_backed_up_then_migrated() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let original = "{\"layout_version\":0}\n";
    fs::write(meta_path(&paths.root), original).unwrap();

    assert_eq!(
        check_or_migrate_at(&paths.root, 2_000).unwrap(),
        LayoutStatus::Migrated { from: 0 }
    );
    assert_eq!(
        read_layout_meta(&paths.root).unwrap(),
        Some(LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from: Some(0)
        })
    );
    assert_eq!(
        fs::read_to_string(meta_path(&paths.root)).unwrap(),
        "{\"layout_version\":2,\"migrated_from\":0}\n"
    );
    let backup = paths
        .backups
        .join("layout")
        .join("2000")
        .join(LAYOUT_META_FILE);
    assert_eq!(fs::read_to_string(backup).unwrap(), original);
}

#[test]
fn newer_layout_is_refused_and_meta_untouched() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    let newer = "{\"layout_version\":99}\n";
    fs::write(meta_path(&paths.root), newer).unwrap();

    let error = check_or_migrate_at(&paths.root, 2_000).unwrap_err();
    assert_eq!(
        error,
        LayoutError::LayoutTooNew {
            found: 99,
            supported: LAYOUT_VERSION
        }
    );
    assert_eq!(error.exit_code(), 1);
    assert_eq!(fs::read_to_string(meta_path(&paths.root)).unwrap(), newer);
    assert!(!paths.backups.join("layout").join("2000").exists());
}

#[test]
fn a_corrupt_layout_file_is_reported_and_untouched() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    fs::write(meta_path(&paths.root), b"{ not json").unwrap();

    let error = check_or_migrate_at(&paths.root, 2_000).unwrap_err();
    assert!(matches!(error, LayoutError::LayoutMetaCorrupt { .. }));
    assert_eq!(
        fs::read_to_string(meta_path(&paths.root)).unwrap(),
        "{ not json"
    );
}

#[test]
fn a_missing_root_is_an_io_error() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    let error = check_or_migrate_at(&paths.root, 1_000).unwrap_err();
    assert!(matches!(error, LayoutError::Io { .. }));
}

#[test]
fn write_layout_meta_round_trips_through_serde() {
    let dir = temp_dir();
    let paths = paths_in(dir.path());
    ensure_dirs(&paths).unwrap();
    write_layout_meta(
        &paths.root,
        &LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from: Some(0),
        },
    )
    .unwrap();
    assert_eq!(
        serde_json::from_str::<LayoutMeta>(&fs::read_to_string(meta_path(&paths.root)).unwrap())
            .unwrap(),
        LayoutMeta {
            layout_version: LAYOUT_VERSION,
            migrated_from: Some(0)
        }
    );
}
