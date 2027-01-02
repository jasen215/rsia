//! Policy store placement checks and the accepted-baseline anchor
//! (spec 315.4 §3.1).

use std::fs;
use std::path::{Path, PathBuf};

use rsia_core::security::integrity::{
    ANCHOR_SCHEMA_V1, AnchorComparison, AnchorFile, AnchorRead, AnchorRecord, IntegrityInputs,
    PlacementError, SOURCE_BOOTSTRAP, SOURCE_CONFIRM, anchor_file_for_path, anchor_path,
    compare_anchor, optional_rule_files, read_anchor, record_path, revalidate, verify_optional,
    verify_placement, walked_record_path,
};

struct Store {
    _root: tempfile::TempDir,
    data_root: PathBuf,
    config: PathBuf,
    binary: PathBuf,
    anchor: PathBuf,
}

fn store() -> Store {
    let root = tempfile::tempdir().expect("a temp directory");
    let data_root = root.path().join("data");
    fs::create_dir_all(data_root.join("state")).expect("the data root");
    let config = data_root.join("config.toml");
    fs::write(&config, "schema = 1\n").expect("config.toml");
    let binary = root.path().join("rsia-daemon");
    fs::write(&binary, b"binary").expect("the binary");
    let anchor = anchor_path(&data_root);
    fs::write(&anchor, "{}").expect("the anchor");
    Store {
        data_root,
        config,
        binary,
        anchor,
        _root: root,
    }
}

fn required(store: &Store) -> Vec<&Path> {
    vec![
        store.config.as_path(),
        store.binary.as_path(),
        store.anchor.as_path(),
    ]
}

#[test]
fn p01_a_writable_root_covering_an_input_is_refused() {
    let store = store();
    let error = verify_placement(&required(&store), std::slice::from_ref(&store.data_root))
        .expect_err("a writable root covering config.toml is refused");
    match error {
        PlacementError::WithinWritableRoot { path, root } => {
            assert!(path.ends_with("config.toml"), "{}", path.display());
            assert_eq!(
                root,
                fs::canonicalize(&store.data_root).expect("canonical root")
            );
        }
        other => panic!("expected WithinWritableRoot, got {other:?}"),
    }
}

#[test]
fn p02_a_symlink_input_is_refused() {
    let store = store();
    let link = store.data_root.join("linked.toml");
    std::os::unix::fs::symlink(&store.config, &link).expect("a symlink");
    let error = verify_placement(&[link.as_path()], &[]).expect_err("a symlink is refused");
    assert_eq!(error, PlacementError::Symlink(link));
}

#[test]
fn p03_a_hard_link_alias_is_refused() {
    let store = store();
    let alias = store.data_root.join("alias.toml");
    fs::hard_link(&store.config, &alias).expect("a hard link");
    let error =
        verify_placement(&[store.config.as_path()], &[]).expect_err("a hard-link alias is refused");
    assert_eq!(
        error,
        PlacementError::HardLinkAlias {
            path: store.config.clone(),
            nlink: 2,
        }
    );
}

#[test]
fn p04_a_resolved_path_inside_a_writable_root_is_refused() {
    let store = store();
    let writable = store._root.path().join("workspace");
    fs::create_dir_all(&writable).expect("the workspace");
    fs::write(writable.join("config.toml"), "schema = 1\n").expect("the copied config");
    let through_link = store._root.path().join("link");
    std::os::unix::fs::symlink(&writable, &through_link).expect("a directory symlink");
    let error = verify_placement(
        &[through_link.join("config.toml").as_path()],
        std::slice::from_ref(&writable),
    )
    .expect_err("the resolved path is inside the writable root");
    assert!(
        matches!(error, PlacementError::WithinWritableRoot { .. }),
        "{error:?}"
    );
}

#[test]
fn p05_a_missing_required_input_is_refused() {
    let store = store();
    fs::remove_file(&store.config).expect("remove config.toml");
    let error =
        verify_placement(&[store.config.as_path()], &[]).expect_err("a missing input is refused");
    assert_eq!(error, PlacementError::Missing(store.config.clone()));
}

#[test]
fn p06_an_absent_optional_rule_file_is_fine_but_a_symlink_is_not() {
    let store = store();
    let optional = optional_rule_files(&store.data_root);
    let verified = verify_optional(&optional, &[]).expect("absent rule files are skipped");
    assert!(verified.is_empty(), "{verified:?}");

    let rules = store.data_root.join("permissions.toml");
    std::os::unix::fs::symlink(&store.config, &rules).expect("a symlink");
    let error = verify_optional(&optional, &[]).expect_err("a symlinked rule file is refused");
    assert_eq!(error, PlacementError::Symlink(rules));
}

#[test]
fn p07_a_symlinked_directory_input_is_refused() {
    let store = store();
    let link = store._root.path().join("state-link");
    std::os::unix::fs::symlink(store.data_root.join("state"), &link).expect("a directory symlink");
    let error =
        verify_placement(&[link.as_path()], &[]).expect_err("a symlinked directory is refused");
    assert_eq!(error, PlacementError::Symlink(link));
}

#[test]
fn p08_an_optional_rule_file_inside_a_writable_root_is_refused() {
    let store = store();
    let rules = store.data_root.join("permissions.toml");
    fs::write(&rules, "").expect("permissions.toml");
    let optional = optional_rule_files(&store.data_root);
    let error = verify_optional(&optional, std::slice::from_ref(&store.data_root))
        .expect_err("the rule file is inside a writable root");
    assert!(
        matches!(error, PlacementError::WithinWritableRoot { .. }),
        "{error:?}"
    );
}

#[test]
fn i01_a_rewritten_input_fails_revalidation() {
    let store = store();
    let verified =
        verify_placement(&[store.config.as_path()], &[]).expect("the config is verified");
    fs::write(&store.config, "schema = 1\n# rewritten\n").expect("rewrite config.toml");
    let error = revalidate(&verified[0], &[]).expect_err("the identity moved");
    assert_eq!(error, PlacementError::IdentityChanged(store.config.clone()));
}

#[test]
fn i02_an_unchanged_input_passes_revalidation() {
    let store = store();
    let verified = verify_placement(&required(&store), &[]).expect("the inputs are verified");
    for input in &verified {
        revalidate(input, &[]).expect("nothing moved");
    }
}

#[test]
fn the_inputs_name_config_binary_and_the_anchor_under_state() {
    let store = store();
    let inputs = IntegrityInputs::for_daemon(&store.data_root, store.binary.clone());
    assert_eq!(inputs.config, store.config);
    assert_eq!(inputs.binary, store.binary);
    assert_eq!(inputs.anchor, store.anchor);
    assert!(inputs.anchor.ends_with("state/policy-baseline.json"));
    assert_eq!(inputs.recorded_paths(), [store.config.as_path()]);
    assert_eq!(
        inputs.tracked_paths(),
        [store.config.as_path(), store.binary.as_path()]
    );
}

fn anchor_record(store: &Store) -> AnchorRecord {
    let files: Vec<AnchorFile> = [store.binary.as_path(), store.config.as_path()]
        .iter()
        .map(|path| anchor_file_for_path(path).expect("hash an input"))
        .collect();
    AnchorRecord::new(0, 1_700_000_000_000, SOURCE_BOOTSTRAP, files)
}

fn write_record(path: &Path, record: &AnchorRecord) {
    fs::write(path, serde_json::to_vec(record).expect("encode")).expect("write the record");
}

#[test]
fn a01_the_record_round_trips_with_its_diagnostic_fields() {
    let store = store();
    let record = anchor_record(&store);
    write_record(&store.anchor, &record);
    let AnchorRead::Present(read) = read_anchor(&store.anchor) else {
        panic!("the record reads back");
    };
    assert_eq!(read, record);
    assert_eq!(read.schema, ANCHOR_SCHEMA_V1);
    assert_eq!(read.generation, 0);
    assert_eq!(read.accepted_at, 1_700_000_000_000);
    assert_eq!(read.source, SOURCE_BOOTSTRAP);
    assert_eq!(read.files.len(), 2);
}

#[test]
fn a02_the_record_files_are_sorted_by_path() {
    let store = store();
    let mut files: Vec<AnchorFile> = [store.binary.as_path(), store.config.as_path()]
        .iter()
        .map(|path| anchor_file_for_path(path).expect("hash an input"))
        .collect();
    files.reverse();
    let record = AnchorRecord::new(0, 0, SOURCE_BOOTSTRAP, files);
    let paths: Vec<&str> = record.files.iter().map(|file| file.path.as_str()).collect();
    let sorted = {
        let mut copy = paths.clone();
        copy.sort_unstable();
        copy
    };
    assert_eq!(paths, sorted);
    write_record(&store.anchor, &record);
    let AnchorRead::Present(read) = read_anchor(&store.anchor) else {
        panic!("the record reads back");
    };
    let read_paths: Vec<&str> = read.files.iter().map(|file| file.path.as_str()).collect();
    assert_eq!(read_paths, sorted);
}

#[test]
fn a03_only_a_missing_record_is_absent() {
    let store = store();
    assert_eq!(
        read_anchor(&store.data_root.join("no-such.json")),
        AnchorRead::Absent
    );

    let cases = [
        ("not json", "not json".to_owned()),
        (
            "missing schema",
            serde_json::json!({ "files": [] }).to_string(),
        ),
        (
            "missing files",
            serde_json::json!({ "schema": 1 }).to_string(),
        ),
        (
            "unknown schema",
            serde_json::json!({ "schema": 2, "files": [] }).to_string(),
        ),
    ];
    for (name, text) in cases {
        fs::write(&store.anchor, text).expect("write the record");
        match read_anchor(&store.anchor) {
            AnchorRead::Unusable(reason) => assert!(!reason.is_empty(), "{name}"),
            other => panic!("{name}: expected Unusable, got {other:?}"),
        }
    }
    let directory = store.data_root.join("state");
    assert!(
        matches!(read_anchor(&directory), AnchorRead::Unusable(_)),
        "a directory is not a readable record"
    );
}

#[test]
fn a04_a_difference_reports_added_removed_and_changed_paths() {
    let store = store();
    let record = anchor_record(&store);
    assert_eq!(
        compare_anchor(&record, &record.files),
        AnchorComparison::Match
    );

    let mut changed = record.files.clone();
    changed[0].digest = "00".to_owned();
    assert_eq!(
        compare_anchor(&record, &changed),
        AnchorComparison::Mismatch(vec![record.files[0].path.clone()])
    );

    let removed: Vec<AnchorFile> = record.files[1..].to_vec();
    assert_eq!(
        compare_anchor(&record, &removed),
        AnchorComparison::Mismatch(vec![record.files[0].path.clone()])
    );

    let mut added = record.files.clone();
    added.push(AnchorFile {
        path: "/data/extra.toml".to_owned(),
        size: 1,
        digest: "00".to_owned(),
    });
    assert_eq!(
        compare_anchor(&record, &added),
        AnchorComparison::Mismatch(vec!["/data/extra.toml".to_owned()])
    );
}

#[test]
fn a05_the_record_carries_no_mtime_inode_or_body() {
    let store = store();
    let file = anchor_file_for_path(&store.config).expect("hash config.toml");
    let value = serde_json::to_value(&file).expect("encode");
    let object = value.as_object().expect("an object");
    let mut keys: Vec<&str> = object.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(keys, ["digest", "path", "size"]);
    assert_eq!(file.size, 11);
    assert_eq!(file.digest.len(), 64);
    assert!(
        file.digest
            .chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
}

#[test]
fn a06_a_symlinked_parent_resolves_to_the_canonical_path() {
    let store = store();
    let link = store._root.path().join("through");
    std::os::unix::fs::symlink(&store.data_root, &link).expect("a directory symlink");
    let file = anchor_file_for_path(&link.join("config.toml")).expect("hash through the link");
    let expected = anchor_file_for_path(&store.config).expect("hash the real path");
    assert_eq!(file, expected);
    assert_eq!(file.path, expected.path);
    assert!(file.path.starts_with('/'));
}

#[test]
fn i03_a_touch_rehashes_to_the_same_digest() {
    let store = store();
    let before = anchor_file_for_path(&store.config).expect("hash config.toml");
    let verified = verify_placement(&[store.config.as_path()], &[]).expect("verified");
    let content = fs::read(&store.config).expect("read config.toml");
    std::thread::sleep(std::time::Duration::from_millis(10));
    fs::write(&store.config, &content).expect("rewrite the same bytes");
    let after = anchor_file_for_path(&store.config).expect("hash again");
    assert_eq!(before, after, "same bytes produce the same digest");
    let moved = revalidate(&verified[0], &[]);
    assert!(
        matches!(moved, Err(PlacementError::IdentityChanged(_))),
        "the identity still moved, so the caller re-hashes: {moved:?}"
    );
}

#[test]
fn i04_revalidation_without_writable_roots_skips_only_the_placement_rule() {
    let store = store();
    let root = fs::canonicalize(store._root.path()).expect("canonical root");
    let error = verify_placement(&[store.binary.as_path()], std::slice::from_ref(&root))
        .expect_err("a writable root covering the binary is refused");
    assert!(
        matches!(error, PlacementError::WithinWritableRoot { .. }),
        "{error:?}"
    );
    let verified =
        verify_placement(&[store.binary.as_path()], &[]).expect("verified without roots");
    revalidate(&verified[0], &[]).expect("no writable roots means no placement rule");
    let error = revalidate(&verified[0], std::slice::from_ref(&root))
        .expect_err("the rule still applies when roots are passed");
    assert!(
        matches!(error, PlacementError::WithinWritableRoot { .. }),
        "{error:?}"
    );
}

#[test]
fn p09_a_symlinked_binary_stays_refused_without_writable_roots() {
    let store = store();
    let verified =
        verify_placement(&[store.binary.as_path()], &[]).expect("verified without roots");
    let moved = store._root.path().join("moved-daemon");
    fs::rename(&store.binary, &moved).expect("move the binary");
    std::os::unix::fs::symlink(&moved, &store.binary).expect("a symlink");
    let error = revalidate(&verified[0], &[]).expect_err("a symlink is still refused");
    assert_eq!(error, PlacementError::Symlink(store.binary.clone()));
}

#[test]
fn a08_a_confirm_record_carries_the_confirm_source() {
    let store = store();
    let files = vec![anchor_file_for_path(&store.config).expect("hash config.toml")];
    let record = AnchorRecord::new(3, 1_700_000_000_000, SOURCE_CONFIRM, files.clone());
    write_record(&store.anchor, &record);
    let AnchorRead::Present(read) = read_anchor(&store.anchor) else {
        panic!("the confirmed record reads back");
    };
    assert_eq!(read.source, "confirm");
    assert_eq!(read.generation, 3);
    assert_eq!(read.files, files);
}

#[test]
fn a09_a_record_path_is_the_canonical_slash_form() {
    let store = store();
    let file = anchor_file_for_path(&store.config).expect("hash config.toml");
    assert_eq!(record_path(&store.config), file.path);
    assert!(!record_path(&store.config).contains('\\'));
    assert_eq!(
        record_path(Path::new(&record_path(&store.config))),
        record_path(&store.config),
        "the record form is idempotent"
    );
    #[cfg(unix)]
    {
        let link = store._root.path().join("through");
        std::os::unix::fs::symlink(&store.data_root, &link).expect("a directory symlink");
        assert_eq!(
            record_path(&link.join("config.toml")),
            record_path(&store.config)
        );
    }
}

#[test]
fn a07_a_rewrite_keeps_fields_this_build_does_not_know() {
    let store = store();
    let written = serde_json::json!({
        "schema": ANCHOR_SCHEMA_V1,
        "files": [],
        "future": { "nested": [1, 2] },
        "note": "keep",
    });
    fs::write(&store.anchor, written.to_string()).expect("write the record");
    let AnchorRead::Present(read) = read_anchor(&store.anchor) else {
        panic!("a record with unknown fields still reads");
    };
    let value = serde_json::to_value(&read).expect("encode");
    assert_eq!(value["future"], serde_json::json!({"nested": [1, 2]}));
    assert_eq!(value["note"], serde_json::json!("keep"));
    assert_eq!(value["schema"], serde_json::json!(ANCHOR_SCHEMA_V1));
    assert!(value["files"].is_array(), "{value}");

    write_record(&store.anchor, &read);
    let AnchorRead::Present(again) = read_anchor(&store.anchor) else {
        panic!("the rewritten record reads back");
    };
    assert_eq!(again, read);
    let value = serde_json::to_value(&again).expect("encode again");
    assert_eq!(value["future"], serde_json::json!({"nested": [1, 2]}));
    assert_eq!(value["note"], serde_json::json!("keep"));

    let plain = AnchorRecord::new(0, 0, SOURCE_BOOTSTRAP, Vec::new());
    assert_eq!(
        serde_json::to_string(&plain).expect("encode a plain record"),
        r#"{"schema":1,"generation":0,"accepted_at":0,"source":"bootstrap","files":[]}"#,
        "an empty unknown-field set adds no keys"
    );

    let mut replacement = AnchorRecord::new(7, 1_700_000_000_001, SOURCE_CONFIRM, Vec::new());
    let fresh = serde_json::to_value(&replacement).expect("encode the replacement");
    assert!(
        fresh["future"].is_null(),
        "a new record starts with no extras"
    );
    replacement.keep_unknown_fields_from(&read);
    let carried = serde_json::to_value(&replacement).expect("encode the carried record");
    assert_eq!(carried["future"], serde_json::json!({"nested": [1, 2]}));
    assert_eq!(carried["note"], serde_json::json!("keep"));
    assert_eq!(carried["generation"], serde_json::json!(7));
}

#[cfg(unix)]
#[test]
fn a10_a_walked_record_path_keeps_the_walk_spelling() {
    let store = store();
    let target = store._root.path().join("credential-target");
    fs::write(&target, "secret").expect("a credential target");
    let link = store.data_root.join("credential-link");
    std::os::unix::fs::symlink(&target, &link).expect("a credential symlink");
    let walked = walked_record_path(&link);
    assert_eq!(walked, link.to_string_lossy());
    assert_eq!(
        record_path(&link),
        record_path(&target),
        "the resolving form names the target"
    );
    assert_ne!(
        walked,
        record_path(&link),
        "the walk spelling is not resolved"
    );
}
