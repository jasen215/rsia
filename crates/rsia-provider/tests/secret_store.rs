#![allow(dead_code, unused_imports)]
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use rsia_extension::SecretValue;
use rsia_provider::secret::{
    SecretDirState, SecretError, SecretSource, SecretState, SecretStore, StoreSecretStore,
    SystemSecretStore, inspect_secrets_dir,
};

fn store(root: &Path) -> StoreSecretStore {
    StoreSecretStore::new(root)
}
fn source(id: &str) -> SecretSource {
    SecretSource::Store {
        entry_id: id.into(),
    }
}

#[test]
fn put_get_delete_round_trip() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    assert_eq!(
        s.describe(&source("providers/a")).unwrap(),
        SecretState::Absent
    );
    s.put(&source("providers/a"), SecretValue::new("v1"))
        .unwrap();
    assert_eq!(s.get(&source("providers/a")).unwrap().expose(), "v1");
    s.put(&source("providers/a"), SecretValue::new("v2"))
        .unwrap();
    assert_eq!(s.get(&source("providers/a")).unwrap().expose(), "v2");
    assert!(s.delete(&source("providers/a")).unwrap());
    assert!(!s.delete(&source("providers/a")).unwrap());
}

#[test]
fn loose_permissions_are_insecure() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let src = source("providers/a");
    s.put(&src, SecretValue::new("v")).unwrap();
    let secrets = dir.path().join("secrets");
    let creds = secrets.join("credentials");
    let key = secrets.join("master_key");

    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Insecure);
    assert_eq!(s.describe(&src), Err(SecretError::Insecure));
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Insecure);
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();

    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Insecure);
}

#[test]
fn a_missing_master_key_is_corrupt_and_not_rebuilt() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let src = source("providers/a");
    s.put(&src, SecretValue::new("v")).unwrap();
    let key = dir.path().join("secrets").join("master_key");
    std::fs::remove_file(&key).unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Corrupt);
    assert_eq!(s.describe(&src), Err(SecretError::Corrupt));
    assert_eq!(
        s.put(&src, SecretValue::new("w")),
        Err(SecretError::Corrupt)
    );
    assert!(!key.exists(), "the key must not be regenerated");
}

#[test]
fn a_corrupt_master_key_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let src = source("providers/a");
    s.put(&src, SecretValue::new("v")).unwrap();
    let key = dir.path().join("secrets").join("master_key");
    std::fs::write(&key, b"short").unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Corrupt);
}

#[test]
fn a_whole_directory_backup_decrypts_but_credentials_alone_do_not() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let src = source("providers/a");
    s.put(&src, SecretValue::new("v")).unwrap();

    let whole = tempfile::tempdir().unwrap();
    copy_dir(&dir.path().join("secrets"), &whole.path().join("secrets"));
    assert_eq!(store(whole.path()).get(&src).unwrap().expose(), "v");

    let partial = tempfile::tempdir().unwrap();
    let partial_secrets = partial.path().join("secrets");
    std::fs::create_dir(&partial_secrets).unwrap();
    std::fs::set_permissions(&partial_secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::copy(
        dir.path().join("secrets").join("credentials"),
        partial_secrets.join("credentials"),
    )
    .unwrap();
    std::fs::set_permissions(
        partial_secrets.join("credentials"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    assert_eq!(
        store(partial.path()).get(&src).unwrap_err(),
        SecretError::Corrupt
    );
}

#[test]
fn concurrent_puts_to_one_entry_leave_a_readable_file() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let src = source("providers/a");
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let root = root.clone();
            let src = src.clone();
            std::thread::spawn(move || {
                StoreSecretStore::new(root)
                    .put(&src, SecretValue::new(format!("v{i}")))
                    .unwrap();
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    let value = store(&root).get(&src).unwrap().expose().to_owned();
    assert!(value.starts_with('v'), "{value}");
    assert_eq!(inspect_secrets_dir(&root), SecretDirState::Ready);
}

#[test]
fn concurrent_puts_to_different_entries_do_not_lose_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();
    let handles: Vec<_> = (0..8)
        .map(|i| {
            let root = root.clone();
            std::thread::spawn(move || {
                StoreSecretStore::new(root)
                    .put(
                        &SecretSource::Store {
                            entry_id: format!("providers/{i}"),
                        },
                        SecretValue::new(format!("v{i}")),
                    )
                    .unwrap();
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    for i in 0..8 {
        assert_eq!(
            store(&root)
                .get(&SecretSource::Store {
                    entry_id: format!("providers/{i}")
                })
                .unwrap()
                .expose(),
            format!("v{i}")
        );
    }
}

#[test]
fn oversized_values_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let error = store(dir.path())
        .put(&source("providers/a"), SecretValue::new("a".repeat(8193)))
        .unwrap_err();
    assert_eq!(error, SecretError::Insecure);
}

#[test]
fn a_future_format_version_is_corrupt() {
    let dir = tempfile::tempdir().unwrap();
    let s = store(dir.path());
    let src = source("providers/a");
    s.put(&src, SecretValue::new("v")).unwrap();
    let creds = dir.path().join("secrets").join("credentials");
    let text = std::fs::read_to_string(&creds).unwrap();
    std::fs::write(&creds, text.replace("version = 1", "version = 2")).unwrap();
    assert_eq!(s.get(&src).unwrap_err(), SecretError::Corrupt);
}

#[test]
fn system_store_dispatches_store_sources() {
    let dir = tempfile::tempdir().unwrap();
    let system = SystemSecretStore::new(dir.path());
    let src = source("providers/a");
    system.put(&src, SecretValue::new("v")).unwrap();
    assert_eq!(
        SystemSecretStore::new(dir.path())
            .get(&src)
            .unwrap()
            .expose(),
        "v"
    );
}

#[test]
fn the_wire_credential_bound_matches_the_store_bound() {
    assert_eq!(
        rsia_protocol::MAX_CREDENTIAL_BYTES,
        rsia_provider::secret::MAX_SECRET_BYTES
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir(to).unwrap();
    std::fs::set_permissions(to, std::fs::Permissions::from_mode(0o700)).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        std::fs::copy(entry.path(), &target).unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
}
