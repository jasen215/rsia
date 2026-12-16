#![allow(dead_code, unused_imports)]
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore,
};

#[test]
fn in_memory_store_round_trips_and_reports_state() {
    let store = InMemorySecretStore::new();
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    assert_eq!(store.describe(&source).unwrap(), SecretState::Absent);
    store.insert(source.clone(), "v");
    assert_eq!(store.describe(&source).unwrap(), SecretState::Present);
    assert_eq!(store.get(&source).unwrap().expose(), "v");
    assert!(store.delete(&source).unwrap());
    assert!(!store.delete(&source).unwrap());
    assert!(matches!(store.get(&source), Err(SecretError::NotFound)));
}

#[test]
fn in_memory_put_replaces_instead_of_appending() {
    let store = InMemorySecretStore::new();
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    store
        .put(&source, rsia_extension::SecretValue::new("a"))
        .unwrap();
    store
        .put(&source, rsia_extension::SecretValue::new("b"))
        .unwrap();
    assert_eq!(store.get(&source).unwrap().expose(), "b");
}
