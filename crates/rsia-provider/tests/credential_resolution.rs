#![allow(dead_code, unused_imports)]
//! Credential resolution reads the store every time and fails closed (spec 33).

use std::sync::Arc;

use rsia_core::config::{Compat, ProviderConfig, RetryPolicy, Timeouts};
use rsia_extension::SecretValue;
use rsia_protocol::Timestamp;
use rsia_provider::config::{ResolveError, resolve_credential};
use rsia_provider::oauth::{OAuthTokens, RefreshError};
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretScrubber, SecretSource, SecretStore,
};

fn provider_with(secret_ref: Option<&str>) -> ProviderConfig {
    ProviderConfig {
        provider_id: "main".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: Vec::new(),
        secret_ref: secret_ref.map(str::to_owned),
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn provider_with_ref() -> ProviderConfig {
    provider_with(Some("keychain:main"))
}

#[tokio::test]
async fn resolution_reads_the_store_every_time() {
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    let scrubber = SecretScrubber::new();
    store.put(&source, SecretValue::new("first")).unwrap();
    assert_eq!(
        resolve_credential(&provider_with_ref(), Arc::clone(&store), &scrubber, None)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        "first"
    );
    store.put(&source, SecretValue::new("second")).unwrap();
    assert_eq!(
        resolve_credential(&provider_with_ref(), Arc::clone(&store), &scrubber, None)
            .await
            .unwrap()
            .unwrap()
            .expose(),
        "second"
    );
    let scrubbed = scrubber.scrub("first second");
    assert_eq!(scrubbed, "[REDACTED:secret] [REDACTED:secret]");
}

#[tokio::test]
async fn a_plain_api_key_still_resolves_through_the_store() {
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    store.put(&source, SecretValue::new("sk-live")).unwrap();
    let handle = resolve_credential(&provider_with_ref(), store, &SecretScrubber::new(), None)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(handle.expose(), "sk-live");
}

#[tokio::test]
async fn an_oauth_bundle_without_a_manager_is_unconfigured() {
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let source = SecretSource::Keychain {
        provider_id: "main".into(),
    };
    let bundle = OAuthTokens {
        access_token: "access-1".into(),
        refresh_token: Some("refresh-1".into()),
        expires_at: Timestamp::from_millis(0),
    }
    .encode()
    .unwrap();
    store.put(&source, bundle).unwrap();
    match resolve_credential(&provider_with_ref(), store, &SecretScrubber::new(), None).await {
        Err(ResolveError::OAuth(RefreshError::Unconfigured)) => {}
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn a_missing_secret_is_fail_closed_and_never_falls_back() {
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let scrubber = SecretScrubber::new();
    match resolve_credential(&provider_with_ref(), Arc::clone(&store), &scrubber, None).await {
        Err(ResolveError::Secret(SecretError::NotFound)) => {}
        other => panic!("unexpected: {other:?}"),
    }
    assert!(
        resolve_credential(&provider_with(None), Arc::clone(&store), &scrubber, None)
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn a_malformed_reference_is_a_config_error() {
    let store: Arc<dyn SecretStore> = Arc::new(InMemorySecretStore::new());
    let scrubber = SecretScrubber::new();
    match resolve_credential(
        &provider_with(Some("keychain:other")),
        store,
        &scrubber,
        None,
    )
    .await
    {
        Err(ResolveError::Config(error)) => assert_eq!(error.field(), Some("secret_ref")),
        other => panic!("unexpected: {other:?}"),
    }
}
