#![allow(dead_code, unused_imports)]
//! The daemon OAuth refresh manager (spec 137).
//!
//! Concurrent resolutions must refresh once and share the rotated bundle, a
//! permanent rejection must not be retried until the bundle changes, and a
//! bundle that is not due must never reach the network.

use std::sync::Arc;

use rsia_core::config::ProviderConfig;
use rsia_extension::SecretValue;
use rsia_protocol::Timestamp;
use rsia_provider::config::DeploymentConfig;
use rsia_provider::oauth::{OAuthTokenManager, OAuthTokens, RefreshError};
use rsia_provider::secret::{InMemorySecretStore, SecretScrubber, SecretSource, SecretStore};

#[path = "support/oauth.rs"]
mod oauth_support;

use oauth_support::{FixedClock, ScriptedTokenTransport, error_json, token_json};

const NOW: i64 = 1_700_000_000_000;

fn provider() -> ProviderConfig {
    let deployment: DeploymentConfig = toml::from_str(
        r#"
schema = "rsia.deployment/v1"

[[providers]]
provider_id = "a"
kind = "openai_compatible"
base_url = "https://example.test/v1"
secret_ref = "store:providers/a"

[providers.oauth]
authorization_url = "https://auth.example/authorize"
token_url = "https://auth.example/token"
client_id = "rsia"
scopes = ["read"]

[[providers.models]]
model = "m"
context_window = 4096
max_output_tokens = 512
"#,
    )
    .expect("the minimal deployment parses");
    deployment
        .providers
        .into_iter()
        .next()
        .expect("the deployment declares one provider")
}

fn source() -> SecretSource {
    SecretSource::Store {
        entry_id: "providers/a".into(),
    }
}

fn raw_bundle(access: &str, refresh: Option<&str>, expires_at: i64) -> String {
    OAuthTokens {
        access_token: access.into(),
        refresh_token: refresh.map(str::to_owned),
        expires_at: Timestamp::from_millis(expires_at),
    }
    .encode()
    .expect("the test bundle encodes")
    .expose()
    .to_owned()
}

fn expired_raw(refresh: &str) -> String {
    raw_bundle("access-1", Some(refresh), NOW - 1_000)
}

fn expired_bundle(refresh: &str) -> SecretValue {
    SecretValue::new(expired_raw(refresh))
}

#[tokio::test]
async fn concurrent_resolutions_refresh_once() {
    let store = Arc::new(InMemorySecretStore::new());
    let source = source();
    store.put(&source, expired_bundle("refresh-1")).unwrap();
    let transport = Arc::new(ScriptedTokenTransport::new(vec![Ok(token_json(
        "access-2",
        Some("refresh-2"),
        3600,
    ))]));
    let manager = Arc::new(OAuthTokenManager::new(
        transport.clone(),
        Arc::new(FixedClock(NOW)),
    ));
    let mut handles = Vec::new();
    for _ in 0..8 {
        let manager = Arc::clone(&manager);
        let store = Arc::clone(&store);
        let source = source.clone();
        handles.push(tokio::spawn(async move {
            manager
                .resolve_bundle(
                    &provider(),
                    store,
                    &source,
                    &expired_raw("refresh-1"),
                    &SecretScrubber::new(),
                )
                .await
        }));
    }
    for handle in handles {
        assert_eq!(handle.await.unwrap().unwrap().expose(), "access-2");
    }
    assert_eq!(transport.requests().len(), 1);
    let saved = store.get(&source).unwrap();
    let saved = OAuthTokens::decode(saved.expose()).unwrap();
    assert_eq!(saved.refresh_token.as_deref(), Some("refresh-2"));
}

#[tokio::test]
async fn a_permanent_rejection_is_not_retried_until_the_bundle_changes() {
    let transport = Arc::new(ScriptedTokenTransport::new(vec![
        Ok(error_json("invalid_grant")),
        Ok(token_json("access-2", Some("refresh-2"), 3600)),
    ]));
    let manager = OAuthTokenManager::new(transport.clone(), Arc::new(FixedClock(NOW)));
    let store = Arc::new(InMemorySecretStore::new());
    store.put(&source(), expired_bundle("refresh-1")).unwrap();
    assert_eq!(
        manager
            .resolve_bundle(
                &provider(),
                store.clone(),
                &source(),
                &expired_raw("refresh-1"),
                &SecretScrubber::new(),
            )
            .await
            .unwrap_err(),
        RefreshError::Permanent
    );
    assert_eq!(
        manager
            .resolve_bundle(
                &provider(),
                store.clone(),
                &source(),
                &expired_raw("refresh-1"),
                &SecretScrubber::new(),
            )
            .await
            .unwrap_err(),
        RefreshError::Permanent
    );
    assert_eq!(transport.requests().len(), 1);
    store.put(&source(), expired_bundle("refresh-9")).unwrap();
    assert_eq!(
        manager
            .resolve_bundle(
                &provider(),
                store,
                &source(),
                &expired_raw("refresh-9"),
                &SecretScrubber::new(),
            )
            .await
            .unwrap()
            .expose(),
        "access-2"
    );
    assert_eq!(transport.requests().len(), 2);
}

#[tokio::test]
async fn a_waiter_refreshes_a_rotated_bundle_that_is_still_due() {
    let store = Arc::new(InMemorySecretStore::new());
    let source = source();
    store.put(&source, expired_bundle("refresh-1")).unwrap();
    // The first refresh issues an access token that is already due
    // (`expires_in = 0`), so the waiter that adopts it must refresh again
    // instead of trusting the rotation.
    let transport = Arc::new(ScriptedTokenTransport::new(vec![
        Ok(token_json("access-2", Some("refresh-2"), 0)),
        Ok(token_json("access-3", Some("refresh-3"), 3600)),
    ]));
    let manager = Arc::new(OAuthTokenManager::new(
        transport.clone(),
        Arc::new(FixedClock(NOW)),
    ));
    let mut handles = Vec::new();
    for _ in 0..2 {
        let manager = Arc::clone(&manager);
        let store = Arc::clone(&store);
        let source = source.clone();
        handles.push(tokio::spawn(async move {
            manager
                .resolve_bundle(
                    &provider(),
                    store,
                    &source,
                    &expired_raw("refresh-1"),
                    &SecretScrubber::new(),
                )
                .await
        }));
    }
    let mut exposed = Vec::new();
    for handle in handles {
        exposed.push(handle.await.unwrap().unwrap().expose().to_owned());
    }
    exposed.sort();
    assert_eq!(exposed, ["access-2", "access-3"]);
    // Pinned: the still-due rotation costs exactly one more request.
    assert_eq!(transport.requests().len(), 2);
    let saved = OAuthTokens::decode(store.get(&source).unwrap().expose()).unwrap();
    assert_eq!(saved.access_token, "access-3");
    assert_eq!(saved.refresh_token.as_deref(), Some("refresh-3"));
}

#[tokio::test]
async fn a_non_expiring_bundle_is_used_without_a_request() {
    let transport = Arc::new(ScriptedTokenTransport::new(vec![]));
    let manager = OAuthTokenManager::new(transport.clone(), Arc::new(FixedClock(NOW)));
    let raw = raw_bundle("access-1", Some("refresh-1"), NOW + 3_600_000);
    assert_eq!(
        manager
            .resolve_bundle(
                &provider(),
                Arc::new(InMemorySecretStore::new()),
                &source(),
                &raw,
                &SecretScrubber::new(),
            )
            .await
            .unwrap()
            .expose(),
        "access-1"
    );
    assert!(transport.requests().is_empty());
}
