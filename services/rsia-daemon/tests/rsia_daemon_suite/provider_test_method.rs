#![allow(dead_code, unused_imports)]
//! `provider.test` through the router (spec 32 rule 25; AC-2, AC-7, AC-21).

use std::sync::Arc;
use std::time::Instant;

use rsia_core::config::{
    Compat, DeploymentConfig, ModelSpec, ProviderConfig, RetryPolicy, Timeouts,
};
use rsia_core::sandbox::{
    PlatformFacts, SandboxConfig, SandboxPaths, SandboxService, detect_platform,
};
use rsia_daemon::{
    ConfigService, ConfigServiceDeps, DAEMON_PROTOCOL_VERSION, DaemonShared, ProviderFactory,
    PublicationStore, PublicationWriter, Router, TestCache,
};
use rsia_extension::SecretValue;
use rsia_protocol::{ErrorCode, Timestamp};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::secret::{
    InMemorySecretStore, SecretError, SecretSource, SecretState, SecretStore,
};
use rsia_storage::{Overrides, PlatformEnv, SqliteIndex, resolve_with};
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};
use serde_json::json;
use tokio::sync::watch;

fn spec() -> ModelSpec {
    ModelSpec {
        model: "m".into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn deployment() -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: "rsia.deployment/v1".into(),
        context_budget: None,
        model: None,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![ProviderConfig {
            provider_id: "p".into(),
            kind: "openai_compatible".into(),
            base_url: "https://example.test/v1".into(),
            models: vec![spec()],
            secret_ref: None,
            oauth: None,
            native_compaction: None,
            compat: Compat::default(),
            timeouts: Timeouts::default(),
            retry: RetryPolicy::default(),
        }],
        agents: std::collections::BTreeMap::new(),
        model_aliases: std::collections::BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

fn shared(
    deployment: DeploymentConfig,
    responses: Vec<ScriptedResponse>,
) -> (Arc<DaemonShared>, Arc<ScriptedTransport>) {
    shared_with_secret_line(deployment, None, responses, memory_store())
}

/// A sibling of [`shared`] whose deployment and `config.toml` carry one
/// `secret_ref`.
fn shared_with_secret_ref(secret_ref: &str) -> (Arc<DaemonShared>, Arc<ScriptedTransport>) {
    shared_with_secret_store(secret_ref, Vec::new(), memory_store())
}

fn shared_with_secret_store(
    secret_ref: &str,
    responses: Vec<ScriptedResponse>,
    secrets: Arc<dyn SecretStore>,
) -> (Arc<DaemonShared>, Arc<ScriptedTransport>) {
    let mut deployment = deployment();
    deployment.providers[0].secret_ref = Some(secret_ref.to_string());
    shared_with_secret_line(deployment, Some(secret_ref), responses, secrets)
}

fn memory_store() -> Arc<dyn SecretStore> {
    Arc::new(InMemorySecretStore::new())
}

fn shared_with_secret_line(
    deployment: DeploymentConfig,
    secret_ref: Option<&str>,
    responses: Vec<ScriptedResponse>,
    secrets: Arc<dyn SecretStore>,
) -> (Arc<DaemonShared>, Arc<ScriptedTransport>) {
    let secret_line = secret_ref.map_or_else(String::new, |secret_ref| {
        format!("secret_ref = \"{secret_ref}\"\n")
    });
    let reasoning_line = deployment.providers[0].models[0]
        .reasoning
        .as_ref()
        .map_or_else(String::new, |reasoning| {
            format!(
                "reasoning = {{ effort = \"{}\" }}\n",
                reasoning.effort.as_str()
            )
        });
    shared_from_document(
        &format!(
            r#"
[model]
default_provider = "p"
default_model = "m"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"
{secret_line}

[[providers.models]]
model = "m"
context_window = 4096
max_output_tokens = 512
{reasoning_line}
"#
        ),
        responses,
        secrets,
    )
}

/// The daemon reads the deployment from the published snapshot, so the
/// provider-test fixture writes the document to a temporary root.
fn shared_from_document(
    document: &str,
    responses: Vec<ScriptedResponse>,
    secrets: Arc<dyn SecretStore>,
) -> (Arc<DaemonShared>, Arc<ScriptedTransport>) {
    let config_root = tempfile::tempdir().unwrap();
    std::fs::write(config_root.path().join("config.toml"), document).unwrap();
    let overrides = Overrides {
        root: Some(config_root.path().to_path_buf()),
        socket: None,
    };
    let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
    std::mem::forget(config_root);
    let (shutdown, _receiver) = watch::channel(false);
    let log_dir = tempfile::tempdir().unwrap();
    let log = Arc::new(rsia_daemon::DaemonLog::open(log_dir.path()).unwrap());
    std::mem::forget(log_dir);
    let transport = Arc::new(ScriptedTransport::new(responses));
    let builder = Arc::new(ProviderBuilder {
        transport: Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    });
    let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
    let config = Arc::new(ConfigService::open(ConfigServiceDeps {
        paths: paths.clone(),
        store: Arc::clone(&index) as Arc<dyn PublicationStore>,
        registry: None,
        builder: Arc::clone(&builder) as Arc<dyn ProviderFactory>,
        clock: Arc::new(rsia_core::turn::SystemClock),
        log: Arc::clone(&log),
        env: Arc::new(std::collections::BTreeMap::new()),
        writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
    }));
    config
        .reconcile_startup()
        .expect("the provider-test configuration reconciles");
    let workspace_leases = Arc::new(rsia_daemon::WorkspaceLeases::new(
        Arc::clone(&index),
        Arc::new(rsia_core::turn::SystemClock),
    ));
    let sandbox = Arc::new(SandboxService::for_test(
        SandboxConfig::default(),
        SandboxPaths {
            data_root: paths.root.clone(),
            socket: paths.socket.clone(),
        },
        detect_platform(&PlatformFacts::system()),
    ));
    let mcp = rsia_daemon::McpHost::inactive(Arc::clone(&log));
    let estop = Arc::new(rsia_daemon::estop::EstopService::new(
        Arc::clone(&index),
        Arc::new(rsia_core::turn::SystemClock),
    ));
    let attachment_hub = Arc::new(rsia_daemon::AttachmentHub::new(
        DAEMON_PROTOCOL_VERSION,
        Arc::new(rsia_core::turn::SystemClock),
        Arc::clone(&log),
    ));
    let registry_permissions = Arc::new(rsia_daemon::PermissionService::for_test(
        paths.root.join("permissions"),
        paths.root.join("workspaces"),
    ));
    let shared = Arc::new(DaemonShared {
        paths,
        started_at: Instant::now(),
        protocol_version: DAEMON_PROTOCOL_VERSION,
        index,
        registry: None,
        shutdown,
        log,
        config,
        provider_builder: builder,
        provider_test_cache: Arc::new(TestCache::new()),
        workspace_leases,
        turn: None,
        estop,
        sandbox,
        host_probe: "unavailable: test".to_owned(),
        sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
            Arc::new(rsia_core::sandbox::NoopAudit),
            registry_permissions,
        )),
        secrets,
        oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
        connections: Arc::new(rsia_daemon::ConnectionSenders::new()),
        attachment_hub,
        mcp,
        channel: None,
        cron: None,
        security_publication: Arc::new(rsia_core::security::SecurityPublication::new()),
    });
    (shared, transport)
}

/// A store whose `describe` always reports an unreadable reference.
struct DeniedStore;

impl SecretStore for DeniedStore {
    fn get(&self, _source: &SecretSource) -> Result<SecretValue, SecretError> {
        Err(SecretError::Backend)
    }

    fn put(&self, _source: &SecretSource, _value: SecretValue) -> Result<(), SecretError> {
        Err(SecretError::Backend)
    }

    fn delete(&self, _source: &SecretSource) -> Result<bool, SecretError> {
        Err(SecretError::Backend)
    }

    fn describe(&self, _source: &SecretSource) -> Result<SecretState, SecretError> {
        Err(SecretError::Denied)
    }
}

fn context() -> rsia_daemon::ConnectionContext {
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    rsia_daemon::ConnectionContext::new(1, outbound)
}

fn ok_response() -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                br#"data: {"choices":[{"delta":{"content":"ok"}}]}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(
                br#"data: {"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":1}}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

#[tokio::test]
async fn provider_test_returns_the_view() {
    let (shared, transport) = shared(deployment(), vec![ok_response()]);
    let router = Router::from_catalog(shared);
    let view = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(view["provider_id"], "p");
    assert_eq!(view["model"], "m");
    assert_eq!(view["input_tokens"], 3);
    assert_eq!(view["output_tokens"], 1);
    assert_eq!(view["finish_reason"], "stop");
    assert!(view.get("reasoning_effort").is_none());
    let shape = &view["request_shape"];
    assert_eq!(shape["dialect"], "openrouter");
    assert!(shape.get("effort").is_none(), "{shape}");
    assert_eq!(
        shape["fields"],
        json!(["max_tokens", "stream_options.include_usage"])
    );
    assert_eq!(
        shape["body_bytes"].as_u64().expect("a byte count"),
        u64::try_from(transport.requests()[0].body.len()).expect("fits")
    );
}

/// A deployment whose default provider is `p`; `q` is only reachable through
/// the explicit `provider` parameter.
const TWO_PROVIDERS: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 4096
max_output_tokens = 512

[[providers]]
provider_id = "q"
kind = "openai_compatible"
base_url = "https://q.example.test/v1"
[[providers.models]]
model = "qm"
context_window = 4096
max_output_tokens = 512
"#;

#[tokio::test]
async fn provider_test_selects_a_provider_that_is_not_the_default() {
    let (shared, _) = shared_from_document(TWO_PROVIDERS, vec![ok_response()], memory_store());
    let view = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0", "provider": "q"}),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(view["provider_id"], "q");
    assert_eq!(view["model"], "qm");
}

#[tokio::test]
async fn provider_test_reports_an_unknown_provider_as_not_found() {
    let (shared, transport) = shared(deployment(), vec![ok_response()]);
    let error = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0", "provider": "missing"}),
            &context(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::NotFound_.number());
    assert_eq!(transport.request_count(), 0);
}

#[tokio::test]
async fn provider_test_without_any_provider_is_unavailable() {
    let (shared, transport) = shared_from_document("", vec![ok_response()], memory_store());
    let error = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::ProviderUnavailable.number());
    assert_eq!(transport.request_count(), 0);
}

#[tokio::test]
async fn provider_test_replays_a_result_for_the_same_key() {
    let (shared, transport) = shared(deployment(), vec![ok_response()]);
    let router = Router::from_catalog(shared);
    for _ in 0..2 {
        router
            .dispatch(
                "provider.test",
                json!({"protocol_version": "1.0", "idempotency_key": "same"}),
                &context(),
            )
            .await
            .unwrap();
    }
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn provider_test_maps_auth_failure_to_unauthorized() {
    let (shared, _) = shared(deployment(), vec![ScriptedResponse::json(401, "{}")]);
    let router = Router::from_catalog(shared);
    let error = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
}

#[tokio::test]
async fn an_absent_reference_fails_without_a_network_request() {
    // The fixture's in-memory store never consults the environment, so the
    // state is absent regardless of any value the process happens to hold.
    let (shared, transport) = shared_with_secret_ref("keychain:p");
    let router = Router::from_catalog(shared);
    let error = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .expect_err("an absent reference must fail");
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
    let data = error.data.expect("data carries the state");
    let details = &data["details"];
    assert_eq!(details["secret_state"], "absent");
    assert_eq!(details["secret_ref"], "keychain:p");
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn an_unreadable_reference_reports_the_error_without_a_network_request() {
    let (shared, transport) =
        shared_with_secret_store("keychain:p", Vec::new(), Arc::new(DeniedStore));
    let router = Router::from_catalog(shared);
    let error = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .expect_err("an unreadable reference must fail");
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
    let data = error.data.expect("data carries the state");
    let details = &data["details"];
    assert_eq!(details["secret_error"], "denied");
    assert_eq!(details["secret_ref"], "keychain:p");
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_present_reference_is_reported_in_the_view() {
    let store = InMemorySecretStore::new();
    store.insert(
        SecretSource::Keychain {
            provider_id: "p".into(),
        },
        "SENTINEL-KEY",
    );
    let (shared, transport) =
        shared_with_secret_store("keychain:p", vec![ok_response()], Arc::new(store));
    let router = Router::from_catalog(shared);
    let view = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(view["secret_state"], "present");
    assert_eq!(view["secret_ref"], "keychain:p");
    assert_eq!(transport.request_count(), 1);
    let text = serde_json::to_string(&view).unwrap();
    assert!(!text.contains("SENTINEL-KEY"), "{text}");
}

/// A deployment with one provider whose `keychain:p` reference can hold an
/// OAuth bundle, so a `provider.test` can exercise the refresh path.
const OAUTH_PROVIDER: &str = r#"
[model]
default_provider = "p"
default_model = "m"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://example.test/v1"
secret_ref = "keychain:p"

[providers.oauth]
authorization_url = "https://auth.example/authorize"
token_url = "https://auth.example/token"
client_id = "rsia"
scopes = ["read"]

[[providers.models]]
model = "m"
context_window = 4096
max_output_tokens = 512
"#;

/// A stored, expired `oat1:` bundle must reach the daemon's manager. The
/// fixture manager is `disabled()`, so a refresh is attempted and fails
/// transiently: `Unauthorized` with `reason=oauth_refresh` proves the manager
/// was consulted rather than `None` (which would report `unconfigured`).
#[tokio::test]
async fn an_expired_oauth_bundle_is_refreshed_through_the_daemon_manager() {
    let store = InMemorySecretStore::new();
    let bundle = rsia_provider::oauth::OAuthTokens {
        access_token: "access-1".into(),
        refresh_token: Some("refresh-1".into()),
        expires_at: Timestamp::from_millis(0),
    }
    .encode()
    .expect("the test bundle encodes");
    store.insert(
        SecretSource::Keychain {
            provider_id: "p".into(),
        },
        bundle.expose(),
    );
    let (shared, transport) = shared_from_document(OAUTH_PROVIDER, Vec::new(), Arc::new(store));
    let error = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .expect_err("an unrefreshable bundle must fail");
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
    let data = error.data.expect("data carries the failure");
    let details = &data["details"];
    assert_eq!(details["reason"], "oauth_refresh");
    assert_eq!(details["class"], "transient");
    // A transient failure can succeed unchanged, so it must not send the user
    // to a login that would not fix it.
    assert!(details.get("hint").is_none(), "{details}");
    assert!(transport.requests().is_empty());
}

/// p137 AC-1: an expired bundle with no refresh token cannot be renewed, so
/// `provider.test` answers `Unauthorized` and names the one command that
/// replaces the bundle. The bundle has no usable access token for the probe.
#[tokio::test]
async fn an_expired_oauth_bundle_returns_unauthorized_with_a_login_hint() {
    let store = InMemorySecretStore::new();
    let bundle = rsia_provider::oauth::OAuthTokens {
        access_token: "old".into(),
        refresh_token: None,
        expires_at: Timestamp::from_millis(0),
    }
    .encode()
    .expect("the test bundle encodes");
    store.insert(
        SecretSource::Keychain {
            provider_id: "p".into(),
        },
        bundle.expose(),
    );
    let (shared, transport) = shared_from_document(OAUTH_PROVIDER, Vec::new(), Arc::new(store));
    let error = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .expect_err("an unrenewable bundle must fail");
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
    let data = error.data.expect("data carries the failure");
    let details = &data["details"];
    assert_eq!(details["reason"], "oauth_refresh");
    assert_eq!(details["class"], "unusable");
    assert_eq!(details["hint"], "rsia provider login p");
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_corrupt_oauth_bundle_returns_unauthorized_with_a_login_hint() {
    let store = InMemorySecretStore::new();
    store.insert(
        SecretSource::Keychain {
            provider_id: "p".into(),
        },
        "oat1:{",
    );
    let (shared, transport) = shared_from_document(OAUTH_PROVIDER, Vec::new(), Arc::new(store));
    let error = Router::from_catalog(shared)
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .expect_err("a corrupt bundle must fail");
    assert_eq!(error.code, ErrorCode::Unauthorized.number());
    let data = error.data.expect("data carries the failure");
    let details = &data["details"];
    assert_eq!(details["reason"], "oauth_refresh");
    assert_eq!(details["class"], "corrupt");
    assert_eq!(details["hint"], "rsia provider login p");
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn provider_test_echoes_off_as_the_configured_level() {
    let mut deployment = deployment();
    deployment.providers[0].models[0].reasoning = Some(rsia_core::config::ReasoningConfig {
        effort: rsia_core::config::ReasoningEffort::Off,
        supported: None,
    });
    let (shared, transport) = shared(deployment, vec![ok_response()]);
    let router = Router::from_catalog(shared);
    let view = router
        .dispatch(
            "provider.test",
            json!({"protocol_version": "1.0"}),
            &context(),
        )
        .await
        .unwrap();
    assert_eq!(view["reasoning_effort"], "off");
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["reasoning"], json!({"effort": "none"}));
    assert!(!body.to_string().contains("\"off\""));
}
