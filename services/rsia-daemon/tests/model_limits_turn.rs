//! Turn-start prefetch and freeze for model limits (spec 32.1 §3.6, §3.8).
//!
//! The fixture builds a real data root, index, registry, and turn-context
//! service, then drives the catalog seam with a scripted catalog that never
//! touches a socket. Every assertion reads the same frozen build a daemon
//! would persist.

#![cfg(unix)]

pub mod support;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use rsia_core::config::{
    CapabilitySource, CatalogCapabilities, CatalogTrust, Compat, ModelSpec, ProviderConfig,
    RetryPolicy, Timeouts,
};
use rsia_core::context::model_limits::{
    CatalogModelLimits, ModelLimitSource, ModelLimitsCache, ModelLimitsObserver, ModelRoute,
};
use rsia_core::domain::WorkspaceMode;
use rsia_daemon::model_limits::ModelLimitsService;
use rsia_daemon::turn_context::{TurnContextService, TurnStart, TurnStartOptions};
use rsia_extension::{CredentialHandle, SeamFuture};
use rsia_protocol::{AgentId, ClientId, RootMode, SessionId, TurnId};
use rsia_provider::OpenAiCompatibleProvider;
use rsia_provider::catalog::{CatalogOutcome, ModelCatalog};
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::secret::SecretScrubber;
use rsia_provider::transport::Transport;
use rsia_storage::registry::{
    CreateSession, RegisterWorkspace, Registry, RegistryService, SystemClock,
};
use rsia_storage::{SqliteIndex, SqliteTurnContextStore};
use rsia_testkit::{ScriptedChunk, ScriptedResponse, ScriptedTransport};

use support::turn_fixture::{TurnFixture, default_input};
use support::{paths, temp_root};

/// The configured context window a deployment document declares.
#[derive(Clone, Copy)]
struct ConfigWindow(u32);

/// The catalog outcome that advertises a window and a capability set.
fn catalog_with(window: u32, capabilities: CatalogCapabilities) -> CatalogOutcome {
    CatalogOutcome::Updated {
        limits: CatalogModelLimits {
            context_window: Some(window),
            ..CatalogModelLimits::default()
        },
        capabilities,
        etag: None,
    }
}

async fn start(fixture: &Fixture) -> TurnStart {
    let prefetched = fixture
        .service
        .prefetch_model_limits(fixture.session, &fixture.scrubber)
        .await
        .unwrap();
    fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits.clone(),
                ..TurnStartOptions::default()
            },
        )
        .expect("start")
}

fn catalog_window(window: u32) -> CatalogOutcome {
    CatalogOutcome::Updated {
        limits: CatalogModelLimits {
            context_window: Some(window),
            ..CatalogModelLimits::default()
        },
        capabilities: CatalogCapabilities::default(),
        etag: None,
    }
}

/// The catalog outcome for a timeout or server failure.
fn catalog_unavailable() -> CatalogOutcome {
    CatalogOutcome::Unavailable
}

/// The catalog outcome for a model the endpoint does not describe.
fn catalog_no_fields() -> CatalogOutcome {
    CatalogOutcome::NoFields
}

#[tokio::test]
async fn an_undeclared_vision_is_frozen_from_the_catalog() {
    let fixture = limits_fixture(
        catalog_with(131_072, CatalogCapabilities { vision: Some(true) }),
        config_window(1_000_000),
    );
    let started = start(&fixture).await;
    let effective = started.build.effective_capabilities();
    assert!(effective.vision);
    assert_eq!(effective.vision_source, CapabilitySource::Catalog);
}

#[tokio::test]
async fn a_catalog_failure_leaves_the_turn_on_the_default_capabilities() {
    let fixture = limits_fixture(catalog_unavailable(), config_window(1_000_000));
    let started = start(&fixture).await;
    let effective = started.build.effective_capabilities();
    assert!(!effective.vision);
    assert_eq!(effective.vision_source, CapabilitySource::Default);
    assert!(effective.tools);
}

#[tokio::test]
async fn a_vision_route_candidate_is_not_skipped_when_the_catalog_supports_it() {
    let fixture = limits_fixture_with_route(catalog_with(
        131_072,
        CatalogCapabilities { vision: Some(true) },
    ));
    let started = start(&fixture).await;
    let route = started.build.context.route().expect("route plan");
    assert_eq!(route.entries[0].skip, None);
    assert_eq!(fixture.catalog_calls.load(Ordering::SeqCst), 1);
}

/// The configurable context window of the fixture deployment.
fn config_window(tokens: u32) -> ConfigWindow {
    ConfigWindow(tokens)
}

/// A data root with one agent, one workspace, one session, and a turn service
/// over the scripted catalog.
struct Fixture {
    _root: tempfile::TempDir,
    _project: tempfile::TempDir,
    service: TurnContextService,
    session: SessionId,
    scrubber: SecretScrubber,
    catalog_calls: Arc<AtomicUsize>,
    credentialed_catalog_calls: Arc<AtomicUsize>,
}

fn limits_fixture(catalog: CatalogOutcome, window: ConfigWindow) -> Fixture {
    limits_fixture_with_trust(CatalogTrust::Authoritative, catalog, window)
}

fn limits_fixture_with_trust(
    trust: CatalogTrust,
    catalog: CatalogOutcome,
    window: ConfigWindow,
) -> Fixture {
    limits_fixture_full(trust, catalog, window, false)
}

fn limits_fixture_with_route(catalog: CatalogOutcome) -> Fixture {
    limits_fixture_full(
        CatalogTrust::Authoritative,
        catalog,
        config_window(1_000_000),
        true,
    )
}

fn limits_fixture_full(
    trust: CatalogTrust,
    catalog: CatalogOutcome,
    window: ConfigWindow,
    route: bool,
) -> Fixture {
    let root = temp_root();
    let paths = paths(&root);
    std::fs::create_dir_all(&paths.root).expect("data root");
    let compat = match trust {
        CatalogTrust::Authoritative => String::new(),
        CatalogTrust::Advisory => "\n[providers.compat]\ncatalog_trust = \"advisory\"\n".to_owned(),
    };
    let route_table = if route {
        r#"
[agents.agent-a.route]
max_attempts = 2

[[agents.agent-a.route.candidates]]
provider_id = "test"
model = "test-model"
required_capabilities = ["vision"]
"#
    } else {
        ""
    };
    let config = format!(
        r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
{route_table}
[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"
{compat}
[[providers.models]]
model = "test-model"
context_window = {}
max_output_tokens = 8192

[[providers]]
provider_id = "other"
kind = "openai_compatible"
base_url = "https://other.example.test/v1"

[[providers.models]]
model = "other-model"
context_window = {}
max_output_tokens = 8192
"#,
        window.0, window.0
    );
    std::fs::write(paths.root.join("config.toml"), config).expect("config.toml");

    let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
    let registry = Arc::new(
        RegistryService::open_with_grant(
            paths.clone(),
            Arc::new(SystemClock),
            rsia_core::Capability::ALL.to_vec(),
        )
        .expect("registry"),
    );
    let agent = AgentId::parse("agent-a").unwrap();
    let mut agent_config = rsia_testkit::agent_config(agent.clone(), "Scout");
    agent_config.workspace_mode = WorkspaceMode::Follow;
    rsia_testkit::seed_agent(registry.as_ref(), agent.clone(), agent_config).expect("agent");
    let project = tempfile::Builder::new()
        .prefix("rsia-limits-project-")
        .tempdir_in("/tmp")
        .expect("project root");
    let workspace = registry
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: Some(RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("workspace");
    let session = registry
        .create_session(CreateSession {
            agent_id: agent,
            workspace_id: Some(workspace.id),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),

            security_profile: None,
        })
        .expect("session")
        .session_id;

    let scripted = ScriptedCatalog::new(catalog);
    let catalog_calls = Arc::clone(&scripted.calls);
    let credentialed_catalog_calls = Arc::clone(&scripted.credentialed_calls);
    let limits = Arc::new(ModelLimitsService::new(
        paths.cache.join("model_limits.json"),
        Some(Arc::new(scripted)),
    ));
    let store = Arc::new(SqliteTurnContextStore::new(
        paths.clone(),
        Arc::clone(&index),
    ));
    let service = TurnContextService::new(paths.clone(), Arc::clone(&index), registry, store)
        .with_model_limits(limits)
        .with_secrets(Arc::new(rsia_provider::secret::InMemorySecretStore::new()));

    Fixture {
        _root: root,
        _project: project,
        service,
        session,
        scrubber: SecretScrubber::new(),
        catalog_calls,
        credentialed_catalog_calls,
    }
}

#[tokio::test]
async fn an_authoritative_catalog_freezes_its_window() {
    let fixture = limits_fixture(catalog_window(131_072), config_window(1_000_000));
    let prefetched = fixture
        .service
        .prefetch_model_limits(fixture.session, &fixture.scrubber)
        .await
        .unwrap();
    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits.clone(),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.model_limits().context_window, 131_072);
    assert!(!started.build.effective_capabilities().vision);
    assert_eq!(
        started.build.model_limits().window_source,
        ModelLimitSource::Catalog
    );
    assert_eq!(started.build.context.model_context_window(), 131_072);
}

#[tokio::test]
async fn a_route_override_prefetches_and_freezes_the_requested_route() {
    let fixture = limits_fixture(catalog_window(131_072), config_window(1_000_000));
    let prefetched = fixture
        .service
        .prefetch_model_limits_with(
            fixture.session,
            Some(("other", "other-model")),
            None,
            None,
            &fixture.scrubber,
        )
        .await
        .expect("the prefetch resolves the overridden route");
    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits,
                provider_override: Some(("other".into(), "other-model".into())),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.context.provider(), "other");
    assert_eq!(started.build.context.model(), "other-model");
    assert_eq!(started.build.model_limits().context_window, 131_072);
    assert_eq!(
        started.build.model_limits().window_source,
        ModelLimitSource::Catalog
    );
}

#[tokio::test]
async fn an_advisory_catalog_keeps_the_config_window() {
    let fixture = limits_fixture_with_trust(
        CatalogTrust::Advisory,
        catalog_window(131_072),
        config_window(1_000_000),
    );
    let prefetched = fixture
        .service
        .prefetch_model_limits(fixture.session, &fixture.scrubber)
        .await
        .unwrap();
    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits.clone(),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.model_limits().context_window, 1_000_000);
}

#[tokio::test]
async fn a_catalog_failure_still_starts_the_turn() {
    let fixture = limits_fixture(catalog_unavailable(), config_window(1_000_000));
    let prefetched = fixture
        .service
        .prefetch_model_limits(fixture.session, &fixture.scrubber)
        .await
        .unwrap();
    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits.clone(),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.model_limits().context_window, 1_000_000);
}

#[tokio::test]
async fn a_zero_config_without_sources_uses_the_128k_fallback() {
    let fixture = limits_fixture(catalog_no_fields(), config_window(0));
    let prefetched = fixture
        .service
        .prefetch_model_limits(fixture.session, &fixture.scrubber)
        .await
        .unwrap();
    let started = fixture
        .service
        .start_with_options(
            fixture.session,
            TurnId::new(),
            TurnStartOptions {
                model_limits: prefetched.limits.clone(),
                ..TurnStartOptions::default()
            },
        )
        .expect("start");
    assert_eq!(started.build.model_limits().context_window, 128_000);
    assert!(started.build.model_limits().fallback);
}

#[tokio::test]
async fn a_start_without_a_prefetch_uses_configuration_and_no_catalog() {
    let fixture = limits_fixture(catalog_window(131_072), config_window(1_000_000));
    let started = fixture
        .service
        .start(fixture.session, TurnId::new())
        .expect("start");
    assert_eq!(started.build.model_limits().context_window, 1_000_000);
    assert_eq!(fixture.catalog_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_credential_is_not_reused_for_a_different_provider_route() {
    let fixture = limits_fixture(catalog_window(131_072), config_window(1_000_000));
    let credential = CredentialHandle::new("parent-secret");
    let mut expected = limits_provider_config(1_000_000);
    expected.base_url = "https://elsewhere.test/v1".into();

    let prefetched = fixture
        .service
        .prefetch_model_limits_with(
            fixture.session,
            None,
            Some(&credential),
            Some(&expected),
            &fixture.scrubber,
        )
        .await
        .expect("the prefetch resolves");

    assert_eq!(fixture.catalog_calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        fixture.credentialed_catalog_calls.load(Ordering::SeqCst),
        0,
        "the catalog request must not carry an Authorization header"
    );
    assert!(prefetched.credential.is_none());
}

#[tokio::test]
async fn a_credential_is_reused_for_the_same_provider_route() {
    let fixture = limits_fixture(catalog_window(131_072), config_window(1_000_000));
    let credential = CredentialHandle::new("parent-secret");
    let expected = limits_provider_config(1_000_000);

    let prefetched = fixture
        .service
        .prefetch_model_limits_with(
            fixture.session,
            None,
            Some(&credential),
            Some(&expected),
            &fixture.scrubber,
        )
        .await
        .expect("the prefetch resolves");

    assert_eq!(fixture.credentialed_catalog_calls.load(Ordering::SeqCst), 1);
    assert!(prefetched.credential.is_some());
}

/// The provider configuration a header-observing turn uses.
fn limits_provider_config(context_window: u32) -> ProviderConfig {
    ProviderConfig {
        provider_id: "test".into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models: vec![ModelSpec {
            model: "test-model".into(),
            label: None,
            context_window,
            max_output_tokens: 8192,
            capabilities: None,
            reasoning: None,
        }],
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat {
            context_window_header: Some("x-context-window".into()),
            ..Compat::default()
        },
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

/// A successful streaming completion reporting 120k prompt tokens.
fn success_response() -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                br#"data: {"choices":[{"delta":{"content":"ok"}}]}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(
                br#"data: {"choices":[],"usage":{"prompt_tokens":120000,"completion_tokens":10}}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
    .with_header("x-context-window", "1000000")
}

/// A successful streaming completion that reports no usage chunk.
fn success_without_usage_response() -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                br#"data: {"choices":[{"delta":{"content":"ok"}}]}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

/// A 400 whose body marks a context overflow.
fn overflow_response() -> ScriptedResponse {
    ScriptedResponse::json(
        400,
        r#"{"error":{"message":"maximum context length exceeded"}}"#,
    )
}

/// A context-overflow response that still declares the model's window.
fn overflow_with_header_response() -> ScriptedResponse {
    overflow_response().with_header("x-context-window", "1000000")
}

/// A real turn driven by a real provider over a scripted transport.
struct LimitsTurnFixture {
    turn: TurnFixture,
    cache_path: PathBuf,
    route: ModelRoute,
    config: ProviderConfig,
    service: Arc<ModelLimitsService>,
    _root: rsia_testkit::TempDataDir,
}

impl LimitsTurnFixture {
    async fn run(&self) -> Result<rsia_core::turn::TurnOutcome, rsia_daemon::turn::TurnError> {
        self.turn.run(self.turn.input_message_id).await
    }
}

fn limits_turn_fixture(responses: Vec<ScriptedResponse>) -> LimitsTurnFixture {
    let root = rsia_testkit::TempDataDir::new("rsia-limits-turn-");
    let cache_path = root.root().join("cache").join("model_limits.json");
    std::fs::create_dir_all(cache_path.parent().expect("the cache has a parent"))
        .expect("the cache directory");
    let config = limits_provider_config(1_000_000);
    let route = ModelRoute::new(&config.provider_id, &config.base_url, "test-model", None);
    let service = Arc::new(ModelLimitsService::new(cache_path.clone(), None));
    let resolution = service.resolve_cached(&route, &config, "test-model", 0);
    let cell = service.calibration_cell(&route, resolution.calibration);

    let mut input = default_input();
    input.provider = "test".into();
    input.model = "test-model".into();
    input.model_limits = resolution.limits;
    input.model_calibration = cell;

    let transport = Arc::new(ScriptedTransport::new(responses));
    let provider = OpenAiCompatibleProvider::new(
        Arc::new(config.clone()),
        Arc::clone(&transport) as Arc<dyn Transport>,
        Arc::new(NoDiagnostics),
    )
    .expect("the test provider builds")
    .with_limits_observer(Arc::clone(&service) as Arc<dyn ModelLimitsObserver>);
    let turn =
        TurnFixture::new_with_input(input, Vec::new(), "hello").with_provider(Arc::new(provider));
    LimitsTurnFixture {
        turn,
        cache_path,
        route,
        config,
        service,
        _root: root,
    }
}

fn read_cache(path: &std::path::Path) -> ModelLimitsCache {
    let bytes = std::fs::read(path).expect("the cache file exists");
    ModelLimitsCache::parse(&bytes).expect("the cache parses")
}

#[tokio::test]
async fn a_successful_call_persists_calibration_and_headers() {
    let fixture = limits_turn_fixture(vec![success_response()]);
    fixture.run().await.expect("the turn completes");
    let cache = read_cache(&fixture.cache_path);
    let entry = cache.get(&fixture.route).expect("route entry");
    assert_eq!(entry.header_context_window, Some(1_000_000));
    assert_eq!(entry.samples, 1);
    assert!(entry.estimate_ratio > 0.0);
    assert_eq!(entry.observed_input_min, Some(120_000));
}

#[tokio::test]
async fn a_success_without_a_usage_chunk_does_not_calibrate() {
    let fixture = limits_turn_fixture(vec![success_without_usage_response()]);
    fixture.run().await.expect("the turn completes");
    let cache = read_cache(&fixture.cache_path);
    let entry = cache.get(&fixture.route).expect("route entry");
    assert_eq!(entry.samples, 0);
    assert_eq!(entry.observed_input_min, None);
    assert_eq!(entry.observed_input_max, None);
    assert_eq!(entry.estimate_ratio, 1.0);
}

#[tokio::test]
async fn an_overflow_does_not_change_limits_or_the_cache() {
    let fixture = limits_turn_fixture(vec![overflow_response(), overflow_response()]);
    let before = read_cache(&fixture.cache_path);
    assert!(
        before.get(&fixture.route).is_some(),
        "the fixture persisted an entry"
    );
    run_overflow_turn(&fixture).await;
    let after = read_cache(&fixture.cache_path);
    assert_eq!(
        after.get(&fixture.route).map(|e| e.input_limit),
        before.get(&fixture.route).map(|e| e.input_limit)
    );
    assert_eq!(
        after.get(&fixture.route).map(|e| e.samples),
        before.get(&fixture.route).map(|e| e.samples)
    );
}

#[tokio::test]
async fn an_overflow_header_is_observed_without_calibrating() {
    let fixture = limits_turn_fixture(vec![
        overflow_with_header_response(),
        overflow_with_header_response(),
    ]);
    let before = read_cache(&fixture.cache_path);
    let before_entry = before
        .get(&fixture.route)
        .expect("the fixture persisted an entry");
    let before_limit = before_entry.input_limit;
    let before_samples = before_entry.samples;

    run_overflow_turn(&fixture).await;

    // Header observation is memory-only until the next resolution persists
    // it, so read it through the service rather than the file.
    let resolution =
        fixture
            .service
            .resolve_cached(&fixture.route, &fixture.config, "test-model", 0);
    assert_eq!(resolution.limits.input_limit, before_limit);

    let after = read_cache(&fixture.cache_path);
    let entry = after.get(&fixture.route).expect("route entry");
    assert_eq!(entry.header_context_window, Some(1_000_000));
    assert_eq!(entry.input_limit, before_limit);
    assert_eq!(entry.samples, before_samples);
}

async fn run_overflow_turn(fixture: &LimitsTurnFixture) {
    let outcome = fixture.run().await.expect("the overflowing turn closes");
    assert_eq!(outcome.reason, rsia_protocol::TurnEndReason::Failed);
}

/// A catalog that returns one fixed outcome and counts every fetch.
struct ScriptedCatalog {
    outcome: CatalogOutcome,
    calls: Arc<AtomicUsize>,
    credentialed_calls: Arc<AtomicUsize>,
}

impl ScriptedCatalog {
    fn new(outcome: CatalogOutcome) -> Self {
        Self {
            outcome,
            calls: Arc::new(AtomicUsize::new(0)),
            credentialed_calls: Arc::new(AtomicUsize::new(0)),
        }
    }
}

impl ModelCatalog for ScriptedCatalog {
    fn fetch<'a>(
        &'a self,
        _provider: &'a rsia_core::config::ProviderConfig,
        _model: &'a str,
        _etag: Option<&'a str>,
        credential: Option<&'a CredentialHandle>,
    ) -> SeamFuture<'a, CatalogOutcome> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if credential.is_some() {
            self.credentialed_calls.fetch_add(1, Ordering::SeqCst);
        }
        let outcome = self.outcome.clone();
        Box::pin(async move { outcome })
    }
}
