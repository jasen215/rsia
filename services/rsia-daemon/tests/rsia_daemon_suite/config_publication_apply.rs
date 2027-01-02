//! `config.apply` validation, CAS, atomic content, no-op, commit, and swap
//! (spec 29 rules 1-9).
//!
//! The fixtures build a real data root, index, registry, and `config.toml`,
//! the same files a daemon reads, so an apply exercises every write a client
//! would cause.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::fs::symlink;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use rsia_core::StorageError;
use rsia_core::config::ProviderConfig;
use rsia_core::config::publication::byte_digest;
use rsia_core::sandbox::{
    PlatformFacts, SandboxConfig, SandboxPaths, SandboxService, detect_platform,
};
use rsia_core::turn::SystemClock;
use rsia_daemon::{
    ConfigApplyHandler, ConfigApplyRequest, ConfigGetHandler, ConfigService, ConfigServiceDeps,
    ConfigServiceError, DAEMON_PROTOCOL_VERSION, DaemonLog, DaemonShared, Handler, ProviderFactory,
    PublicationStore, PublicationWriter, RequestMeta, TestCache,
};
use rsia_extension::{Provider, ProviderError};
use rsia_protocol::{AgentId, ConfigApplyStatus, ConfigApplyView, ConfigGetView, ErrorCode};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_storage::registry::{Registry, RegistryService};
use rsia_storage::{DataPaths, LayoutError, SqliteIndex};
use support::{paths, temp_root};
use tempfile::TempDir;
use tokio::sync::watch;

/// One provider and its default model pair.
const CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// The same deployment with one hot value changed.
const REWRITTEN: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 5000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// One hot and one cold change in the same publication.
const COLD_AND_HOT: &str = r#"
[model]
default_provider = "test"
default_model = "cool-model"

[context]
agent_instructions = 4000

[sandbox]
backend = "none"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// A different provider and default model, so the provider instance and the
/// deployment must both move to the new publication.
const SECOND_PROVIDER: &str = r#"
[model]
default_provider = "next"
default_model = "next-model"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "next"
kind = "openai_compatible"
base_url = "https://example.test/v2"

[[providers.models]]
model = "next-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// Two providers, each with one model, and an agent bound to the second.
const MULTI_PROVIDER: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "q"
kind = "openai_compatible"
base_url = "https://q.example.test/v1"
[[providers.models]]
model = "qm"
context_window = 200000
max_output_tokens = 8192

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
[agents.agent-a.model]
provider_id = "q"
model = "qm"
"#;

/// [`MULTI_PROVIDER`] with both `base_url` values changed.
const MULTI_PROVIDER_REWRITTEN: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p2.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "q"
kind = "openai_compatible"
base_url = "https://q2.example.test/v1"
[[providers.models]]
model = "qm"
context_window = 200000
max_output_tokens = 8192

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
[agents.agent-a.model]
provider_id = "q"
model = "qm"
"#;

/// [`MULTI_PROVIDER`] with a second entry claiming the id `p`.
const MULTI_PROVIDER_DUPLICATE: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 200000
max_output_tokens = 8192

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://q.example.test/v1"
[[providers.models]]
model = "qm"
context_window = 200000
max_output_tokens = 8192

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
[agents.agent-a.model]
provider_id = "q"
model = "qm"
"#;

/// [`MULTI_PROVIDER`] without `q`, so `agent-a` binds a missing provider.
const MULTI_PROVIDER_MISSING_BINDING: &str = r#"
[model]
default_provider = "p"
default_model = "pm"

[[providers]]
provider_id = "p"
kind = "openai_compatible"
base_url = "https://p.example.test/v1"
[[providers.models]]
model = "pm"
context_window = 200000
max_output_tokens = 8192

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
[agents.agent-a.model]
provider_id = "q"
model = "qm"
"#;

/// A document carrying a runtime-owned key, which no apply may write.
const RUNTIME_KEY: &str = r#"
status = "active"
"#;

/// Invalid TOML that is not a secret, for the no-content path.
const INVALID_DISK: &str = r#"
not_a_table = 1
"#;

/// Invalid TOML whose raw parser message carries the URL's userinfo and a
/// secret token, so redaction must run before the message leaves the service.
const SECRET_INVALID: &str = r#"
[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://*******-****-******@example.test/v1
"#;

/// A real data root with a `config.toml` and an optional registry.
struct Harness {
    root: TempDir,
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    registry: Option<Arc<RegistryService>>,
    log: Arc<DaemonLog>,
    builder: Arc<dyn ProviderFactory>,
    builder_failure: Arc<AtomicBool>,
    builds: Arc<AtomicUsize>,
    fail_on_call: Arc<AtomicUsize>,
    writer: Arc<dyn PublicationWriter>,
    env: BTreeMap<String, String>,
}

impl Harness {
    fn new() -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).expect("data root");
        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));
        write(&paths.root, CONFIG);
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));
        let builder_failure = Arc::new(AtomicBool::new(false));
        let builds = Arc::new(AtomicUsize::new(0));
        let fail_on_call = Arc::new(AtomicUsize::new(0));
        Self {
            root,
            paths,
            index,
            registry: Some(registry),
            log,
            builder: Arc::new(SwitchBuilder {
                inner: ProviderBuilder {
                    transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
                    diagnostics: Arc::new(NoDiagnostics),
                    limits_observer: None,
                },
                failure: Arc::clone(&builder_failure),
                builds: Arc::clone(&builds),
                fail_on_call: Arc::clone(&fail_on_call),
            }),
            builder_failure,
            builds,
            fail_on_call,
            writer: Arc::new(rsia_storage::paths::PlatformFs),
            env: BTreeMap::new(),
        }
    }

    fn service(&self) -> Arc<ConfigService> {
        self.service_with_store(Arc::clone(&self.index) as Arc<dyn PublicationStore>)
    }

    fn service_with_store(&self, store: Arc<dyn PublicationStore>) -> Arc<ConfigService> {
        self.service_with(
            store,
            self.registry
                .clone()
                .map(|registry| registry as Arc<dyn Registry>),
        )
    }

    fn service_with(
        &self,
        store: Arc<dyn PublicationStore>,
        registry: Option<Arc<dyn Registry>>,
    ) -> Arc<ConfigService> {
        Arc::new(ConfigService::open(ConfigServiceDeps {
            paths: self.paths.clone(),
            store,
            registry,
            builder: Arc::clone(&self.builder),
            clock: Arc::new(SystemClock),
            log: Arc::clone(&self.log),
            env: Arc::new(self.env.clone()),
            writer: Arc::clone(&self.writer),
        }))
    }

    /// A service reconciled against the current files, so generation one is
    /// published.
    fn reconciled(&self) -> Arc<ConfigService> {
        let service = self.service();
        service.reconcile_startup().expect("reconcile");
        service
    }

    fn shared(&self, service: Arc<ConfigService>) -> Arc<DaemonShared> {
        let (shutdown, _shutdown_rx) = watch::channel(false);
        Arc::new(DaemonShared {
            paths: self.paths.clone(),
            started_at: Instant::now(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            index: Arc::clone(&self.index),
            registry: self
                .registry
                .clone()
                .map(|registry| registry as Arc<dyn Registry>),
            shutdown,
            log: Arc::clone(&self.log),
            config: service,
            provider_builder: Arc::new(ProviderBuilder {
                transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
                diagnostics: Arc::new(NoDiagnostics),
                limits_observer: None,
            }),
            provider_test_cache: Arc::new(TestCache::new()),
            workspace_leases: Arc::new(rsia_daemon::WorkspaceLeases::new(
                Arc::clone(&self.index),
                Arc::new(SystemClock),
            )),
            turn: None,
            estop: Arc::new(rsia_daemon::estop::EstopService::new(
                Arc::clone(&self.index),
                Arc::new(SystemClock),
            )),
            sandbox: Arc::new(SandboxService::for_test(
                SandboxConfig::default(),
                SandboxPaths {
                    data_root: self.paths.root.clone(),
                    socket: self.paths.socket.clone(),
                },
                detect_platform(&PlatformFacts::system()),
            )),
            host_probe: "unavailable: test".to_owned(),
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
                Arc::new(rsia_daemon::PermissionService::for_test(
                    self.paths.root.join("permissions"),
                    self.paths.root.join("workspaces"),
                )),
            )),
            secrets: Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
            oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
            connections: Arc::new(rsia_daemon::ConnectionSenders::new()),
            attachment_hub: Arc::new(rsia_daemon::AttachmentHub::new(
                DAEMON_PROTOCOL_VERSION,
                Arc::new(SystemClock),
                Arc::clone(&self.log),
            )),
            mcp: rsia_daemon::McpHost::inactive(Arc::clone(&self.log)),
            channel: None,
            cron: None,
            security_publication: Arc::new(rsia_core::security::SecurityPublication::new()),
        })
    }

    fn rewrite(&self, text: &str) {
        write(&self.paths.root, text);
    }

    fn config_path(&self) -> std::path::PathBuf {
        self.paths.root.join("config.toml")
    }

    fn bytes(&self) -> Vec<u8> {
        std::fs::read(self.config_path()).expect("config.toml bytes")
    }

    fn row_count(&self) -> i64 {
        self.index.with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM config_publications", [], |row| {
                row.get(0)
            })
            .expect("count config_publications")
        })
    }
}

/// A provider builder whose failure can be switched on after startup.
struct SwitchBuilder {
    inner: ProviderBuilder,
    failure: Arc<AtomicBool>,
    builds: Arc<AtomicUsize>,
    fail_on_call: Arc<AtomicUsize>,
}

impl ProviderFactory for SwitchBuilder {
    fn build(&self, config: &ProviderConfig) -> Result<Arc<dyn Provider>, ProviderError> {
        let call = self.builds.fetch_add(1, Ordering::SeqCst) + 1;
        if self.failure.load(Ordering::SeqCst) || call == self.fail_on_call.load(Ordering::SeqCst) {
            return Err(ProviderError::ProviderCapability);
        }
        self.inner.build(config)
    }
}

/// A store whose `insert` always fails, everything else delegating.
struct FailInsertStore {
    index: Arc<SqliteIndex>,
}

impl PublicationStore for FailInsertStore {
    fn latest(&self) -> Result<Option<rsia_storage::ConfigPublicationRow>, StorageError> {
        self.index.latest_config_publication()
    }

    fn next_generation(&self) -> Result<u64, StorageError> {
        Ok(self.index.config_generation()? + 1)
    }

    fn insert(&self, _row: &rsia_storage::ConfigPublicationRow) -> Result<(), StorageError> {
        Err(StorageError::Database {
            detail: "injected failure".to_owned(),
        })
    }
}

/// A writer whose write always fails.
struct FailingWriter;

impl PublicationWriter for FailingWriter {
    fn write(&self, path: &Path, _bytes: &[u8]) -> Result<(), LayoutError> {
        Err(LayoutError::Io {
            path: path.to_path_buf(),
            detail: "injected failure".to_owned(),
        })
    }
}

/// A deployment carrying one `[tui.keybindings]` override.
const TUI_CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[tui]
theme = "dark"
notifications = false

[tui.keybindings]
"view.clear" = "alt+l"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// A deployment that follows the terminal background and overrides one key.
const AUTO_THEME_CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[tui]
theme = "auto"

[tui.keybindings]
"view.clear" = "alt+l"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

fn write(root: &Path, text: &str) {
    std::fs::create_dir_all(root).expect("data root");
    std::fs::write(root.join("config.toml"), text).expect("config.toml");
}

fn content(text: &str) -> ConfigApplyRequest {
    ConfigApplyRequest {
        generation: None,
        dry_run: false,
        content: Some(text.to_owned()),
        expected_version: None,
    }
}

/// A reasoning model with the given output budget.
fn reasoning_config(max_output_tokens: u32) -> String {
    format!(
        r#"
[model]
default_provider = "test"
default_model = "reason-model"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "reason-model"
context_window = 200000
max_output_tokens = {max_output_tokens}
reasoning = {{ effort = "high" }}
"#
    )
}

#[test]
fn config_apply_warns_when_a_reasoning_model_has_a_small_output_budget() {
    let harness = Harness::new();
    let service = harness.reconciled();

    service
        .apply(content(&reasoning_config(8192)))
        .expect("the small-budget document applies");
    harness.log.flush();
    let text = std::fs::read_to_string(harness.log.path()).expect("the daemon log is readable");
    assert!(text.contains("config.reasoning_output_budget"), "{text}");
    assert!(text.contains("max_output_tokens=8192"), "{text}");

    service
        .apply(content(&reasoning_config(32768)))
        .expect("the template-sized document applies");
    harness.log.flush();
    let text = std::fs::read_to_string(harness.log.path()).expect("the daemon log is readable");
    assert_eq!(
        text.matches("config.reasoning_output_budget").count(),
        1,
        "only the small budget warns: {text}"
    );
}

fn reasoning_config_with_limits(model: &str, base_url: &str, limits: &str) -> String {
    format!(
        r#"
[model]
default_provider = "test"
default_model = "{model}"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "{base_url}"

[[providers.models]]
model = "{model}"
{limits}reasoning = {{ effort = "high" }}
"#
    )
}

#[test]
fn reasoning_warning_uses_the_effective_output() {
    let harness = Harness::new();
    let service = harness.reconciled();

    service
        .apply(content(&reasoning_config_with_limits(
            "deepseek/deepseek-flash",
            "https://example.test/v1",
            "",
        )))
        .expect("the 1M family document applies");
    harness.log.flush();
    let text = std::fs::read_to_string(harness.log.path()).expect("the daemon log is readable");
    assert!(
        !text.contains("config.reasoning_output_budget"),
        "32,768 is not small: {text}"
    );

    service
        .apply(content(&reasoning_config_with_limits(
            "llama3",
            "http://localhost:11434/v1",
            "",
        )))
        .expect("the Ollama document applies");
    harness.log.flush();
    let text = std::fs::read_to_string(harness.log.path()).expect("the daemon log is readable");
    assert_eq!(
        text.matches("config.reasoning_output_budget").count(),
        1,
        "the 2,048 default warns once: {text}"
    );
    assert!(text.contains("max_output_tokens=2048"), "{text}");

    service
        .apply(content(&reasoning_config_with_limits(
            "llama3",
            "http://localhost:11434/v1",
            "max_output_tokens = 32768\n",
        )))
        .expect("the explicit budget document applies");
    harness.log.flush();
    let text = std::fs::read_to_string(harness.log.path()).expect("the daemon log is readable");
    assert_eq!(
        text.matches("config.reasoning_output_budget").count(),
        1,
        "the explicit 32,768 does not warn: {text}"
    );
}

fn plain() -> ConfigApplyRequest {
    ConfigApplyRequest {
        generation: None,
        dry_run: false,
        content: None,
        expected_version: None,
    }
}

#[test]
fn status_separates_saved_from_applied() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.status().expect("status");
    assert_eq!(before.saved, before.applied);
    assert_eq!(before.generation, 1);

    harness.rewrite(REWRITTEN);
    let saved_only = service.status().expect("status");
    assert_ne!(
        saved_only.saved, saved_only.applied,
        "a save is not an apply"
    );
    assert_eq!(
        saved_only.generation, 1,
        "saving never bumps the generation"
    );

    let outcome = service.apply(plain()).expect("apply");
    assert_eq!(outcome.status, ConfigApplyStatus::Applied);
    assert_eq!(outcome.generation, 2);

    let after = service.status().expect("status");
    assert_eq!(after.saved, after.applied);
    assert_eq!(after.generation, 2);
}

#[test]
fn content_apply_creates_a_missing_config_toml() {
    let harness = Harness::new();
    let service = harness.reconciled();
    std::fs::remove_file(harness.config_path()).expect("remove config.toml");

    let outcome = service.apply(content(REWRITTEN)).expect("apply");
    assert_eq!(outcome.generation, 2);
    assert_eq!(harness.bytes(), REWRITTEN.as_bytes());
    let mode = std::fs::metadata(harness.config_path())
        .expect("metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600, "the new document is private");
}

#[test]
fn a_no_config_and_no_content_apply_publishes_the_builtin_deployment() {
    let harness = Harness::new();
    let service = harness.reconciled();
    std::fs::remove_file(harness.config_path()).expect("remove config.toml");

    // The absent-file branch passes an explicit empty layer, so nothing reads
    // or re-resolves `config.toml` after the initial realpath.
    let outcome = service.apply(plain()).expect("apply");
    assert_eq!(outcome.generation, 2);
    let (snapshot, _) = service.snapshot();
    assert!(snapshot.deployment.providers.is_empty());
    assert!(snapshot.deployment.model.is_none());
    assert!(
        !harness.config_path().exists(),
        "an apply without content never creates the file"
    );
    let status = service.status().expect("status");
    assert_eq!(status.saved, status.applied);
    assert_eq!(status.generation, 2);
}

#[test]
fn an_escaping_config_symlink_is_invalid_and_writes_nothing() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let outside = temp_root();
    write(outside.path(), REWRITTEN);
    let outside_config = outside.path().join("config.toml");

    std::fs::remove_file(harness.config_path()).expect("remove config.toml");
    symlink(&outside_config, harness.config_path()).expect("escaping symlink");

    let rows = harness.row_count();
    let generation = service.snapshot().1;
    let error = service
        .apply(content(REWRITTEN))
        .expect_err("the link escapes");
    assert_eq!(
        error.to_error_object().code_enum(),
        ErrorCode::PathEscaped,
        "{error:?}"
    );
    assert_eq!(harness.row_count(), rows);
    assert_eq!(service.snapshot().1, generation);
    assert_eq!(
        std::fs::read(&outside_config).expect("outside bytes"),
        REWRITTEN.as_bytes(),
        "the document outside the root was never published or rewritten"
    );
    assert!(
        std::fs::symlink_metadata(harness.config_path())
            .expect("the link still exists")
            .file_type()
            .is_symlink(),
        "the escaping link is not replaced"
    );
}

#[test]
fn content_write_failure_leaves_bytes_and_generation_unchanged() {
    let mut harness = Harness::new();
    harness.writer = Arc::new(FailingWriter);
    let service = harness.reconciled();
    let bytes = harness.bytes();
    let generation = service.snapshot().1;

    let error = service.apply(content(REWRITTEN)).expect_err("write fails");
    assert!(matches!(error, ConfigServiceError::ApplyFailed(_)));
    assert_eq!(harness.bytes(), bytes);
    assert_eq!(service.snapshot().1, generation);
    assert!(service.error().is_some(), "the failure is recorded");
}

#[test]
fn invalid_content_writes_nothing_and_keeps_applied() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let bytes = harness.bytes();
    let (snapshot, generation) = service.snapshot();
    let rows = harness.row_count();

    let error = service.apply(content(RUNTIME_KEY)).expect_err("invalid");
    assert!(matches!(error, ConfigServiceError::Invalid(_)), "{error:?}");
    assert_eq!(harness.bytes(), bytes, "invalid content is never written");
    assert_eq!(service.snapshot(), (snapshot, generation));
    assert_eq!(harness.row_count(), rows);
}

#[test]
fn stale_generation_and_expected_version_conflict() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let rows = harness.row_count();
    let generation = service.snapshot().1;
    let bytes = harness.bytes();

    let stale = ConfigApplyRequest {
        generation: Some(generation + 1),
        ..plain()
    };
    let error = service.apply(stale).expect_err("stale generation");
    match error {
        ConfigServiceError::VersionConflict { field, .. } => assert_eq!(field, "generation"),
        other => panic!("expected a generation conflict, got {other:?}"),
    }

    let wrong_digest = ConfigApplyRequest {
        expected_version: Some(format!("sha256:{}", "00".repeat(32))),
        ..plain()
    };
    let error = service.apply(wrong_digest).expect_err("wrong version");
    match error {
        ConfigServiceError::VersionConflict { field, .. } => assert_eq!(field, "expected_version"),
        other => panic!("expected a version conflict, got {other:?}"),
    }

    assert_eq!(harness.bytes(), bytes);
    assert_eq!(harness.row_count(), rows);
    assert_eq!(service.snapshot().1, generation);
}

#[test]
fn a_matching_expected_version_applies() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let version = byte_digest(&harness.bytes());

    let request = ConfigApplyRequest {
        expected_version: Some(version),
        ..content(REWRITTEN)
    };
    let outcome = service.apply(request).expect("the version matches");
    assert_eq!(outcome.generation, 2);
    assert_eq!(harness.bytes(), REWRITTEN.as_bytes());
}

#[test]
fn a_malformed_expected_version_is_invalid_params() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let rows = harness.row_count();
    let generation = service.snapshot().1;

    for malformed in ["", "sha256:00", "sha256:zz", "md5:abc"] {
        let request = ConfigApplyRequest {
            expected_version: Some(malformed.to_owned()),
            ..content(REWRITTEN)
        };
        let error = service.apply(request).expect_err("malformed version");
        assert_eq!(
            error.to_error_object().code_enum(),
            ErrorCode::InvalidParams,
            "input {malformed:?}"
        );
        assert_eq!(
            error.to_error_object().data.unwrap()["details"]["path"],
            "params.expected_version"
        );
    }
    assert_eq!(harness.row_count(), rows);
    assert_eq!(service.snapshot().1, generation);
    assert_eq!(harness.bytes(), CONFIG.as_bytes(), "nothing was written");
}

#[test]
fn mismatched_expected_version_always_conflicts_without_config_toml() {
    let harness = Harness::new();
    let service = harness.reconciled();
    std::fs::remove_file(harness.config_path()).expect("remove config.toml");

    let request = ConfigApplyRequest {
        expected_version: Some(format!("sha256:{}", "00".repeat(32))),
        ..content(REWRITTEN)
    };
    let error = service
        .apply(request)
        .expect_err("a missing file conflicts");
    match error {
        ConfigServiceError::VersionConflict { field, .. } => assert_eq!(field, "expected_version"),
        other => panic!("expected a version conflict, got {other:?}"),
    }
    assert!(!harness.config_path().exists(), "nothing was written");
}

#[tokio::test]
async fn a_non_numeric_generation_is_invalid_params() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let handler = ConfigApplyHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let error = handler
        .handle(
            serde_json::json!({"generation": "x"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("a non-numeric generation is a parameter error");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(error.data.unwrap()["details"]["path"], "params.generation");
}

#[tokio::test]
async fn the_handler_returns_the_applied_view() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let handler = ConfigApplyHandler::new(harness.shared(Arc::clone(&service)));
    let old_provider = service
        .publication()
        .2
        .get("test")
        .cloned()
        .expect("the startup provider");
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let value = handler
        .handle(
            serde_json::json!({"content": REWRITTEN}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("apply");
    let view: ConfigApplyView = serde_json::from_value(value).expect("view");
    assert_eq!(view.generation, "2");
    assert_eq!(view.status, ConfigApplyStatus::Applied);
    assert!(view.cold_paths.is_empty());
    let current = service
        .publication()
        .2
        .get("test")
        .cloned()
        .expect("the handler publishes a fresh provider");
    assert!(
        !Arc::ptr_eq(&current.provider, &old_provider.provider),
        "the handler publishes the freshly built provider"
    );
}

#[tokio::test]
async fn malformed_expected_version_reaches_the_wire_as_invalid_params() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let handler = ConfigApplyHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let error = handler
        .handle(
            serde_json::json!({"content": REWRITTEN, "expected_version": "nope"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("a malformed version is a parameter error");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert_eq!(
        error.data.unwrap()["details"]["path"],
        "params.expected_version"
    );
}

#[tokio::test]
async fn a_numeric_json_generation_is_invalid_params() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let handler = ConfigApplyHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    // The protocol keeps `generation` as a string; a JSON number is refused
    // before the service is reached.
    let error = handler
        .handle(
            serde_json::json!({"generation": 5}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("a numeric generation is a parameter error");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[test]
fn comment_only_change_writes_but_does_not_bump_generation() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let rows = harness.row_count();
    let generation = service.snapshot().1;
    let text = format!("{CONFIG}\n# a comment does not change the publication\n");

    let outcome = service.apply(content(&text)).expect("apply");
    assert_eq!(outcome.status, ConfigApplyStatus::Applied);
    assert_eq!(outcome.generation, generation);
    assert!(outcome.cold_paths.is_empty());
    assert_eq!(harness.bytes(), text.as_bytes(), "the file is rewritten");
    assert_eq!(harness.row_count(), rows, "no new generation row");
}

#[test]
fn a_comment_only_change_keeps_a_pending_restart_and_reports_the_cold_paths() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service
        .apply(content(COLD_AND_HOT))
        .expect("cold publication");
    assert!(service.status().expect("status").restart_required);

    let text = format!("{COLD_AND_HOT}\n# a comment does not clear the restart\n");
    let dry = ConfigApplyRequest {
        dry_run: true,
        ..content(&text)
    };
    let validated = service.apply(dry).expect("dry run");
    assert_eq!(validated.status, ConfigApplyStatus::Validated);
    assert_eq!(validated.generation, 2, "a no-op keeps the generation");

    let applied = service.apply(content(&text)).expect("apply");
    assert_eq!(applied.generation, 2, "a no-op keeps the generation");
    assert_eq!(
        validated.cold_paths, applied.cold_paths,
        "dry run and apply agree on the cold paths"
    );
    assert_eq!(applied.cold_paths, vec!["sandbox.backend".to_owned()]);
    assert!(
        service.status().expect("status").restart_required,
        "a comment does not clear a pending restart"
    );
}

#[test]
fn apply_reports_env_override_without_changing_the_runtime_value() {
    let mut harness = Harness::new();
    harness.env.insert(
        "RSIA_MODEL_DEFAULT_MODEL".to_owned(),
        "other-model".to_owned(),
    );
    let service = harness.reconciled();

    let outcome = service.apply(content(REWRITTEN)).expect("apply");
    assert_eq!(outcome.status, ConfigApplyStatus::Applied);
    assert!(
        outcome
            .overridden_paths
            .iter()
            .any(|path| path == "model.default_model"),
        "overridden: {:?}",
        outcome.overridden_paths
    );
    let (snapshot, _) = service.snapshot();
    assert_eq!(
        snapshot
            .deployment
            .model
            .as_ref()
            .map(|model| model.default_model.as_str()),
        Some("other-model"),
        "the env layer wins at runtime"
    );
}

#[test]
fn dry_run_has_no_side_effects_and_matches_apply() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let rows = harness.row_count();
    let generation = service.snapshot().1;
    let bytes = harness.bytes();

    let dry = ConfigApplyRequest {
        dry_run: true,
        ..content(REWRITTEN)
    };
    let validated = service.apply(dry).expect("dry run");
    assert_eq!(validated.status, ConfigApplyStatus::Validated);
    assert_eq!(harness.row_count(), rows);
    assert_eq!(service.snapshot().1, generation);
    assert_eq!(harness.bytes(), bytes, "a dry run never writes");

    let applied = service.apply(content(REWRITTEN)).expect("apply");
    assert_eq!(applied.status, ConfigApplyStatus::Applied);
    assert_eq!(validated.cold_paths, applied.cold_paths);
    assert_eq!(validated.overridden_paths, applied.overridden_paths);
}

#[test]
fn cold_and_hot_change_in_one_publication_requires_restart() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let outcome = service.apply(content(COLD_AND_HOT)).expect("apply");
    assert_eq!(
        outcome.status,
        ConfigApplyStatus::Applied,
        "the wire says applied"
    );
    assert_eq!(outcome.generation, 2);
    assert_eq!(outcome.cold_paths, vec!["sandbox.backend".to_owned()]);

    let status = service.status().expect("status");
    assert!(status.restart_required);
    assert_eq!(status.generation, 2);
    let (snapshot, _) = service.snapshot();
    assert_eq!(
        snapshot
            .deployment
            .model
            .as_ref()
            .map(|model| model.default_model.as_str()),
        Some("cool-model"),
        "the hot change is live"
    );
    let row = harness
        .index
        .latest_config_publication()
        .expect("row")
        .expect("a row");
    assert_eq!(row.status, "restart_required");
}

#[test]
fn status_never_observes_a_mixed_pair() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let old_generation = service.snapshot().1;
    let old_applied = service.status().expect("status").applied;

    let applying = Arc::clone(&service);
    let worker = std::thread::spawn(move || applying.apply(content(REWRITTEN)).expect("apply"));

    while !worker.is_finished() {
        let status = service.status().expect("status");
        assert!(
            (status.generation == old_generation && status.applied == old_applied)
                || (status.generation == old_generation + 1 && status.applied != old_applied),
            "mixed pair: generation {} applied {}",
            status.generation,
            status.applied
        );
    }
    let outcome = worker.join().expect("worker");
    assert_eq!(outcome.generation, old_generation + 1);

    let status = service.status().expect("status");
    assert_eq!(status.generation, old_generation + 1);
    assert_eq!(status.saved, status.applied);
}

#[test]
fn a_no_content_apply_with_an_invalid_disk_document_keeps_the_snapshot() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let (snapshot, generation) = service.snapshot();
    harness.rewrite(INVALID_DISK);

    let error = service
        .apply(plain())
        .expect_err("the disk document is invalid");
    assert!(matches!(error, ConfigServiceError::Invalid(_)), "{error:?}");
    assert_eq!(service.snapshot(), (snapshot, generation));
    assert_eq!(
        harness.bytes(),
        INVALID_DISK.as_bytes(),
        "nothing was written"
    );

    let status = service.status().expect("status");
    assert_eq!(status.generation, generation);
    assert!(status.error.is_some(), "the failure is visible");
}

#[test]
fn dry_run_and_real_apply_report_the_same_error() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let dry = ConfigApplyRequest {
        dry_run: true,
        ..content(RUNTIME_KEY)
    };
    let dry_error = service.apply(dry).expect_err("invalid");
    let real_error = service.apply(content(RUNTIME_KEY)).expect_err("invalid");
    assert!(matches!(dry_error, ConfigServiceError::Invalid(_)));
    assert!(matches!(real_error, ConfigServiceError::Invalid(_)));
    assert_eq!(dry_error.to_string(), real_error.to_string());
    assert_eq!(harness.bytes(), CONFIG.as_bytes());
}

#[test]
fn a_row_insert_failure_leaves_the_file_new_and_runtime_old() {
    let harness = Harness::new();
    let store = Arc::new(FailInsertStore {
        index: Arc::clone(&harness.index),
    });
    let service = harness.service_with_store(store);
    let generation = service.snapshot().1;
    let applied = service.status().expect("status").applied;

    let error = service.apply(content(REWRITTEN)).expect_err("insert fails");
    assert!(
        matches!(error, ConfigServiceError::ApplyFailed(_)),
        "{error:?}"
    );
    assert_eq!(harness.bytes(), REWRITTEN.as_bytes(), "the file is new");
    assert_eq!(service.snapshot().1, generation, "the runtime is old");
    assert_eq!(harness.row_count(), 0);

    let status = service.status().expect("status");
    assert_eq!(status.applied, applied);
    assert_ne!(
        status.saved, status.applied,
        "the file is ahead of the runtime"
    );
    assert!(status.error.is_some());
}

#[test]
fn the_published_provider_and_snapshot_come_from_the_same_publication() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let outcome = service.apply(content(SECOND_PROVIDER)).expect("apply");
    assert_eq!(outcome.generation, 2);

    let (snapshot, generation, providers) = service.publication();
    assert_eq!(generation, outcome.generation);
    let published = providers
        .get("next")
        .expect("the new deployment names a provider");
    let deployment_provider = snapshot
        .deployment
        .providers
        .first()
        .expect("the new deployment names a provider");
    assert_eq!(published.config.provider_id, "next");
    assert_eq!(
        published.config.provider_id, deployment_provider.provider_id,
        "the provider and the deployment are one publication"
    );
    assert_eq!(
        snapshot
            .deployment
            .model
            .as_ref()
            .map(|model| model.default_model.as_str()),
        Some("next-model")
    );
}

#[test]
fn a_stale_temp_file_does_not_change_the_publication() {
    let harness = Harness::new();
    let service = harness.reconciled();
    std::fs::write(
        harness.paths.root.join(".config.toml.tmp.999.7"),
        "half-written bytes",
    )
    .expect("stale temporary file");

    let outcome = service.apply(content(REWRITTEN)).expect("apply");
    assert_eq!(outcome.generation, 2);
    let status = service.status().expect("status");
    assert_eq!(status.saved, status.applied);
    assert_eq!(harness.bytes(), REWRITTEN.as_bytes());
}

#[test]
fn error_never_contains_provider_secrets() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let error = service.apply(content(SECRET_INVALID)).expect_err("invalid");
    let message = error.to_string();
    let object = error.to_error_object();
    let recorded = service.error().expect("the failure is recorded");

    for text in [&message, &object.message, &recorded] {
        assert!(!text.contains("sk-live-secret"), "leaked: {text}");
        assert!(!text.contains("user:"), "leaked: {text}");
    }
    let status = service.status().expect("status");
    assert!(
        status
            .overridden_paths
            .iter()
            .all(|path| !path.contains("sk-live-secret") && !path.contains("user:")),
        "overridden: {:?}",
        status.overridden_paths
    );
}

#[test]
fn provider_build_failure_leaves_the_old_snapshot() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let rows = harness.row_count();
    let old_provider = service
        .publication()
        .2
        .get("test")
        .cloned()
        .expect("the startup provider");
    let (snapshot, generation) = service.snapshot();

    harness.builder_failure.store(true, Ordering::SeqCst);
    let error = service.apply(content(REWRITTEN)).expect_err("build fails");
    assert!(
        matches!(error, ConfigServiceError::ApplyFailed(_)),
        "{error:?}"
    );

    assert_eq!(harness.row_count(), rows, "no row before a provider exists");
    assert_eq!(service.snapshot(), (snapshot, generation));
    let current = service
        .publication()
        .2
        .get("test")
        .cloned()
        .expect("the old provider stays");
    assert!(
        Arc::ptr_eq(&current.provider, &old_provider.provider),
        "the old provider is still registered"
    );
}

#[test]
fn two_providers_publish_together() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let outcome = service.apply(content(MULTI_PROVIDER)).expect("apply");
    assert_eq!(outcome.generation, 2);
    let (snapshot, generation, providers) = service.publication();
    assert_eq!(generation, 2);
    assert_eq!(providers.len(), 2);
    assert_eq!(
        providers.get("p").unwrap().config.base_url,
        "https://p.example.test/v1"
    );
    assert_eq!(
        providers.get("q").unwrap().config.base_url,
        "https://q.example.test/v1"
    );
    assert_eq!(
        snapshot
            .deployment
            .providers
            .iter()
            .map(|p| p.provider_id.as_str())
            .collect::<Vec<_>>(),
        ["p", "q"]
    );
}

#[test]
fn a_duplicate_provider_id_is_rejected_without_a_row() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot();
    let rows = harness.row_count();
    let error = service
        .apply(content(MULTI_PROVIDER_DUPLICATE))
        .expect_err("duplicate");
    match error {
        ConfigServiceError::Invalid(error) => {
            assert_eq!(error.field(), Some("providers"));
            assert!(error.message.contains("is not unique"), "{}", error.message);
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(service.snapshot(), before);
    assert_eq!(harness.row_count(), rows);
}

#[test]
fn removing_a_provider_an_agent_binds_is_rejected() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service.apply(content(MULTI_PROVIDER)).expect("apply");
    let before = service.snapshot();
    let rows = harness.row_count();
    let error = service
        .apply(content(MULTI_PROVIDER_MISSING_BINDING))
        .expect_err("binding");
    match error {
        ConfigServiceError::Invalid(error) => {
            assert_eq!(error.field(), Some("agents.agent-a.model.provider_id"));
            // Expansion names the binding path; the agent is named there.
            assert!(
                error.message.contains("provider \"q\" does not exist"),
                "{}",
                error.message
            );
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(service.snapshot(), before);
    assert_eq!(harness.row_count(), rows);
}

#[test]
fn one_publication_replaces_every_provider_instance() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service.apply(content(MULTI_PROVIDER)).expect("first");
    let old = service.publication().2;
    let outcome = service
        .apply(content(MULTI_PROVIDER_REWRITTEN))
        .expect("second");
    assert_eq!(outcome.generation, 3);
    let current = service.publication().2;
    for id in ["p", "q"] {
        assert!(!Arc::ptr_eq(
            &old.get(id).unwrap().provider,
            &current.get(id).unwrap().provider
        ));
    }
    assert_eq!(
        current.get("p").unwrap().config.base_url,
        "https://p2.example.test/v1"
    );
    assert_eq!(
        current.get("q").unwrap().config.base_url,
        "https://q2.example.test/v1"
    );
}

#[test]
fn a_failure_in_a_later_provider_rejects_the_whole_publication() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.snapshot();
    let old = service.publication().2;
    let rows = harness.row_count();

    harness.builds.store(0, Ordering::SeqCst);
    harness.fail_on_call.store(2, Ordering::SeqCst);
    let error = service
        .apply(content(MULTI_PROVIDER))
        .expect_err("second build fails");
    assert!(matches!(error, ConfigServiceError::ApplyFailed(_)));

    assert_eq!(service.snapshot(), before);
    assert_eq!(harness.row_count(), rows);
    let current = service.publication().2;
    assert_eq!(current.len(), old.len());
    assert!(Arc::ptr_eq(
        &current.get("test").unwrap().provider,
        &old.get("test").unwrap().provider
    ));
}

#[test]
fn an_empty_publication_replaces_the_previous_set() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service
        .apply(content(MULTI_PROVIDER))
        .expect("two providers");
    let outcome = service
        .apply(content(""))
        .expect("an empty deployment publishes");
    assert_eq!(outcome.generation, 3);
    assert!(service.publication().2.is_empty());
    assert!(service.publication().0.deployment.providers.is_empty());
}

#[test]
fn an_in_flight_snapshot_keeps_the_old_instances() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service.apply(content(MULTI_PROVIDER)).expect("first");
    let in_flight = service.publication().2;
    let old_p = Arc::clone(&in_flight.get("p").unwrap().provider);

    service
        .apply(content(MULTI_PROVIDER_REWRITTEN))
        .expect("second");
    let current = service.publication().2;
    assert!(Arc::ptr_eq(&in_flight.get("p").unwrap().provider, &old_p));
    assert!(!Arc::ptr_eq(&old_p, &current.get("p").unwrap().provider));
}

/// The base deployment plus one MCP server.
const WITH_MCP: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192

[[mcp.servers]]
name = "srv"
command = ["/bin/sh"]
enabled_tools = ["alpha"]
"#;

/// The same server with only its tool filter changed.
const WITH_MCP_FILTER: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192

[[mcp.servers]]
name = "srv"
command = ["/bin/sh"]
enabled_tools = ["beta"]
"#;

#[test]
fn a_mcp_filter_change_is_restart_required_and_names_mcp_servers() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let first = service.apply(content(WITH_MCP)).expect("apply");
    assert_eq!(
        first.status,
        ConfigApplyStatus::Applied,
        "the wire status stays applied"
    );
    assert_eq!(first.cold_paths, vec!["mcp.servers".to_owned()]);

    let second = service.apply(content(WITH_MCP_FILTER)).expect("apply");
    assert_eq!(second.cold_paths, vec!["mcp.servers".to_owned()]);

    let status = service.status().expect("status");
    assert!(status.restart_required);
    assert!(
        status.cold_paths.contains(&"mcp.servers".to_owned()),
        "cold paths: {:?}",
        status.cold_paths
    );
}

#[test]
fn an_invalid_mcp_table_is_rejected_by_apply() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let invalid = format!("{WITH_MCP}\n").replace("name = \"srv\"", "name = \"Srv\"");

    let error = service
        .apply(content(&invalid))
        .expect_err("an invalid server name is rejected");
    let ConfigServiceError::Invalid(inner) = &error else {
        panic!("expected an invalid document, got {error:?}");
    };
    assert!(
        inner.to_string().contains("mcp.servers"),
        "the failure names the mcp table: {inner}"
    );
    assert_eq!(harness.bytes(), CONFIG.as_bytes(), "nothing was written");
    assert_eq!(service.status().expect("status").generation, 1);
}

/// The `agent.list` page the daemon's router would serve.
async fn list_agents(harness: &Harness) -> serde_json::Value {
    let handler = rsia_daemon::agent::AgentListHandler::new(
        harness
            .registry
            .clone()
            .map(|registry| registry as Arc<dyn Registry>),
    );
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);
    handler
        .handle(serde_json::json!({}), &RequestMeta::default(), &conn)
        .await
        .expect("agent.list")
}

/// The `config.models` view the daemon's router would serve for `agent`.
async fn models(harness: &Harness, service: Arc<ConfigService>, agent: &str) -> serde_json::Value {
    let handler = rsia_daemon::config_models::ConfigModelsHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);
    handler
        .handle(
            serde_json::json!({"agent_id": agent}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("config.models")
}

#[tokio::test]
async fn a_minimal_agent_table_publishes_and_lists() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!("{CONFIG}\n[agents.scout]\n");

    service.apply(content(&document)).expect("apply");

    let page = list_agents(&harness).await;
    let items = page["items"].as_array().expect("items");
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["agent_id"], serde_json::json!("scout"));
    assert_eq!(
        items[0]["name"],
        serde_json::json!("scout"),
        "an absent name is filled from the table name"
    );
}

#[test]
fn an_invalid_agent_table_is_rejected_without_a_generation() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let generation = service.status().expect("status").generation;

    let error = service
        .apply(content("[agents.scout]\nrole = \"x\"\n"))
        .expect_err("an unknown Agent key is rejected");
    let ConfigServiceError::Invalid(inner) = &error else {
        panic!("expected an invalid document, got {error:?}");
    };
    assert_eq!(inner.field.as_deref(), Some("agents"));
    assert_eq!(
        service.status().expect("status").generation,
        generation,
        "a rejected document claims no generation"
    );
    assert_eq!(harness.bytes(), CONFIG.as_bytes(), "nothing was written");
}

#[test]
fn a_fixed_agent_without_a_workspace_is_rejected() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let error = service
        .apply(content("[agents.scout]\nworkspace_mode = \"fixed\"\n"))
        .expect_err("fixed requires a workspace");
    let ConfigServiceError::Invalid(inner) = &error else {
        panic!("expected an invalid document, got {error:?}");
    };
    assert_eq!(
        inner.field.as_deref(),
        Some("agents.scout.default_workspace_id")
    );
}

#[tokio::test]
async fn an_agent_binding_wins_over_the_deployment_default() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!(
        "{CONFIG}\n[agents.scout.model]\nprovider_id = \"test\"\nmodel = \"other-model\"\n"
    );

    service.apply(content(&document)).expect("apply");

    let view = models(&harness, Arc::clone(&service), "scout").await;
    assert_eq!(view["current"]["model"], serde_json::json!("other-model"));
    assert_eq!(view["source"], serde_json::json!("agent_pinned"));
}

#[test]
fn removing_a_referenced_provider_names_the_binding() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!(
        "{CONFIG}\n[agents.scout]\nmodel = {{ provider_id = \"test\", model = \"test-model\" }}\n"
    );
    service
        .apply(content(&document))
        .expect("the agent publishes");

    let error = service
        .apply(content(
            "[agents.scout]\nmodel = { provider_id = \"test\", model = \"test-model\" }\n",
        ))
        .expect_err("the provider is gone");
    let object = error.to_error_object();
    assert_eq!(object.code_enum(), ErrorCode::ConfigInvalid);
    let details = object.data.expect("details")["details"].clone();
    assert_eq!(details["field"], "agents.scout.model.provider_id");
    // The field names the agent; the message names the missing provider.
    assert!(
        object.message.contains("provider \"test\" does not exist"),
        "the message names the provider: {}",
        object.message
    );
    assert!(
        details.get("referrers").is_none(),
        "the provider referrer list is not part of this failure"
    );
}

#[tokio::test]
async fn removing_an_agent_table_removes_the_row() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!("{CONFIG}\n[agents.scout]\n");
    service
        .apply(content(&document))
        .expect("the agent publishes");
    assert_eq!(
        list_agents(&harness).await["items"]
            .as_array()
            .expect("items")
            .len(),
        1
    );

    service
        .apply(content(CONFIG))
        .expect("the agent is removed");

    let page = list_agents(&harness).await;
    assert!(
        page["items"].as_array().expect("items").is_empty(),
        "the projected row set follows the deployment"
    );
}

#[tokio::test]
async fn a_legacy_agent_file_is_not_an_agent() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let legacy = harness.paths.root.join("agents").join("legacy");
    std::fs::create_dir_all(&legacy).expect("legacy agent directory");
    std::fs::write(legacy.join("AGENT.md"), "# legacy\n").expect("legacy document");

    service.apply(content(CONFIG)).expect("apply");

    let page = list_agents(&harness).await;
    assert!(
        page["items"].as_array().expect("items").is_empty(),
        "the agents directory is not configuration"
    );
}

#[tokio::test]
async fn agent_env_names_do_not_change_the_publication() {
    let mut harness = Harness::new();
    harness
        .env
        .insert("RSIA_AGENT_NAME".to_owned(), "Env Agent".to_owned());
    harness.env.insert(
        "RSIA_AGENT_MODEL_MODEL".to_owned(),
        "other-model".to_owned(),
    );
    let service = harness.reconciled();

    service.apply(content(CONFIG)).expect("apply");

    let page = list_agents(&harness).await;
    assert!(
        page["items"].as_array().expect("items").is_empty(),
        "the retired Agent env namespace is ignored"
    );
}

#[tokio::test]
async fn a_dry_run_projects_no_rows() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!("{CONFIG}\n[agents.scout]\n");

    let outcome = service
        .apply(ConfigApplyRequest {
            dry_run: true,
            ..content(&document)
        })
        .expect("dry run");
    assert_eq!(outcome.status, ConfigApplyStatus::Validated);

    let page = list_agents(&harness).await;
    assert!(
        page["items"].as_array().expect("items").is_empty(),
        "a dry run has no side effects"
    );
}

#[test]
fn a_projection_failure_is_apply_failed_and_claims_no_generation() {
    let harness = Harness::new();
    let registry = harness.registry.clone().expect("registry");
    let keeper = AgentId::parse("keeper").unwrap();
    rsia_testkit::seed_agent(
        registry.as_ref(),
        keeper.clone(),
        rsia_testkit::agent_config(keeper.clone(), "Keeper"),
    )
    .expect("the existing row");

    let failing: Arc<dyn Registry> = Arc::new(support::projection_failure::FailingProjection::new(
        registry.clone(),
    ));
    let service = harness.service_with(
        Arc::clone(&harness.index) as Arc<dyn PublicationStore>,
        Some(failing),
    );
    let document = format!("{CONFIG}\n[agents.scout]\n");

    let error = service
        .apply(content(&document))
        .expect_err("the projection fails");
    assert!(
        matches!(error, ConfigServiceError::ApplyFailed(_)),
        "{error:?}"
    );
    assert_eq!(
        service.status().expect("status").generation,
        0,
        "no generation is claimed"
    );
    assert!(
        registry.get_agent(keeper).is_ok(),
        "the previous rows are unchanged"
    );
    assert!(
        registry
            .get_agent(AgentId::parse("scout").unwrap())
            .is_err(),
        "the new row was not projected"
    );
}

#[tokio::test]
async fn config_get_returns_content_version_and_the_applied_tui() {
    let harness = Harness::new();
    harness.rewrite(TUI_CONFIG);
    let service = harness.reconciled();
    let handler = ConfigGetHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let value = handler
        .handle(
            serde_json::json!({"agent_id": "agent-a", "path": "config.toml"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("config.get");
    let view: ConfigGetView = serde_json::from_value(value).expect("view");
    assert_eq!(view.content, TUI_CONFIG);
    assert_eq!(view.version, byte_digest(TUI_CONFIG.as_bytes()));
    assert_eq!(
        view.tui.expect("tui overrides").0["view.clear"],
        vec!["alt+l".to_string()]
    );
    assert_eq!(view.tui_theme.as_deref(), Some("dark"));
    assert_eq!(view.tui_notifications, Some(false));
}

#[tokio::test]
async fn config_get_maps_the_auto_theme_to_absent() {
    let harness = Harness::new();
    harness.rewrite(AUTO_THEME_CONFIG);
    let service = harness.reconciled();
    let handler = ConfigGetHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let value = handler
        .handle(
            serde_json::json!({"agent_id": "agent-a", "path": "config.toml"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("config.get");
    let view: ConfigGetView = serde_json::from_value(value).expect("view");
    assert_eq!(view.content, AUTO_THEME_CONFIG);
    assert_eq!(view.version, byte_digest(AUTO_THEME_CONFIG.as_bytes()));
    assert!(view.tui_theme.is_none());
    assert_eq!(view.tui_notifications, None);
    assert_eq!(
        view.tui.expect("tui overrides").0["view.clear"],
        vec!["alt+l".to_string()]
    );
}

#[tokio::test]
async fn config_get_rejects_a_path_outside_the_root() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let handler = ConfigGetHandler::new(harness.shared(service));
    let (outbound, _inbound) = rsia_daemon::NotificationQueue::channel();
    let conn = rsia_daemon::ConnectionContext::new(1, outbound);

    let error = handler
        .handle(
            serde_json::json!({"agent_id": "agent-a", "path": "../config.toml"}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("a traversal path is invalid");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[test]
fn invalid_keybindings_leave_the_publication_untouched() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let generation = service.snapshot().1;
    let bytes = harness.bytes();
    let text = format!("{CONFIG}\n[tui.keybindings]\n\"view.clear\" = []\n");

    let error = service
        .apply(content(&text))
        .expect_err("an empty array is not a valid binding");
    assert!(matches!(error, ConfigServiceError::Invalid(_)), "{error:?}");
    assert_eq!(service.snapshot().1, generation);
    assert_eq!(harness.bytes(), bytes);
}

#[test]
fn cron_enabled_and_concurrency_are_hot_changes() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let before = service.status().expect("status");
    assert!(before.cold_paths.is_empty());

    let changed = format!("{CONFIG}\n[cron]\nenabled = false\nmax_concurrent_runs = 8\n");
    let outcome = service.apply(content(&changed)).expect("apply");
    assert_eq!(outcome.generation, 2);
    assert_eq!(outcome.status, ConfigApplyStatus::Applied);
    assert!(
        outcome.cold_paths.is_empty(),
        "enabled and max_concurrent_runs are hot: {:?}",
        outcome.cold_paths
    );

    let after = service.status().expect("status");
    assert_ne!(
        after.applied, before.applied,
        "a hot cron change still advances the digest"
    );
    assert!(!after.restart_required);
    assert!(after.cold_paths.is_empty(), "{:?}", after.cold_paths);
}

#[test]
fn a_cron_poll_interval_change_is_restart_required() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let changed = format!("{CONFIG}\n[cron]\npoll_interval_ms = 5000\n");
    let outcome = service.apply(content(&changed)).expect("apply");
    assert_eq!(outcome.generation, 2);
    assert_eq!(
        outcome.status,
        ConfigApplyStatus::Applied,
        "the wire status stays applied; config.status carries the restart"
    );
    assert_eq!(outcome.cold_paths, vec!["cron.poll_interval_ms".to_owned()]);

    let status = service.status().expect("status");
    assert!(status.restart_required);
    assert!(
        status
            .cold_paths
            .contains(&"cron.poll_interval_ms".to_owned()),
        "cold paths: {:?}",
        status.cold_paths
    );
}

#[test]
fn an_invalid_cron_time_zone_is_rejected_by_apply() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let invalid = format!("{CONFIG}\n[cron]\ntime_zone = \"Mars/Olympus\"\n");

    let error = service
        .apply(content(&invalid))
        .expect_err("an invalid cron zone is rejected");
    let ConfigServiceError::Invalid(inner) = &error else {
        panic!("expected an invalid document, got {error:?}");
    };
    assert!(inner.to_string().contains("cron.time_zone"), "{inner}");
    assert_eq!(harness.bytes(), CONFIG.as_bytes(), "nothing was written");
}

#[test]
fn an_invalid_cron_time_zone_on_disk_is_not_published_at_startup() {
    let harness = Harness::new();
    let invalid = format!("{CONFIG}\n[cron]\ntime_zone = \"Mars/Olympus\"\n");
    std::fs::write(harness.paths.root.join("config.toml"), invalid).expect("invalid config.toml");

    let service = harness.reconciled();
    let error = service.error().expect("the invalid file is recorded");
    assert!(error.contains("cron.time_zone"), "{error}");
}

/// A deployment whose default model and agent binding are aliases.
const ALIAS_APPLIED: &str = r#"
[model]
default_provider = "test"
default_model = "fast"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "other-model"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "cool-model"
context_window = 200000
max_output_tokens = 8192

[agents.scout]

[model_aliases.fast]
provider_id = "test"
model = "other-model"
"#;

#[tokio::test]
async fn a_default_model_alias_publishes_the_concrete_pair() {
    let harness = Harness::new();
    let service = harness.reconciled();
    service.apply(content(ALIAS_APPLIED)).expect("apply");

    assert_eq!(
        harness.bytes(),
        ALIAS_APPLIED.as_bytes(),
        "the file keeps the alias"
    );
    let view = models(&harness, Arc::clone(&service), "scout").await;
    assert_eq!(view["current"]["provider_id"], serde_json::json!("test"));
    assert_eq!(view["current"]["model"], serde_json::json!("other-model"));
    // The alias is expanded at publication; the wire source is unchanged
    // (`ModelSourceView` has no `model_default`; spec §3.5 rule 3).
    assert_eq!(view["source"], serde_json::json!("deployment_default"));
}

#[tokio::test]
async fn an_agent_binding_alias_publishes_as_agent_pinned() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let document = format!(
        "{ALIAS_APPLIED}\n[agents.scout.model]\nprovider_id = \"test\"\nmodel = \"fast\"\n"
    );
    service.apply(content(&document)).expect("apply");

    let view = models(&harness, Arc::clone(&service), "scout").await;
    assert_eq!(view["current"]["provider_id"], serde_json::json!("test"));
    assert_eq!(view["current"]["model"], serde_json::json!("other-model"));
    assert_eq!(view["source"], serde_json::json!("agent_pinned"));
}

#[test]
fn an_alias_for_another_provider_is_rejected_without_a_generation() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let generation = service.status().expect("status").generation;

    let separate = format!(
        "{ALIAS_APPLIED}\n[[providers]]\nprovider_id = \"second\"\nkind = \"openai_compatible\"\n\
         base_url = \"https://second.test/v1\"\n\n\
         [[providers.models]]\nmodel = \"second-model\"\ncontext_window = 1\nmax_output_tokens = 1\n"
    );
    let mismatched = separate.replace(
        "provider_id = \"test\"\nmodel = \"other-model\"",
        "provider_id = \"second\"\nmodel = \"second-model\"",
    );
    let error = service.apply(content(&mismatched)).expect_err("mismatch");
    let ConfigServiceError::Invalid(inner) = &error else {
        panic!("expected an invalid document, got {error:?}");
    };
    assert_eq!(inner.field.as_deref(), Some("model.default_model"));
    assert_eq!(service.status().expect("status").generation, generation);
    assert_eq!(harness.bytes(), CONFIG.as_bytes());
}

#[test]
fn a_power_change_is_restart_required() {
    let harness = Harness::new();
    let service = harness.reconciled();

    let changed = format!("{CONFIG}\n[power]\nprevent_sleep_while_active = false\n");
    let outcome = service.apply(content(&changed)).expect("apply");
    assert_eq!(outcome.generation, 2);
    assert_eq!(
        outcome.cold_paths,
        vec!["power.prevent_sleep_while_active".to_owned()]
    );

    let status = service.status().expect("status");
    assert!(status.restart_required);
    assert!(
        status
            .cold_paths
            .contains(&"power.prevent_sleep_while_active".to_owned()),
        "cold paths: {:?}",
        status.cold_paths
    );
}

/// A deployment whose one agent declares a security profile.
const PROFILED: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
security_profile = "read-only"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

#[tokio::test]
async fn a_profile_change_broadcasts_security_state_changed_area_profile() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let shared = harness.shared(Arc::clone(&service));
    let (outbound, mut inbound) = rsia_daemon::NotificationQueue::channel();
    shared.connections.register(7, outbound);
    let handler = ConfigApplyHandler::new(Arc::clone(&shared));
    let conn = rsia_daemon::ConnectionContext::new(7, rsia_daemon::NotificationQueue::channel().0);

    handler
        .handle(
            serde_json::json!({"content": PROFILED}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("apply");

    let note = inbound.recv().await.expect("a notification");
    assert_eq!(note.method, "security.state_changed");
    assert_eq!(note.params["payload"]["area"], "profile");
}

#[tokio::test]
async fn an_unrelated_change_does_not_broadcast_a_profile_change() {
    let harness = Harness::new();
    let service = harness.reconciled();
    let shared = harness.shared(Arc::clone(&service));
    let (outbound, mut inbound) = rsia_daemon::NotificationQueue::channel();
    shared.connections.register(7, outbound);
    let handler = ConfigApplyHandler::new(Arc::clone(&shared));
    let conn = rsia_daemon::ConnectionContext::new(7, rsia_daemon::NotificationQueue::channel().0);

    handler
        .handle(
            serde_json::json!({"content": REWRITTEN}),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("apply");
    assert!(inbound.try_recv().is_err(), "no profile change");
}
