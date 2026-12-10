//! Startup reconciliation and `config.status` (spec 29 rules 6-7).
//!
//! Every fixture builds a real data root, index, registry, and `config.toml`,
//! so reconciliation reads exactly the files a daemon reads.

#![cfg(unix)]
// The shared fixture module is used only partly by this target.
#![allow(dead_code)]

mod support;

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use rsia_core::config::load_publication;
use rsia_core::turn::SystemClock;
use rsia_daemon::{
    ConfigService, ConfigServiceDeps, DaemonLog, ProviderFactory, PublicationStore,
    PublicationWriter,
};
use rsia_protocol::{AgentId, ErrorCode, RootMode, WorkspaceId};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_storage::registry::{RegisterWorkspace, Registry, RegistryService};
use rsia_storage::{DataPaths, SqliteIndex};
use support::{paths, temp_root};
use tempfile::TempDir;

/// One provider and its default model pair.
const CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// The same deployment with one semantic value changed.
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
"#;

/// A configuration that fails to parse on the `base_url` line, so the raw
/// parser message carries the URL's userinfo and must be redacted.
const INVALID: &str = r#"
[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://user:sk-live-secret@example.test/v1
"#;

/// A schema-valid document with an unsupported provider kind: it parses, so
/// only publication validation can reject it.
const SEMANTIC_INVALID: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[[providers]]
provider_id = "test"
kind = "not_a_kind"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// A schema-valid document whose model alias names a provider that does not
/// exist, so publication validation rejects it and names the alias field.
const INVALID_ALIAS: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[model_aliases.ds]
provider_id = "missing"
model = "test-model"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// A real data root with one registered agent, or an empty one.
struct Harness {
    root: TempDir,
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    registry: Option<Arc<RegistryService>>,
    log: Arc<DaemonLog>,
    agent: Option<AgentId>,
    env: BTreeMap<String, String>,
}

impl Harness {
    fn with_agent() -> Self {
        let root = temp_root();
        let paths = paths(&root);
        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));
        let agent = Some(AgentId::parse("agent-a").unwrap());
        write(&paths.root, CONFIG);
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));
        Self {
            root,
            paths,
            index,
            registry: Some(registry),
            log,
            agent,
            env: BTreeMap::new(),
        }
    }

    fn empty() -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).expect("data root");
        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));
        Self {
            root,
            paths,
            index,
            registry: None,
            log,
            agent: None,
            env: BTreeMap::new(),
        }
    }

    fn service(&self) -> Arc<ConfigService> {
        let builder = Arc::new(ProviderBuilder {
            transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
            diagnostics: Arc::new(NoDiagnostics),
            limits_observer: None,
        });
        self.service_with(
            self.registry
                .clone()
                .map(|registry| registry as Arc<dyn Registry>),
            builder,
        )
    }

    fn service_with(
        &self,
        registry: Option<Arc<dyn Registry>>,
        builder: Arc<dyn ProviderFactory>,
    ) -> Arc<ConfigService> {
        Arc::new(ConfigService::open(ConfigServiceDeps {
            paths: self.paths.clone(),
            store: Arc::clone(&self.index) as Arc<dyn PublicationStore>,
            registry,
            builder,
            clock: Arc::new(SystemClock),
            log: Arc::clone(&self.log),
            env: Arc::new(self.env.clone()),
            writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
        }))
    }

    fn rewrite(&self, text: &str) {
        write(&self.paths.root, text);
    }

    fn row_count(&self) -> i64 {
        self.index.with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM config_publications", [], |row| {
                row.get(0)
            })
            .expect("count config_publications")
        })
    }

    fn agent(&self) -> AgentId {
        self.agent.clone().expect("the fixture registers an agent")
    }
}

fn write(root: &Path, text: &str) {
    std::fs::create_dir_all(root).expect("data root");
    std::fs::write(root.join("config.toml"), text).expect("config.toml");
}

#[test]
fn startup_publishes_generation_one_for_an_existing_config() {
    let harness = Harness::with_agent();
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    let (snapshot, generation) = service.snapshot();
    assert_eq!(generation, 1);
    assert_eq!(
        snapshot
            .deployment
            .model
            .as_ref()
            .map(|model| model.default_model.as_str()),
        Some("test-model")
    );
    assert!(snapshot.agents().contains_key(&harness.agent()));

    let row = harness
        .index
        .latest_config_publication()
        .expect("read the row")
        .expect("a publication row");
    assert_eq!(row.generation, 1);
    assert_eq!(row.status, "applied");
    assert_eq!(row.saved_hash, row.applied_hash);

    let status = service.status().expect("status");
    assert_eq!(status.generation, 1);
    assert_eq!(status.saved, status.applied);
    assert!(!status.restart_required);
}

#[test]
fn startup_reuses_the_generation_when_the_digest_matches() {
    let harness = Harness::with_agent();
    let service = harness.service();
    service.reconcile_startup().expect("first reconcile");
    service.reconcile_startup().expect("second reconcile");

    assert_eq!(service.snapshot().1, 1);
    assert_eq!(harness.row_count(), 1);
}

#[test]
fn startup_bumps_the_generation_for_a_semantic_change() {
    let harness = Harness::with_agent();
    let first = harness.service();
    first.reconcile_startup().expect("first reconcile");
    assert_eq!(first.snapshot().1, 1);
    std::mem::drop(first);

    harness.rewrite(REWRITTEN);
    let second = harness.service();
    second.reconcile_startup().expect("second reconcile");

    assert_eq!(second.snapshot().1, 2);
    let status = second.status().expect("status");
    assert_eq!(status.generation, 2);
    assert_eq!(status.saved, status.applied);
}

#[test]
fn startup_with_invalid_config_serves_safe_defaults_plus_error() {
    let harness = Harness::with_agent();
    let first = harness.service();
    first.reconcile_startup().expect("first reconcile");
    let (_, applied_generation) = first.snapshot();
    let applied = first.status().expect("status").applied;
    let rows = harness.row_count();
    std::mem::drop(first);

    harness.rewrite(INVALID);
    let second = harness.service();
    second
        .reconcile_startup()
        .expect("an invalid config does not stop startup");

    let (snapshot, generation) = second.snapshot();
    assert_eq!(generation, applied_generation);
    assert!(snapshot.deployment.providers.is_empty());

    // The raw parser message carries the userinfo, so the assertions below
    // would fail if redaction were removed.
    let raw = load_publication(&harness.paths.root, &harness.env, None)
        .expect_err("the invalid config does not load")
        .to_string();
    assert!(raw.contains("sk-live-secret"), "raw error: {raw}");
    assert!(
        snapshot.agents().is_empty(),
        "SafeDefaults carries no agents"
    );

    let status = second.status().expect("status");
    assert_eq!(status.generation, applied_generation);
    assert_eq!(status.applied, applied);
    assert_eq!(harness.row_count(), rows, "a failed startup writes no row");
    let error = status.error.expect("an error is recorded");
    assert!(!error.contains("sk-live-secret"), "error leaked: {error}");
    assert!(!error.contains("user:"), "error leaked: {error}");
    let startup_error = second.error().expect("the startup error is recorded");
    assert!(!startup_error.contains("sk-live-secret"), "{startup_error}");
    assert!(!startup_error.contains("user:"), "{startup_error}");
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
fn an_agent_lookup_names_the_startup_failure_instead_of_a_missing_agent() {
    let harness = Harness::with_agent();
    harness.rewrite(INVALID_ALIAS);
    let service = harness.service();
    service
        .reconcile_startup()
        .expect("an invalid config does not stop startup");
    assert!(service.error().is_some(), "the startup failure is recorded");

    let error = service
        .resolved_for(
            harness.agent(),
            WorkspaceId::parse("workspace-a").expect("workspace id"),
        )
        .expect_err("SafeDefaults carries no agents");

    assert_eq!(error.code, ErrorCode::ConfigInvalid);
    assert!(
        error.message.contains("model_aliases.ds"),
        "the failure names the invalid field: {}",
        error.message
    );
    assert!(
        error.message.contains("config.toml") && error.message.contains("rsia config apply"),
        "the failure says how to fix it: {}",
        error.message
    );
    assert!(
        !error.message.contains("agent agent-a not found"),
        "a missing agent hides the real cause: {}",
        error.message
    );
}

#[test]
fn a_missing_agent_in_a_valid_publication_is_still_not_found() {
    let harness = Harness::with_agent();
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    let error = service
        .resolved_for(
            AgentId::parse("ghost").expect("agent id"),
            WorkspaceId::parse("workspace-a").expect("workspace id"),
        )
        .expect_err("the publication carries no ghost agent");

    assert_eq!(error.code, ErrorCode::NotFound_);
    assert_eq!(error.message, "agent ghost not found");
}

#[test]
fn status_reports_a_semantic_validation_failure_and_keeps_the_saved_digest() {
    let harness = Harness::with_agent();
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");
    let before = service.status().expect("status");

    harness.rewrite(SEMANTIC_INVALID);
    let status = service.status().expect("status");

    assert_eq!(
        status.saved, before.saved,
        "an invalid document is never saved"
    );
    assert_eq!(status.applied, before.applied);
    assert_eq!(status.generation, before.generation);
    assert!(
        status.error.is_some(),
        "validation runs on the saved document"
    );
}

#[test]
fn status_without_config_toml_reports_the_builtin_digest() {
    let harness = Harness::empty();
    let service = harness.service();

    let status = service.status().expect("status");
    assert!(
        status.saved.starts_with("sha256:"),
        "saved: {}",
        status.saved
    );
    assert_eq!(status.applied, "");
    assert_eq!(status.generation, 0);
    assert!(!status.restart_required);
    assert!(status.cold_paths.is_empty());
    assert!(status.overridden_paths.is_empty());
}

#[test]
fn status_keeps_the_last_saved_digest_when_the_file_is_unreadable() {
    let harness = Harness::with_agent();
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");
    let saved = service.status().expect("status").saved;

    let config = harness.paths.root.join("config.toml");
    std::fs::remove_file(&config).expect("remove config.toml");
    std::fs::create_dir(&config).expect("replace config.toml with a directory");

    let status = service.status().expect("status still reads");
    assert_eq!(status.saved, saved);
    assert!(status.error.is_some(), "the read failure is recorded");
}

#[test]
fn status_reports_env_overridden_paths() {
    let mut harness = Harness::with_agent();
    harness.env.insert(
        "RSIA_MODEL_DEFAULT_MODEL".to_owned(),
        "test-model".to_owned(),
    );
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    let status = service.status().expect("status");
    assert_eq!(status.saved, status.applied);
    assert!(
        status
            .overridden_paths
            .iter()
            .any(|path| path == "model.default_model"),
        "overridden: {:?}",
        status.overridden_paths
    );
}

#[test]
fn startup_projects_agents_from_config_toml() {
    let harness = Harness::with_agent();
    harness.rewrite(&CONFIG.replace("[agents.agent-a]", "[agents.scout]"));
    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    let registry = harness.registry.as_ref().expect("the fixture registry");
    let agent = registry
        .get_agent(AgentId::parse("scout").unwrap())
        .expect("the configured agent is projected");
    assert_eq!(agent.name, "Scout");
    assert!(
        registry.get_agent(harness.agent()).is_err(),
        "the previous set is replaced"
    );
}

#[test]
fn startup_publishes_an_agent_and_a_channel_that_references_it() {
    let harness = Harness::with_agent();
    let registry = harness.registry.clone().expect("the fixture registry");
    let project = temp_root();
    let workspace = registry
        .register_workspace(RegisterWorkspace {
            path: project.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: Some(RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("a registered workspace")
        .id;
    // A cold start has no Agent rows yet, so the old registry-backed check
    // would reject its own document and serve `SafeDefaults` forever.
    harness.rewrite(&format!(
        "{CONFIG}\n[channels.feishu]\nenabled = true\n\n[channels.feishu.work]\n\
         agent_id = \"agent-a\"\nworkspace_id = \"{workspace}\"\n\
         app_id = \"cli_x\"\napp_secret_ref = \"keychain:channel-feishu-work\"\n"
    ));

    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    let error = service.error();
    assert!(error.is_none(), "startup error: {error:?}");
    let (snapshot, generation) = service.snapshot();
    assert_eq!(generation, 1, "the document is the first publication");
    assert!(snapshot.agents().contains_key(&harness.agent()));
    assert!(
        snapshot.deployment.channels.is_some(),
        "the channel is published with its Agent"
    );
    assert!(
        registry.get_agent(harness.agent()).is_ok(),
        "the Agent row is projected after validation"
    );
}

#[test]
fn startup_replaces_old_rows_with_the_configured_set() {
    let harness = Harness::with_agent();
    let registry = harness.registry.as_ref().expect("the fixture registry");
    let stale = AgentId::parse("stale").unwrap();
    rsia_testkit::seed_agent(
        registry.as_ref(),
        stale.clone(),
        rsia_testkit::agent_config(stale.clone(), "Stale"),
    )
    .expect("the stale row");

    let service = harness.service();
    service.reconcile_startup().expect("reconcile");

    assert!(
        registry.get_agent(stale).is_err(),
        "a row absent from the deployment is dropped"
    );
    assert!(
        registry.get_agent(harness.agent()).is_ok(),
        "the configured row is projected"
    );
}

/// A provider factory whose build always fails.
struct FailingBuilder;

impl ProviderFactory for FailingBuilder {
    fn build(
        &self,
        _config: &rsia_core::config::ProviderConfig,
    ) -> Result<Arc<dyn rsia_extension::Provider>, rsia_extension::ProviderError> {
        Err(rsia_extension::ProviderError::ProviderCapability)
    }
}

#[test]
fn a_projection_failure_records_an_error_and_keeps_the_rows() {
    let harness = Harness::with_agent();
    let registry = harness.registry.clone().expect("the fixture registry");
    let stale = AgentId::parse("stale").unwrap();
    rsia_testkit::seed_agent(
        registry.as_ref(),
        stale.clone(),
        rsia_testkit::agent_config(stale.clone(), "Stale"),
    )
    .expect("the pre-seeded row");
    let failing: Arc<dyn Registry> = Arc::new(support::projection_failure::FailingProjection::new(
        registry.clone(),
    ));
    let builder = Arc::new(ProviderBuilder {
        transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    });
    let service = harness.service_with(Some(failing), builder);

    service
        .reconcile_startup()
        .expect("a failed projection does not stop startup");

    assert!(service.error().is_some(), "the failure is recorded");
    assert!(
        service.snapshot().0.agents().is_empty(),
        "SafeDefaults carries no agents"
    );
    assert!(
        registry.get_agent(stale).is_ok(),
        "the pre-seeded row is unchanged"
    );
    assert!(
        registry.get_agent(harness.agent()).is_err(),
        "the configured row was not projected"
    );
}

#[test]
fn a_provider_failure_leaves_the_agent_rows_untouched() {
    let harness = Harness::with_agent();
    let registry = harness.registry.clone().expect("the fixture registry");
    let stale = AgentId::parse("stale").unwrap();
    rsia_testkit::seed_agent(
        registry.as_ref(),
        stale.clone(),
        rsia_testkit::agent_config(stale.clone(), "Stale"),
    )
    .expect("the pre-seeded row");
    let service = harness.service_with(
        Some(registry.clone() as Arc<dyn Registry>),
        Arc::new(FailingBuilder),
    );

    service
        .reconcile_startup()
        .expect("a failed provider does not stop startup");

    assert!(service.error().is_some(), "the failure is recorded");
    assert!(
        registry.get_agent(stale).is_ok(),
        "the rows are untouched before the provider is known good"
    );
    assert!(
        registry.get_agent(harness.agent()).is_err(),
        "the projection runs only after provider preparation"
    );
}
