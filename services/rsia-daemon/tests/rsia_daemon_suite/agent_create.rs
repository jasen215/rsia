use crate::support;
use rsia_core::{
    config::ProviderConfig,
    sandbox::{PlatformFacts, SandboxConfig, SandboxPaths, SandboxService, detect_platform},
    turn::SystemClock,
};
use rsia_daemon::{
    ConfigService, ConfigServiceDeps, ConnectionSenders, DaemonShared, PublicationStore,
    PublicationWriter, Router, TestCache,
};
use rsia_extension::{Provider, ProviderError};
use rsia_protocol::ErrorCode;
use rsia_provider::{
    ProviderBuilder, diagnostics::NoDiagnostics, reqwest_transport::ReqwestTransport,
};
use rsia_storage::{
    SqliteIndex,
    registry::{Registry, RegistryService},
};
use serde_json::{Value, json};
use std::{path::Path, sync::Arc};
use support::{paths, temp_root};
const INVALID_TOML: &str = "config.toml is not valid TOML; run `rsia config validate`";
fn entries(e: &Env) -> Vec<String> {
    let mut entries: Vec<_> = std::fs::read_dir(&e.shared.paths.root)
        .unwrap()
        .map(|p| p.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    entries.sort();
    entries
}
fn wire(code: rsia_protocol::ErrorCode) -> i32 {
    rsia_protocol::ErrorObject::from_code(code, "").code
}
const CONFIG: &str = "[model]\ndefault_provider = \"test\"\ndefault_model = \"test-model\"\n[[providers]]\nprovider_id = \"test\"\nkind = \"openai_compatible\"\nbase_url = \"https://example.test/v1\"\n[[providers.models]]\nmodel = \"test-model\"\ncontext_window = 200000\nmax_output_tokens = 8192\n";
struct Builder;
impl rsia_daemon::ProviderFactory for Builder {
    fn build(&self, c: &ProviderConfig) -> Result<Arc<dyn Provider>, ProviderError> {
        ProviderBuilder {
            transport: Arc::new(ReqwestTransport::new().unwrap()),
            diagnostics: Arc::new(NoDiagnostics),
            limits_observer: None,
        }
        .build(c)
    }
}
struct Env {
    workspace: tempfile::TempDir,
    registry: Arc<RegistryService>,
    _root: tempfile::TempDir,
    shared: Arc<DaemonShared>,
}
impl Env {
    fn new(config: Option<&str>) -> Self {
        Self::with_writer(config, Arc::new(rsia_storage::paths::PlatformFs))
    }
    fn with_writer(config: Option<&str>, writer: Arc<dyn PublicationWriter>) -> Self {
        Self::with_writer_setup(config, |_| writer, |_| {})
    }
    fn with_writer_setup(
        config: Option<&str>,
        writer: impl FnOnce(&rsia_storage::DataPaths) -> Arc<dyn PublicationWriter>,
        setup: impl FnOnce(&rsia_storage::DataPaths),
    ) -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).unwrap();
        std::fs::create_dir_all(paths.root.join("tmp")).unwrap();
        if let Some(c) = config {
            Self::write(&paths.root, c);
        }
        setup(&paths);
        let index = Arc::new(SqliteIndex::open(&paths.db).unwrap());
        let registry = Arc::new(RegistryService::open(paths.clone()).unwrap());
        let log = Arc::new(rsia_daemon::DaemonLog::open(&paths.logs).unwrap());
        let config = Arc::new(ConfigService::open(ConfigServiceDeps {
            paths: paths.clone(),
            store: index.clone() as Arc<dyn PublicationStore>,
            registry: Some(registry.clone() as Arc<dyn Registry>),
            builder: Arc::new(Builder),
            clock: Arc::new(SystemClock),
            log: log.clone(),
            env: Arc::new(Default::default()),
            writer: writer(&paths),
        }));
        config.reconcile_startup().unwrap();
        let (shutdown, _) = tokio::sync::watch::channel(false);
        let shared = Arc::new(DaemonShared {
            paths: paths.clone(),
            started_at: std::time::Instant::now(),
            protocol_version: rsia_daemon::DAEMON_PROTOCOL_VERSION,
            index: index.clone(),
            registry: Some(registry.clone() as Arc<dyn Registry>),
            shutdown,
            log: log.clone(),
            config,
            provider_builder: Arc::new(ProviderBuilder {
                transport: Arc::new(ReqwestTransport::new().unwrap()),
                diagnostics: Arc::new(NoDiagnostics),
                limits_observer: None,
            }),
            provider_test_cache: Arc::new(TestCache::new()),
            workspace_leases: Arc::new(rsia_daemon::WorkspaceLeases::new(
                index.clone(),
                Arc::new(SystemClock),
            )),
            turn: None,
            estop: Arc::new(rsia_daemon::estop::EstopService::new(
                index,
                Arc::new(SystemClock),
            )),
            sandbox: Arc::new(SandboxService::for_test(
                SandboxConfig::default(),
                SandboxPaths {
                    data_root: paths.root.clone(),
                    socket: paths.socket.clone(),
                },
                detect_platform(&PlatformFacts::system()),
            )),
            host_probe: "test".into(),
            sandbox_proxy: Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
                Arc::new(rsia_core::sandbox::NoopAudit),
                Arc::new(rsia_daemon::PermissionService::for_test(
                    paths.root.join("permissions"),
                    paths.root.join("workspaces"),
                )),
            )),
            secrets: Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
            oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
            connections: Arc::new(ConnectionSenders::new()),
            attachment_hub: Arc::new(rsia_daemon::AttachmentHub::new(
                rsia_daemon::DAEMON_PROTOCOL_VERSION,
                Arc::new(SystemClock),
                log.clone(),
            )),
            mcp: rsia_daemon::McpHost::inactive(Arc::clone(&log)),
            channel: None,
            cron: None,
            security_publication: Arc::new(rsia_core::security::SecurityPublication::new()),
        });
        Self {
            workspace: temp_root(),
            _root: root,
            shared,
            registry,
        }
    }
    fn write(root: &Path, text: &str) {
        std::fs::write(root.join("config.toml"), text).unwrap();
    }
    fn bytes(&self) -> Option<Vec<u8>> {
        std::fs::read(self.shared.paths.root.join("config.toml")).ok()
    }
    async fn create(&self, p: Value) -> Result<Value, rsia_protocol::ErrorObject> {
        self.create_meta(p, true).await
    }
    async fn create_meta(
        &self,
        p: Value,
        local: bool,
    ) -> Result<Value, rsia_protocol::ErrorObject> {
        let context =
            rsia_daemon::ConnectionContext::new(1, rsia_daemon::NotificationQueue::channel().0);
        let context = if local {
            context.with_local_operator()
        } else {
            context
        };
        Router::from_catalog(self.shared.clone())
            .dispatch("agent.create", p, &context)
            .await
    }
    fn dir(&self) -> std::path::PathBuf {
        let d = self.workspace.path().join("workspace");
        std::fs::create_dir_all(&d).unwrap();
        d.canonicalize().unwrap()
    }
    fn registry(&self) -> Arc<RegistryService> {
        self.registry.clone()
    }
}
include!("agent_create/agent_create_routing.rs");
include!("agent_create/agent_create_concurrency.rs");
include!("agent_create/agent_create_validation.rs");
include!("agent_create/agent_create_publication.rs");
include!("agent_create/personal_create.rs");
include!("agent_create/personal_gate.rs");
include!("agent_create/personal_post_commit.rs");
include!("agent_create/direct_lifecycle.rs");
