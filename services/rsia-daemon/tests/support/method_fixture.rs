//! The shared method-layer fixture for `turn.start`, `turn.cancel`, and
//! `session.cancel` (spec 38 §4, p39).
//!
//! The fixture builds the same real data root the daemon reads: index,
//! registry, event log, context store, and a scripted provider, so a handler
//! call exercises every write a connected client would cause. A handler is
//! called directly instead of through the socket, because the router's wiring
//! only needs the one registration the router unit tests already cover.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsia_core::EventStore;
use rsia_core::config::ProviderConfig;
use rsia_core::context::turn_context::TurnContextStore;
use rsia_core::domain::WorkspaceMode;
use rsia_core::sandbox::{
    NetworkEgress, NetworkPolicy, PlatformFacts, SandboxConfig, SandboxPaths, SandboxService,
    detect_platform,
};
use rsia_core::tools::policy::{
    ApprovalHistoryFacts, ApprovalNotice, ApprovalRequest, ApprovalRouter, ApprovalSender,
};
use rsia_core::turn::{SystemClock, TurnMeter, UlidIdSource};
use rsia_daemon::SessionEventWriter;
use rsia_daemon::session::SessionAttachHandler;
use rsia_daemon::turn::{
    AppendedEvent, CompactionService, NoopInvalidator, SessionCancelHandler, TurnCancelHandler,
    TurnRuntime, TurnStartHandler,
};
use rsia_daemon::{
    ApprovalHub, ApprovalRespondHandler, AttachmentHub, ClientCapabilitiesHandler, ConfigService,
    ConfigServiceDeps, ConnectionContext, ConnectionSenders, DAEMON_PROTOCOL_VERSION,
    DaemonApprovalSender, DaemonLog, DaemonShared, Handler, NotificationQueue, ProviderFactory,
    PublicationStore, PublicationWriter, RequestMeta, TestCache,
};
use rsia_extension::{Provider, ProviderError, ToolId};
use rsia_protocol::{
    AgentId, AttachmentHandle, AttachmentId, ClientId, Disposition, ErrorObject, Event, MessageId,
    Notification, ROUTE_DECISION_KIND, RouteDecisionPayload, SessionEvent, SessionId, ToolCallId,
    TurnId, WorkspaceId,
};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_provider::secret::{InMemorySecretStore, SecretSource, SecretStore};
use rsia_storage::registry::{
    CreateSession, RegisterWorkspace, Registry, RegistryService, UpdateWorkspace,
};
use rsia_storage::{
    DataPaths, JsonlEventStore, SqliteIdempotencyStore, SqliteIndex, SqliteTurnContextStore,
};
use rsia_testkit::{ScriptedProvider, ScriptedTurn, agent_config, seed_agent};
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{mpsc, watch};
use tokio::time::{Duration, timeout};

use super::turn_fixture::{FailOn, FailingStore};
use super::{paths, temp_root};

/// The deployment document: one provider and its default model pair.
pub const CONFIG: &str = r#"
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

/// A deployment with no `[model]` default and no providers (spec 110.9 AC-5).
pub const NO_MODEL_CONFIG: &str = r#"
[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"
"#;

/// [`CONFIG`] with the goal round driver enabled (spec 144 tests).
pub const GOAL_CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[goal]
enabled = true
max_rounds = 2
blocked_after_rounds = 1

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

/// A deployment with two models on one provider (spec 60.19 tests).
pub const TWO_MODELS: &str = r#"
[model]
default_provider = "test"
default_model = "m1"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m1"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "m2"
context_window = 100000
max_output_tokens = 4096
"#;

/// [`TWO_MODELS`] with the agent pinned to `model`.
#[must_use]
pub fn pinned_config(model: &str) -> String {
    pinned_to("test", model)
}

/// [`TWO_MODELS`] with the agent pinned to `provider`/`model`.
#[must_use]
pub fn pinned_to(provider: &str, model: &str) -> String {
    with_agent_section(&format!(
        "[agents.agent-a.model]\nprovider_id = \"{provider}\"\nmodel = \"{model}\""
    ))
}

/// [`TWO_MODELS`] plus two aliases: `fast` -> `m2`, `slow` -> `m1` (m1 is the
/// deployment default).
pub const ALIAS_CONFIG: &str = r#"
[model]
default_provider = "test"
default_model = "m1"

[model_aliases.fast]
provider_id = "test"
model = "m2"

[model_aliases.slow]
provider_id = "test"
model = "m1"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m1"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "m2"
context_window = 100000
max_output_tokens = 4096
"#;

/// [`pinned_config`] plus the `fast` alias.
#[must_use]
pub fn pinned_alias_config() -> String {
    format!(
        "{}\n[model_aliases.fast]\nprovider_id = \"test\"\nmodel = \"m2\"\n",
        pinned_config("m1")
    )
}

/// [`TWO_MODELS`] with `m2` first and `m1` second in the agent route.
#[must_use]
pub fn route_m2_first_config() -> String {
    with_agent_section(
        "[agents.agent-a.route]\nmax_attempts = 2\n\n\
         [[agents.agent-a.route.candidates]]\nprovider_id = \"test\"\nmodel = \"m2\"\n\n\
         [[agents.agent-a.route.candidates]]\nprovider_id = \"test\"\nmodel = \"m1\"",
    )
}

/// Insert `section` after the agent block of [`TWO_MODELS`].
fn with_agent_section(section: &str) -> String {
    TWO_MODELS.replace("\n[[providers]]", &format!("\n{section}\n\n[[providers]]"))
}

/// The deployment document with one provider's `secret_ref`, inserted after
/// its `base_url`.
fn config_with(secret_ref: Option<&str>) -> String {
    let Some(secret_ref) = secret_ref else {
        return CONFIG.to_owned();
    };
    let base_url = "base_url = \"https://example.test/v1\"\n";
    CONFIG.replace(
        base_url,
        &format!("{base_url}secret_ref = \"{secret_ref}\"\n"),
    )
}

/// The sandbox configuration whose probe reports `FilesOnly` (spec 139).
///
/// Files stay fully isolated while IP egress is a policy choice, so
/// `sandbox_capabilities` summarizes as `FilesOnly`. Because egress uses
/// `network_egress: Allow`, `bounded` is false and style findings stay
/// `Confirm`; the `FilesOnly + proxy` case that contains them is
/// [`rsia_core::tools::shell::SandboxCapabilities::files_only_proxy`].
#[must_use]
pub fn files_only_sandbox() -> SandboxConfig {
    SandboxConfig {
        network_egress: NetworkEgress::Allow,
        ..SandboxConfig::default()
    }
}

/// The sandbox configuration whose probe reports `FilesOnly` with a proxy
/// network boundary (spec 45.9): `bounded` holds, so style findings contain.
#[must_use]
pub fn proxy_sandbox() -> SandboxConfig {
    SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    }
}

/// The sandbox configuration whose probe reports `DangerFullAccess` support.
///
/// The configured `none` backend never proves file isolation, so the gate takes
/// the audited `PermittedUnavailable` path in `danger-full-access` and runs the
/// command unsandboxed. The fixture's passing test sandbox would otherwise
/// deny every real command, because it only answers the probe canary.
#[must_use]
pub fn danger_full_access_sandbox() -> SandboxConfig {
    SandboxConfig {
        backend: rsia_core::sandbox::BackendPreference::None,
        allow_unavailable: true,
        ..SandboxConfig::default()
    }
}

/// The optional collaborators a fixture build may override.
#[derive(Default)]
struct BuildOverrides {
    provider: Option<Arc<dyn Provider>>,
    extra_announcer: Option<Arc<dyn rsia_daemon::EventAnnouncer>>,
    sandbox: SandboxConfig,
    workspace: SessionWorkspace,
    /// The deployment document to write instead of [`CONFIG`].
    config: Option<String>,
    /// The providers reconciliation builds, keyed by `provider_id`.
    by_id: BTreeMap<String, Arc<dyn Provider>>,
    /// The compaction policy the turn runtime is built with, or the default.
    compaction: Option<rsia_core::context::compaction::CompactionPolicy>,
    /// When set, the turn context reports workspace write authorization
    /// through a service over this clock, so `security.status` carries the
    /// posture fields. `None` keeps the no-service default every other fixture
    /// relies on.
    write_authorizations_clock: Option<Arc<dyn rsia_core::turn::Clock>>,
    /// Corrupt the authorization document before the service opens, so every
    /// check reports `unavailable`.
    unavailable_write_authorizations: bool,
    /// Use the real OS sandbox launcher instead of the stub `for_test` builder.
    real_sandbox: bool,
}

/// The three ways a fixture session can be bound to a workspace.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum SessionWorkspace {
    /// A workspace registered at the project directory.
    #[default]
    Registered,
    /// The daemon-internal `article` workspace registered under `paths`.
    Internal,
    /// No registered workspace; the session's cwd is the project directory.
    Ephemeral,
}

/// One real data root wired to a scripted provider.
///
/// Tests that call `session.attach` must start from [`Fixture::bare_conn`] or
/// [`Fixture::attach_client`]: those contexts have no hub slot yet. The
/// auto-subscribing [`Fixture::conn`] helpers already hold one, and attaching
/// a second slot for the same queue would make two attachments share it.
pub struct Fixture {
    _root: TempDir,
    _project: TempDir,
    pub paths: DataPaths,
    pub index: Arc<SqliteIndex>,
    pub registry: Arc<RegistryService>,
    pub store: Arc<JsonlEventStore>,
    pub writer: Arc<SessionEventWriter>,
    pub session: SessionId,
    pub agent: rsia_protocol::AgentId,
    pub workspace: WorkspaceId,
    pub leases: Arc<rsia_daemon::WorkspaceLeases>,
    pub sandbox: Arc<SandboxService>,
    pub sandbox_config: SandboxConfig,
    pub sandbox_proxy: Arc<rsia_daemon::sandbox_proxy::SandboxProxyRegistry>,
    pub runtime: Arc<TurnRuntime>,
    pub approvals: Arc<ApprovalHub>,
    /// Kept so a channel fixture can install its delivery seam.
    pub approval_sender: Arc<DaemonApprovalSender>,
    pub connections: Arc<ConnectionSenders>,
    pub attachment_hub: Arc<AttachmentHub>,
    /// The `(connection, session)` pairs this fixture already subscribed.
    subscribed: Mutex<BTreeSet<(u64, SessionId)>>,
    pub config: Arc<ConfigService>,
    pub provider_builder: Arc<ProviderBuilder>,
    pub secrets: Arc<dyn SecretStore>,
    /// The concrete store behind [`Self::secrets`], so a test can seed an
    /// entry directly.
    secret_store: Arc<InMemorySecretStore>,
    pub outbound: NotificationQueue,
    pub inbound: mpsc::Receiver<Notification>,
    /// The scripted provider the published state serves, so a test can assert
    /// on the exact requests it received.
    pub scripted: Option<Arc<ScriptedProvider>>,
}

/// Publishes a prebuilt provider, or fails so reconciliation serves
/// `SafeDefaults` when the fixture asks for no provider.
///
/// `by_id` serves a multi-provider deployment: each `[[providers]]` entry gets
/// the instance registered under its `provider_id`, and `default_provider`
/// backs the single-provider fixtures.
struct ScriptedFactory {
    default_provider: Option<Arc<dyn Provider>>,
    by_id: BTreeMap<String, Arc<dyn Provider>>,
}

impl ProviderFactory for ScriptedFactory {
    fn build(
        &self,
        config: &ProviderConfig,
    ) -> Result<Arc<dyn Provider>, rsia_extension::ProviderError> {
        self.by_id
            .get(&config.provider_id)
            .or(self.default_provider.as_ref())
            .cloned()
            .ok_or(ProviderError::InternalError)
    }
}

impl Fixture {
    pub fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self::build(turns, true, None, None, None, None)
    }

    /// [`Self::new`] with an explicit deployment document.
    pub fn with_config(turns: Vec<ScriptedTurn>, config: String) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                config: Some(config),
                ..BuildOverrides::default()
            },
        )
    }

    /// [`Self::new`] with the goal round driver enabled in the deployment.
    pub fn new_with_goal(turns: Vec<ScriptedTurn>) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                config: Some(GOAL_CONFIG.to_owned()),
                ..BuildOverrides::default()
            },
        )
    }

    /// The fixture with its session bound to `R/workspaces/article`.
    ///
    /// The registry creates the root at registration, so this also exercises
    /// the internal-workspace registration path before the turn starts.
    pub fn new_with_internal_workspace(turns: Vec<ScriptedTurn>) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                workspace: SessionWorkspace::Internal,
                ..BuildOverrides::default()
            },
        )
    }

    /// The fixture with an explicit sandbox configuration.
    ///
    /// [`files_only_sandbox`] makes every turn's probe report `FilesOnly`,
    /// which keeps the `Confirm` interpreter prompt that containment suppresses
    /// under `Enforced`.
    pub fn new_with_sandbox_config(
        turns: Vec<ScriptedTurn>,
        sandbox_config: SandboxConfig,
    ) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                sandbox: sandbox_config,
                ..BuildOverrides::default()
            },
        )
    }

    /// A fixture whose session sits in an unlisted directory.
    pub fn new_with_ephemeral_workspace(turns: Vec<ScriptedTurn>) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                workspace: SessionWorkspace::Ephemeral,
                ..BuildOverrides::default()
            },
        )
    }

    /// The fixture with a [`rsia_daemon::ChannelEventHub`] in the writer fan-out.
    ///
    /// The hub is announced to after the connection announcer, so a test can
    /// observe the same committed events the channel runtime reads while the
    /// existing constructors keep their behavior.
    pub fn new_with_channel_events(
        turns: Vec<ScriptedTurn>,
    ) -> (Self, Arc<rsia_daemon::ChannelEventHub>) {
        let hub = Arc::new(rsia_daemon::ChannelEventHub::new());
        let fixture = Self::build(turns, true, None, None, None, Some(hub.clone()));
        (fixture, hub)
    }

    /// A fixture whose published provider is an arbitrary instance.
    ///
    /// The scripted handle is absent, so a test asserts through the provider it
    /// passed in rather than through `Fixture::scripted`.
    pub fn new_with_any_provider(provider: Arc<dyn Provider>) -> Self {
        Self::build_with(
            None,
            true,
            None,
            None,
            None,
            BuildOverrides {
                provider: Some(provider),
                ..BuildOverrides::default()
            },
        )
    }

    /// A fixture whose deployment document is `config` and whose providers are
    /// the instances in `providers`, keyed by `provider_id` (spec 124).
    ///
    /// The document is written before reconciliation, so every provider it
    /// names is built from the matching instance. The caller keeps its own
    /// handles to the scripted providers, because the factory stores them as
    /// trait objects.
    pub fn new_routed(config: &str, providers: BTreeMap<String, Arc<dyn Provider>>) -> Self {
        Self::build_routed(config, providers, None)
    }

    /// [`Self::new_routed`] whose compaction service uses `policy`.
    ///
    /// The overflow acceptance tests need a real fold at the method layer, so
    /// they replace the production default policy the way
    /// `TurnFixture::with_compaction_policy` does for the single-provider suite.
    pub fn new_routed_with_compaction(
        config: &str,
        providers: BTreeMap<String, Arc<dyn Provider>>,
        policy: rsia_core::context::compaction::CompactionPolicy,
    ) -> Self {
        Self::build_routed(config, providers, Some(policy))
    }

    /// A fixture whose turn context reports workspace write authorization
    /// through a service over `clock`.
    ///
    /// The service is the same instance `runtime.write_authorizations` names,
    /// so a test grants or revokes through it and then reads the result from
    /// `security.status { session_id }`. Without this constructor the context
    /// has no service and the four posture fields stay absent.
    pub fn new_with_write_authorizations(
        turns: Vec<ScriptedTurn>,
        clock: Arc<dyn rsia_core::turn::Clock>,
    ) -> Self {
        Self::new_with_write_authorizations_and_sandbox(turns, SandboxConfig::default(), clock)
    }

    /// [`Self::new_with_write_authorizations`] with an explicit sandbox
    /// configuration, such as [`files_only_sandbox`].
    pub fn new_with_write_authorizations_and_sandbox(
        turns: Vec<ScriptedTurn>,
        sandbox_config: SandboxConfig,
        clock: Arc<dyn rsia_core::turn::Clock>,
    ) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                sandbox: sandbox_config,
                write_authorizations_clock: Some(clock),
                ..BuildOverrides::default()
            },
        )
    }

    /// Like [`Self::new_with_write_authorizations_and_sandbox`], but prepares
    /// the real OS sandbox launcher (Seatbelt / Bubblewrap) instead of the
    /// stub test builder so acceptance tests exercise real containment.
    pub fn new_with_write_authorizations_and_real_sandbox(
        turns: Vec<ScriptedTurn>,
        sandbox_config: SandboxConfig,
        clock: Arc<dyn rsia_core::turn::Clock>,
    ) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                sandbox: sandbox_config,
                write_authorizations_clock: Some(clock),
                real_sandbox: true,
                ..BuildOverrides::default()
            },
        )
    }

    /// [`Self::new_with_write_authorizations`] with a corrupt authorization
    /// document, so every check reports `unavailable`.
    pub fn new_with_unavailable_write_authorizations(
        turns: Vec<ScriptedTurn>,
        clock: Arc<dyn rsia_core::turn::Clock>,
    ) -> Self {
        Self::build_with(
            Some(turns),
            true,
            None,
            None,
            None,
            BuildOverrides {
                write_authorizations_clock: Some(clock),
                unavailable_write_authorizations: true,
                ..BuildOverrides::default()
            },
        )
    }

    /// The routed build both public constructors delegate to.
    fn build_routed(
        config: &str,
        providers: BTreeMap<String, Arc<dyn Provider>>,
        compaction: Option<rsia_core::context::compaction::CompactionPolicy>,
    ) -> Self {
        Self::build_with(
            None,
            true,
            None,
            None,
            None,
            BuildOverrides {
                config: Some(config.to_owned()),
                by_id: providers,
                compaction,
                ..BuildOverrides::default()
            },
        )
    }

    /// The [`Self::new_with_any_provider`] fixture with one extra announcer in
    /// the writer fan-out.
    pub fn new_with_any_provider_and_announcer(
        provider: Arc<dyn Provider>,
        announcer: Arc<dyn rsia_daemon::EventAnnouncer>,
    ) -> Self {
        Self::build_with(
            None,
            true,
            None,
            None,
            None,
            BuildOverrides {
                provider: Some(provider),
                extra_announcer: Some(announcer),
                ..BuildOverrides::default()
            },
        )
    }

    /// The [`Self::new_with_any_provider`] fixture with a `secret_ref` in its
    /// deployment document, so a turn resolves a credential before it runs.
    pub fn new_with_any_provider_and_secret(provider: Arc<dyn Provider>, secret_ref: &str) -> Self {
        Self::build_with(
            None,
            true,
            Some(secret_ref),
            None,
            None,
            BuildOverrides {
                provider: Some(provider),
                ..BuildOverrides::default()
            },
        )
    }

    pub fn new_with_provider(turns: Vec<ScriptedTurn>, register_provider: bool) -> Self {
        Self::build(turns, register_provider, None, None, None, None)
    }

    /// A fixture whose deployment document names `secret_ref` for its only
    /// provider, resolved from the in-memory store.
    pub fn new_with_secret_ref(turns: Vec<ScriptedTurn>, secret_ref: &str) -> Self {
        Self::build(turns, true, Some(secret_ref), None, None, None)
    }

    /// A fixture whose `turn.start` handler recomputes capabilities from a
    /// registry with no grant, while its context service keeps the full one.
    ///
    /// The two reads then disagree, which is the construction-time spec
    /// mismatch `build_turn_tooling` must refuse.
    pub fn new_with_narrowed_runtime_grant(turns: Vec<ScriptedTurn>) -> Self {
        Self::build(turns, true, None, Some(Vec::new()), None, None)
    }

    /// A fixture whose event log rejects one append shape, so the turn's
    /// storage-failure tails are reachable through the method layer.
    pub fn new_with_failing_store(turns: Vec<ScriptedTurn>, fail_on: FailOn) -> Self {
        Self::build(turns, true, None, None, Some(fail_on), None)
    }

    /// Store one value so a turn resolving `source` receives it.
    pub fn insert_secret(&self, source: SecretSource, value: &str) {
        // `put` only writes keychain entries; a test seeds whichever source the
        // deployment document names.
        self.secret_store.insert(source, value.to_owned());
    }

    fn build(
        turns: Vec<ScriptedTurn>,
        register_provider: bool,
        secret_ref: Option<&str>,
        runtime_grant: Option<Vec<rsia_extension::Capability>>,
        fail_on: Option<FailOn>,
        extra_announcer: Option<Arc<dyn rsia_daemon::EventAnnouncer>>,
    ) -> Self {
        Self::build_with(
            Some(turns),
            register_provider,
            secret_ref,
            runtime_grant,
            fail_on,
            BuildOverrides {
                extra_announcer,
                ..BuildOverrides::default()
            },
        )
    }

    fn build_with(
        turns: Option<Vec<ScriptedTurn>>,
        register_provider: bool,
        secret_ref: Option<&str>,
        runtime_grant: Option<Vec<rsia_extension::Capability>>,
        fail_on: Option<FailOn>,
        BuildOverrides {
            provider: provider_override,
            extra_announcer,
            sandbox: sandbox_config,
            workspace: selector,
            config: config_text,
            by_id,
            compaction: compaction_policy,
            write_authorizations_clock,
            unavailable_write_authorizations,
            real_sandbox,
        }: BuildOverrides,
    ) -> Self {
        let root = temp_root();
        let paths = paths(&root);
        std::fs::create_dir_all(&paths.root).expect("data root");
        let document = config_text.unwrap_or_else(|| config_with(secret_ref));
        std::fs::write(paths.root.join("config.toml"), document).expect("config.toml");

        let index = Arc::new(SqliteIndex::open(&paths.db).expect("index"));
        let registry = Arc::new(RegistryService::open(paths.clone()).expect("registry"));

        let agent = AgentId::parse("agent-a").unwrap();
        let mut config = agent_config(agent.clone(), "Scout");
        config.workspace_mode = WorkspaceMode::Follow;
        seed_agent(registry.as_ref(), agent.clone(), config).expect("agent");
        let project = tempfile::Builder::new()
            .prefix("rsia-start-project-")
            .tempdir_in("/tmp")
            .expect("project root");
        // The selector names the three session shapes, so the workspace id and
        // the cwd cannot contradict each other.
        let (workspace_id, cwd) = match selector {
            // An ephemeral fixture registers no workspace: the session's cwd is
            // the unlisted project directory, so identity resolution reports an
            // ephemeral workspace id. The registry requires a canonical cwd,
            // and `/tmp` is a symlink on macOS, so the project path is resolved
            // before it is stored.
            SessionWorkspace::Ephemeral => {
                let cwd = std::fs::canonicalize(project.path()).expect("canonical project root");
                (None, Some(cwd.to_string_lossy().into_owned()))
            }
            SessionWorkspace::Registered | SessionWorkspace::Internal => {
                let path = match selector {
                    SessionWorkspace::Internal => paths.workspaces.join("article"),
                    _ => project.path().to_path_buf(),
                };
                let workspace = registry
                    .register_workspace(RegisterWorkspace {
                        path,
                        to: None,
                        id: (selector == SessionWorkspace::Internal).then(|| "article".to_owned()),
                        name: None,
                        mode: Some(rsia_protocol::RootMode::Rw),
                        trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
                    })
                    .expect("workspace");
                (Some(workspace.id), None)
            }
        };
        let created = registry
            .create_session(CreateSession {
                agent_id: agent.clone(),
                workspace_id,
                cwd,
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
            .expect("session");
        let workspace = created.workspace_id.clone();

        let leases = Arc::new(rsia_daemon::WorkspaceLeases::new(
            Arc::clone(&index),
            Arc::new(SystemClock),
        ));
        let sandbox = if real_sandbox {
            Arc::new(SandboxService::new(
                sandbox_config.clone(),
                SandboxPaths {
                    data_root: paths.root.clone(),
                    socket: paths.socket.clone(),
                },
                detect_platform(&PlatformFacts::system()),
                Arc::new(rsia_core::sandbox::NoopAudit),
                rsia_core::sandbox::HostTools::default(),
            ))
        } else {
            Arc::new(SandboxService::for_test(
                sandbox_config.clone(),
                SandboxPaths {
                    data_root: paths.root.clone(),
                    socket: paths.socket.clone(),
                },
                detect_platform(&PlatformFacts::system()),
            ))
        };
        let store = Arc::new(
            JsonlEventStore::open(paths.sessions.clone())
                .with_index(Arc::clone(&index) as Arc<dyn rsia_storage::EventIndex>),
        );
        let log = Arc::new(DaemonLog::open(&paths.logs).expect("daemon log"));

        let scripted = Arc::new(ScriptedProvider::new(turns.unwrap_or_default()));
        let provider_builder = Arc::new(ProviderBuilder {
            transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
            diagnostics: Arc::new(NoDiagnostics),
            limits_observer: None,
        });
        // The published state owns the provider, so the scripted instance is
        // installed by reconciliation rather than by a side registry. The
        // fixture keeps a handle for request assertions.
        let scripted_handle = register_provider
            .then_some(provider_override.is_none() && by_id.is_empty())
            .and_then(|is_scripted| is_scripted.then(|| Arc::clone(&scripted)));
        let published: Option<Arc<dyn Provider>> = if register_provider {
            provider_override.or_else(|| by_id.is_empty().then_some(scripted as Arc<dyn Provider>))
        } else {
            None
        };
        let config_factory: Arc<dyn ProviderFactory> = Arc::new(ScriptedFactory {
            default_provider: published,
            by_id,
        });
        let config = Arc::new(ConfigService::open(ConfigServiceDeps {
            paths: paths.clone(),
            store: Arc::clone(&index) as Arc<dyn PublicationStore>,
            registry: Some(registry.clone() as Arc<dyn Registry>),
            builder: config_factory,
            clock: Arc::new(SystemClock),
            log: Arc::clone(&log),
            env: Arc::new(std::collections::BTreeMap::new()),
            writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
        }));
        config
            .reconcile_startup()
            .expect("the fixture configuration reconciles");

        let context_store = Arc::new(SqliteTurnContextStore::new(
            paths.clone(),
            Arc::clone(&index),
        ));
        let registry_port: Arc<dyn Registry> = registry.clone();
        let write_authorization_clock: Arc<dyn rsia_core::turn::Clock> = write_authorizations_clock
            .clone()
            .unwrap_or_else(|| Arc::new(SystemClock));
        if unavailable_write_authorizations {
            // The service reads the document once in `open`, so the corruption
            // must land first.
            let path = paths.workspace_write_authorizations();
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).expect("the state directory");
            }
            std::fs::write(&path, b"{ this is not json").expect("the corrupt document");
        }
        let write_authorizations = Arc::new(rsia_daemon::WriteAuthorizationService::open(
            &paths,
            Arc::clone(&registry) as Arc<dyn Registry>,
            write_authorization_clock,
        ));
        let mut context = rsia_daemon::TurnContextService::new(
            paths.clone(),
            Arc::clone(&index),
            Arc::clone(&registry_port),
            context_store as Arc<dyn TurnContextStore>,
        );
        if write_authorizations_clock.is_some() {
            context = context.with_write_authorizations(Arc::clone(&write_authorizations));
        }
        let context = Arc::new(context);
        let events: Arc<dyn EventStore> = match fail_on {
            Some(fail_on) => Arc::new(FailingStore::new(
                Arc::clone(&store) as Arc<dyn EventStore>,
                fail_on,
            )),
            None => Arc::clone(&store) as Arc<dyn EventStore>,
        };

        // One router and one connection registry serve the hub and the sender,
        // so a notice routed here leaves through the queue the fixture reads.
        let approval_router = Arc::new(ApprovalRouter::new());
        let connections = Arc::new(ConnectionSenders::new());
        let approval_sender = Arc::new(DaemonApprovalSender::new(
            Arc::clone(&connections),
            Arc::clone(&approval_router),
            DAEMON_PROTOCOL_VERSION,
            Arc::clone(&log),
        ));
        let approvals = Arc::new(
            ApprovalHub::new(
                Arc::clone(&approval_router),
                Arc::clone(&approval_sender) as Arc<dyn ApprovalSender>,
            )
            .with_registry(Arc::clone(&registry) as Arc<dyn Registry>),
        );
        let clock: Arc<dyn rsia_core::turn::Clock> = Arc::new(SystemClock);
        let attachment_hub = Arc::new(AttachmentHub::new(
            DAEMON_PROTOCOL_VERSION,
            Arc::clone(&clock),
            Arc::clone(&log),
        ));
        let connection_announcer: Arc<dyn rsia_daemon::EventAnnouncer> = Arc::new(
            rsia_daemon::ConnectionAnnouncer::new(Arc::clone(&attachment_hub)),
        );
        let announcer: Arc<dyn rsia_daemon::EventAnnouncer> = match extra_announcer {
            Some(extra) => Arc::new(rsia_daemon::announce::FanoutAnnouncer::new(vec![
                connection_announcer,
                extra,
            ])),
            None => connection_announcer,
        };
        let writer = Arc::new(SessionEventWriter::with_announcer(
            Arc::clone(&events),
            Arc::clone(&clock),
            Some(announcer),
        ));
        attachment_hub.install_writer(Arc::clone(&writer));
        connections.install_attachments(Arc::clone(&attachment_hub));
        let secret_store = Arc::new(InMemorySecretStore::new());
        let secrets: Arc<dyn SecretStore> = Arc::clone(&secret_store) as Arc<dyn SecretStore>;
        let permissions = Arc::new(rsia_daemon::PermissionService::new_with_home(
            paths.root.clone(),
            paths.workspaces.clone(),
            Arc::clone(&config),
            paths.root.join("home"),
        ));
        permissions.attach_connections(Arc::clone(&connections));
        // The handler recomputes capabilities from this registry while the
        // context service keeps `registry_port`; a narrower grant here is what
        // makes a construction-time mismatch reachable in a test.
        let runtime_registry: Arc<dyn Registry> = match runtime_grant {
            Some(grant) => Arc::new(
                RegistryService::open_with_grant(
                    paths.clone(),
                    Arc::new(rsia_storage::registry::SystemClock),
                    grant,
                )
                .expect("the narrowed registry opens"),
            ),
            None => registry_port,
        };
        let sandbox_proxy = Arc::new(rsia_daemon::sandbox_proxy::SandboxProxyRegistry::new(
            Arc::new(rsia_core::sandbox::NoopAudit),
        ));
        let session_models = Arc::new(rsia_daemon::session_model::SessionModelOverrides::new(
            Arc::clone(&events),
        ));
        let session_efforts = Arc::new(rsia_daemon::session_effort::SessionEffortOverrides::new(
            Arc::clone(&events),
        ));
        let attachments: Arc<dyn rsia_daemon::attachment::AttachmentService> = Arc::new(
            rsia_daemon::attachment::BlobAttachmentService::new(paths.clone()),
        );
        let blob_reader = Arc::new(rsia_daemon::attachment::AttachmentBlobReader::new(
            Arc::clone(&attachments),
        ));
        let host_processes =
            Arc::new(rsia_core::process::identity::IdentityRegistry::for_data_root(&paths.root));
        let runtime = Arc::new(TurnRuntime {
            context,
            events,
            session_models,
            session_efforts,
            writer: Arc::clone(&writer),
            todo: Arc::new(rsia_daemon::TodoWriteStore::new(
                Arc::clone(&store) as Arc<dyn EventStore>,
                Arc::clone(&writer),
            )),
            goal: Arc::new(rsia_daemon::GoalStore::new(
                Arc::clone(&store) as Arc<dyn EventStore>,
                Arc::clone(&writer),
                Arc::clone(&clock),
                Some(Arc::clone(&config)),
            )),
            registry: runtime_registry,
            index: Arc::clone(&index),
            meter: Arc::new(TurnMeter::new()),
            route_cooldowns: Arc::new(rsia_daemon::turn::RouteCooldowns::new()),
            session_meter: Arc::new(rsia_daemon::turn::SessionMeterService::new(
                Arc::clone(&index),
                Arc::clone(&clock),
                Arc::clone(&log),
            )),
            session_warnings: Arc::new(rsia_daemon::turn::SessionWarningTracker::new()),
            idempotency: Arc::new(SqliteIdempotencyStore::new(Arc::clone(&index))),
            config: Arc::clone(&config),
            write_authorizations,
            clock,
            ids: Arc::new(UlidIdSource),
            log: Arc::clone(&log),
            secrets: Arc::clone(&secrets),
            oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
            active: Arc::new(rsia_daemon::turn::ActiveTurnRegistry::new()),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            approvals: Arc::clone(&approvals),
            permissions,
            connections: Arc::clone(&connections),
            attachment_hub: Arc::clone(&attachment_hub),
            compaction: Arc::new(CompactionService::new(
                compaction_policy.unwrap_or_default(),
                Arc::new(NoopInvalidator),
            )),
            sandbox: Arc::clone(&sandbox),
            host_processes,
            sandbox_proxy: Arc::clone(&sandbox_proxy),
            leases: Arc::clone(&leases),
            write_locks: Arc::new(rsia_core::tools::fs::WriteLocks::new()),
            subagent: std::sync::OnceLock::new(),
            mcp: rsia_daemon::McpHost::inactive(Arc::clone(&log)),
            approval_denied: std::sync::OnceLock::new(),
            cron: std::sync::OnceLock::new(),
            attachments,
            blob_reader,
            inputs: Arc::new(rsia_daemon::SessionInputQueue::new()),
            client_env: Arc::new(rsia_daemon::client_env::ClientEnvStore::new()),
            queued_input: std::sync::OnceLock::new(),
        });
        let (outbound, inbound) = NotificationQueue::channel();
        // Every fixture connection uses id 1, so registering here is what lets
        // a routed notice reach `inbound`.
        connections.register(1, outbound.clone());

        Self {
            _root: root,
            _project: project,
            paths,
            index,
            registry,
            store,
            writer,
            session: created.session_id,
            agent: agent.clone(),
            workspace,
            leases,
            sandbox,
            sandbox_config,
            sandbox_proxy,
            runtime,
            approvals,
            approval_sender,
            connections,
            attachment_hub,
            subscribed: Mutex::new(BTreeSet::new()),
            config,
            provider_builder,
            secrets,
            secret_store,
            outbound,
            inbound,
            scripted: scripted_handle,
        }
    }

    pub fn handler(&self) -> TurnStartHandler {
        TurnStartHandler::new(Arc::clone(&self.runtime))
    }

    /// Start one turn with `text`, wait for `turn.finished`, and return its id.
    ///
    /// The receipt names the turn; the notification proves the loop closed it,
    /// so a caller reads the log from a settled state rather than racing the
    /// spawned turn task.
    pub async fn run_turn(&mut self, text: &str) -> TurnId {
        let handler = self.handler();
        let (params, _) = user_message(text);
        let receipt = handler
            .handle(params, &RequestMeta::default(), &self.conn())
            .await
            .expect("turn.start is served");
        let turn_id = receipt_turn_id(&receipt);
        let finished = self.notification("turn.finished").await;
        assert_eq!(
            finished.params["payload"]["turn_id"],
            json!(turn_id),
            "turn.finished names the turn that started"
        );
        turn_id
    }

    /// The `route.decision` payload for `turn_id`, waiting until it is written.
    ///
    /// The handler appends the decision after `run_turn` returns, so a caller
    /// that only waited for `turn.finished` may read one loop iteration early.
    /// The wait is on the observable, bounded by the fixture's 10s deadline.
    pub async fn route_decision(&self, turn_id: TurnId) -> RouteDecisionPayload {
        timeout(Duration::from_secs(10), async {
            loop {
                let found = self
                    .events()
                    .into_iter()
                    .find_map(|event| match event.event {
                        SessionEvent::Custom { kind, payload, .. }
                            if kind == ROUTE_DECISION_KIND =>
                        {
                            let decision: RouteDecisionPayload =
                                serde_json::from_value(payload).expect("a route.decision payload");
                            (decision.turn_id == turn_id).then_some(decision)
                        }
                        _ => None,
                    });
                if let Some(decision) = found {
                    return decision;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no route.decision for {turn_id} within 10s"))
    }

    /// The newest persisted turn context of the fixture session.
    pub fn latest_turn_context(&self) -> Arc<rsia_core::context::turn_context::TurnContext> {
        let store = SqliteTurnContextStore::new(self.paths.clone(), Arc::clone(&self.index));
        store
            .latest_context(self.session)
            .expect("the context row reads")
            .expect("the session has a context row")
    }

    /// The memory file the fixture workspace writes, from the same layout the
    /// store uses.
    pub fn memory_path(&self) -> std::path::PathBuf {
        self.paths.workspace_memory(self.workspace.clone())
    }

    /// A turn-context service that reads the fixture's published configuration
    /// pair. The runtime's own service stays on the disk path so the isolated
    /// method tests keep their current behavior.
    pub fn turn_context_with_config(&self) -> rsia_daemon::TurnContextService {
        let store = Arc::new(SqliteTurnContextStore::new(
            self.paths.clone(),
            Arc::clone(&self.index),
        ));
        let registry: Arc<dyn Registry> = self.registry.clone();
        rsia_daemon::TurnContextService::new(
            self.paths.clone(),
            Arc::clone(&self.index),
            registry,
            store as Arc<dyn TurnContextStore>,
        )
        .with_config_service(Arc::clone(&self.config))
        .with_session_models(Arc::clone(&self.runtime.session_models))
        .with_session_efforts(Arc::clone(&self.runtime.session_efforts))
    }

    pub fn cancel_handler(&self) -> TurnCancelHandler {
        TurnCancelHandler::new(Arc::clone(&self.runtime))
    }

    pub fn session_cancel_handler(&self) -> SessionCancelHandler {
        SessionCancelHandler::new(Arc::clone(&self.runtime), Arc::clone(&self.leases))
    }

    pub fn session_goal_get_handler(&self) -> rsia_daemon::goal::SessionGoalGetHandler {
        rsia_daemon::goal::SessionGoalGetHandler::new(Arc::clone(&self.runtime))
    }

    pub fn session_goal_clear_handler(&self) -> rsia_daemon::goal::SessionGoalClearHandler {
        rsia_daemon::goal::SessionGoalClearHandler::new(Arc::clone(&self.runtime))
    }

    pub fn approval_hub(&self) -> Arc<ApprovalHub> {
        Arc::clone(&self.approvals)
    }

    /// The fixture's attachment hub.
    pub fn attachment_hub(&self) -> Arc<AttachmentHub> {
        Arc::clone(&self.attachment_hub)
    }

    pub fn client_capabilities_handler(&self) -> ClientCapabilitiesHandler {
        ClientCapabilitiesHandler::new(
            Some(Arc::clone(&self.approvals)),
            Arc::clone(&self.runtime.log),
        )
    }

    pub fn approval_respond_handler(&self) -> ApprovalRespondHandler {
        ApprovalRespondHandler::new(Arc::clone(&self.runtime))
    }

    /// A connection already subscribed to the fixture session's hub slot.
    ///
    /// Do not call `session.attach` on this context: attach creates another
    /// hub slot for the same queue. Attach tests use [`Self::bare_conn`] or
    /// [`Self::attach_client`].
    pub fn conn(&self) -> ConnectionContext {
        self.conn_for(self.session)
    }

    pub fn conn_for(&self, session: SessionId) -> ConnectionContext {
        let conn = ConnectionContext::new(1, self.outbound.clone());
        conn.attach_session(session).expect("attach the session");
        self.subscribe_conn(&conn, session);
        conn
    }

    /// A connection bound to the fixture session with an explicit id and
    /// queue, so a test can hold two approvers apart.
    ///
    /// The caller registers `id` in [`Self::connections`] first; only then can
    /// a notice routed to that id reach `outbound`.
    ///
    /// `(id, session)` must not already have been subscribed with a different
    /// queue: the hub keeps the first subscription, so the returned context
    /// would not be the one receiving frames.
    ///
    /// Like [`Self::conn`], this context already has a hub slot; attach tests
    /// use [`Self::attach_client`] instead.
    pub fn conn_with(&self, id: u64, outbound: NotificationQueue) -> ConnectionContext {
        let conn = ConnectionContext::new(id, outbound);
        conn.attach_session(self.session)
            .expect("attach the session");
        self.subscribe_conn(&conn, self.session);
        conn
    }

    /// Subscribe one connection to the hub for `session`, once.
    ///
    /// The fixture's `conn()` helpers are called repeatedly, so the reserved
    /// slot and the hub attachment must be deduped per `(connection, session)`
    /// or every call would consume another of the connection's eight slots.
    pub(crate) fn subscribe_conn(&self, conn: &ConnectionContext, session: SessionId) {
        let mut subscribed = self
            .subscribed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !subscribed.insert((conn.id, session)) {
            return;
        }
        let id = AttachmentId::new();
        conn.reserve_attachment(id)
            .expect("the fixture connection has a free attachment slot");
        let attachment = self.attachment_hub.attach_with_id(
            id,
            session,
            conn.id,
            ClientId::new(),
            1,
            conn.outbound_sender(),
            conn.frame_writer(),
        );
        self.attachment_hub.finish_replay(attachment.id, 0);
    }

    /// A connection with no session binding and no attachments.
    pub fn bare_conn(&self) -> ConnectionContext {
        ConnectionContext::new(1, self.outbound.clone())
    }

    /// A registered, un-attached connection and the queue it receives on.
    ///
    /// The context has no hub slot and no session binding, so the caller can
    /// run `session.attach` (or a stand-in) on it. The id is registered in
    /// [`Self::connections`] so control-path sends reach the same queue.
    pub fn attach_client(&self, id: u64) -> (ConnectionContext, mpsc::Receiver<Notification>) {
        let (outbound, inbound) = NotificationQueue::channel();
        self.connections.register(id, outbound.clone());
        (ConnectionContext::new(id, outbound), inbound)
    }

    /// A connection with no session binding. Registration tests start here so
    /// they can exercise the real `client.capabilities` -> `session.attach` order.
    pub fn conn_unattached(&self) -> ConnectionContext {
        ConnectionContext::new(1, self.outbound.clone())
    }

    /// The path of `name` inside the fixture workspace's only root, created.
    pub fn write_target(&self, name: &str) -> std::path::PathBuf {
        let workspace = self
            .registry
            .get_workspace(self.workspace.clone())
            .expect("the fixture workspace resolves");
        let root = &workspace.roots[0].path;
        std::fs::create_dir_all(root).expect("the workspace root is creatable");
        root.join(name)
    }

    /// Call `session.attach` for the fixture session on `conn`.
    pub async fn attach_session(
        &self,
        conn: &ConnectionContext,
        from_seq: u64,
    ) -> Result<AttachmentHandle, ErrorObject> {
        self.attach_session_to(self.session, conn, from_seq).await
    }

    /// Call `session.attach` for `session` on `conn`.
    pub async fn attach_session_to(
        &self,
        session: SessionId,
        conn: &ConnectionContext,
        from_seq: u64,
    ) -> Result<AttachmentHandle, ErrorObject> {
        let handler = SessionAttachHandler::new(
            Some(Arc::clone(&self.registry) as Arc<dyn Registry>),
            Some(Arc::clone(&self.runtime)),
        );
        let value = handler
            .handle(
                json!({"session_id": session, "from_seq": from_seq}),
                &RequestMeta::default(),
                conn,
            )
            .await?;
        let handle: AttachmentHandle = serde_json::from_value(value).map_err(|_| {
            ErrorObject::from_code(rsia_protocol::ErrorCode::InternalError, "decode")
        })?;
        Ok(handle)
    }

    /// Append one event with an explicit sequence to `session`'s log.
    pub fn append_event(&self, session: SessionId, seq: u64, event: SessionEvent) -> Event {
        let event = Event::new(
            rsia_protocol::EventId::new(),
            session,
            seq,
            event,
            None,
            None,
            rsia_protocol::Timestamp::from_millis(1_793_232_000_000 + i64::try_from(seq).unwrap()),
        )
        .expect("valid fixture event");
        self.store
            .append(event.clone())
            .expect("append fixture event");
        event
    }

    /// Append one event through the writer, so the announcer and hub see it.
    ///
    /// This is the only append helper for live publication: `append_event`
    /// writes the store directly and never reaches the hub.
    pub fn emit(&self, event: SessionEvent) -> AppendedEvent {
        self.writer
            .append(self.session, None, event)
            .expect("append an emitted event")
    }

    /// A second session on the same agent and workspace.
    pub fn add_session(&self) -> SessionId {
        let binding = self
            .registry
            .session_binding(self.session)
            .expect("the fixture session binding");
        self.registry
            .create_session(CreateSession {
                agent_id: binding.agent_id,
                workspace_id: Some(binding.workspace_id),
                cwd: self
                    .registry
                    .session_cwd(self.session)
                    .expect("session cwd"),
                workspace_generation: Some(binding.workspace_generation),
                client_id: ClientId::new(),
                preset_id: None,
                preset_generation: None,
                idempotency_key: None,
                parent_session_id: None,
                delegation_depth: 0,
                origin: "registry".into(),

                security_profile: None,
            })
            .expect("second session")
            .session_id
    }

    /// The process state `Router::from_catalog` reads, with or without the
    /// turn runtime.
    pub fn shared(&self, with_turn: bool) -> Arc<DaemonShared> {
        self.shared_with(with_turn, true)
    }

    /// Set the fixture workspace's persisted trust.
    pub fn set_workspace_trust(&self, trust: rsia_protocol::WorkspaceTrust) {
        self.registry
            .update_workspace(UpdateWorkspace {
                id: self.workspace.clone(),
                expected_generation: None,
                name: None,
                roots: None,
                default_agent_id: None,
                trust: Some(trust),
            })
            .expect("workspace trust");
    }

    /// The same process state with no registry, for the `NotImplemented` paths.
    pub fn shared_without_registry(&self, with_turn: bool) -> Arc<DaemonShared> {
        self.shared_with(with_turn, false)
    }

    fn shared_with(&self, with_turn: bool, with_registry: bool) -> Arc<DaemonShared> {
        let (shutdown, _receiver) = watch::channel(false);
        Arc::new(DaemonShared {
            paths: self.paths.clone(),
            started_at: Instant::now(),
            protocol_version: DAEMON_PROTOCOL_VERSION,
            index: Arc::clone(&self.index),
            registry: with_registry.then(|| Arc::clone(&self.registry) as Arc<dyn Registry>),
            shutdown,
            log: Arc::clone(&self.runtime.log),
            config: Arc::clone(&self.config),
            provider_builder: Arc::clone(&self.provider_builder),
            provider_test_cache: Arc::new(TestCache::new()),
            workspace_leases: Arc::clone(&self.leases),
            write_authorizations: Some(Arc::clone(&self.runtime.write_authorizations)),
            turn: with_turn.then(|| Arc::clone(&self.runtime)),
            estop: Arc::new(rsia_daemon::estop::EstopService::new(
                Arc::clone(&self.index),
                Arc::new(SystemClock),
            )),
            sandbox: Arc::clone(&self.sandbox),
            host_probe: "unavailable: test".to_owned(),
            sandbox_proxy: Arc::clone(&self.sandbox_proxy),
            secrets: Arc::clone(&self.secrets),
            oauth: Arc::new(rsia_provider::oauth::OAuthTokenManager::disabled()),
            connections: Arc::clone(&self.connections),
            attachment_hub: Arc::clone(&self.attachment_hub),
            mcp: Arc::clone(&self.runtime.mcp),
            channel: None,
            cron: None,
        })
    }

    /// The structured records with `category`, read after flushing the log.
    ///
    /// The writer thread is asynchronous, so a caller that just produced a
    /// record flushes before reading.
    pub fn audit_records(&self, category: &str) -> Vec<Value> {
        self.runtime.log.flush();
        let mut found = Vec::new();
        let Ok(entries) = std::fs::read_dir(self.runtime.log.records_dir()) else {
            return found;
        };
        for entry in entries.flatten() {
            let Ok(text) = std::fs::read_to_string(entry.path()) else {
                continue;
            };
            for line in text.lines() {
                let Ok(value) = serde_json::from_str::<Value>(line) else {
                    continue;
                };
                if value["category"] == json!(category) {
                    found.push(value);
                }
            }
        }
        found
    }

    /// The number of `workspace_leases` rows the fixture index holds.
    pub fn lease_rows(&self) -> i64 {
        self.index.with_connection(|conn| {
            conn.query_row("SELECT count(*) FROM workspace_leases", [], |row| {
                row.get(0)
            })
            .expect("count workspace_leases")
        })
    }

    /// Rewrite the `workspace-write` permission preset's sandbox value.
    ///
    /// The turn context and the user shell both read this row, so a test can
    /// drive either sandbox mode without a new configuration key.
    pub fn set_preset_sandbox(&self, sandbox: &str) {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE permission_presets SET sandbox = ?1 WHERE name = 'workspace-write'",
                    [sandbox],
                )
            })
            .expect("the preset row is updatable");
    }

    pub fn events(&self) -> Vec<Event> {
        let mut events = Vec::new();
        let mut from = 0;
        loop {
            let page = self
                .store
                .read_from(self.session, from, 4096)
                .expect("read the session log");
            if page.is_empty() {
                return events;
            }
            from = page
                .last()
                .map_or(from, |event| event.seq.saturating_add(1));
            events.extend(page);
        }
    }

    pub fn turn_starts(&self) -> usize {
        self.turn_events()
            .iter()
            .filter(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
            .count()
    }

    /// Every event after the session's `Header`.
    pub fn turn_events(&self) -> Vec<Event> {
        self.events()
            .into_iter()
            .filter(|event| !matches!(event.event, SessionEvent::Header(_)))
            .collect()
    }

    /// Wait for the next notification with `method`, failing after 10s.
    pub async fn notification(&mut self, method: &str) -> Notification {
        let deadline = Duration::from_secs(10);
        timeout(deadline, async {
            loop {
                let notice = self
                    .inbound
                    .recv()
                    .await
                    .unwrap_or_else(|| panic!("the connection closed before {method}"));
                if notice.method == method {
                    return notice;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no {method} notification within 10s"))
    }

    /// Add one `budget` entry to the Agent's `[agents.<id>]` table.
    ///
    /// `term` keeps the fixture's `key: value` spelling such as
    /// `tool_calls: 1` or `tokens_out: 120`; the helper rewrites it as a TOML
    /// inline table. The next `turn.start` reads the rewritten `config.toml`.
    pub fn set_agent_budget(&self, term: &str) {
        let entries = term
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                let (key, value) = line.split_once(':').expect("a key: value term");
                format!("{} = {}", key.trim(), value.trim())
            })
            .collect::<Vec<_>>()
            .join(", ");
        self.rewrite_agent_entry(&format!("budget = {{ {entries} }}\n"));
    }

    /// Set the Agent's tool-round limit in its `[agents.<id>]` table.
    ///
    /// The next `turn.start` reads the rewritten `config.toml`, so the fixture
    /// exercises a turn limit without a new publication.
    pub fn set_agent_max_tool_rounds(&self, value: u32) {
        self.rewrite_agent_entry(&format!("max_tool_rounds = {value}\n"));
    }

    /// Set the Agent's default and ceiling security profiles.
    ///
    /// The rewritten `config.toml` only affects a turn after the config
    /// snapshot is reconciled, so this refreshes it before returning.
    pub fn set_agent_security_profile(&self, profile: &str, max: &str) {
        self.rewrite_agent_entry(&format!(
            "security_profile = {profile:?}\nmax_security_profile = {max:?}\n"
        ));
        self.config
            .reconcile_startup()
            .expect("reconcile the rewritten agent");
    }

    /// Set the session row's requested security profile.
    pub fn set_session_security_profile(&self, profile: &str) {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE sessions SET security_profile = ?1 WHERE id = ?2",
                    rusqlite::params![profile, self.session.to_string()],
                )
            })
            .expect("the session row is updatable");
    }

    /// Set the Agent's Session-level token limits.
    pub fn set_agent_session_budget(&self, tokens_in: u64, tokens_out: u64) {
        self.rewrite_agent_entry(&format!(
            "session_budget = {{ tokens_in = {tokens_in}, tokens_out = {tokens_out} }}\n"
        ));
    }

    /// Set the Agent's Session-level tool call limit.
    pub fn set_agent_session_tool_calls(&self, limit: u32) {
        self.rewrite_agent_entry(&format!("session_budget = {{ tool_calls = {limit} }}\n"));
    }

    /// Add one line to the Agent's `[agents.<id>]` table in `config.toml`.
    fn rewrite_agent_entry(&self, insertion: &str) {
        let file = self.paths.root.join("config.toml");
        let text = std::fs::read_to_string(&file).expect("config.toml");
        let header = format!("[agents.{}]\n", self.agent);
        let replaced = text.replacen(&header, &format!("{header}{insertion}"), 1);
        assert_ne!(replaced, text, "config.toml carries the agent table");
        std::fs::write(&file, replaced).expect("rewrite config.toml");
    }

    /// Set the approval policy of the `workspace-write` preset row.
    ///
    /// The seeds are `workspace_write`/`ask`; a test that only cares about the
    /// write gate sets `never`, which still prompts for a `force_write` because
    /// the hook's `Required` need outranks the policy.
    pub fn set_preset_approval(&self, approval: &str) {
        self.index
            .with_connection(|conn| {
                conn.execute(
                    "UPDATE permission_presets SET approval = ?1 WHERE name = 'workspace-write'",
                    [approval],
                )
            })
            .expect("the preset row is updatable");
    }
}

/// A ready-to-register approval request for `(session, agent)`, mirroring the
/// core test helper the daemon tests cannot import.
pub fn pending_request(session: SessionId, agent: AgentId) -> ApprovalRequest {
    ApprovalRequest {
        approval_id: rsia_protocol::ApprovalId::new(),
        history: ApprovalHistoryFacts::new(session),
        session_id: session,
        root_session: session,
        agent_id: agent,
        turn_id: TurnId::new(),
        kind: rsia_protocol::ApprovalKind::Tool,
        tool_id: Some(ToolId::new("fs.write").unwrap()),
        tool_call_id: Some(ToolCallId::new()),
        summary: "write /work/a.txt".to_string(),
        approval_timeout_ms: 60_000,
        turn_deadline: None,
        notice: ApprovalNotice {
            session_id: session,
            seq: 1,
            created_at: rsia_protocol::Timestamp::from_millis(1),
        },
        route: rsia_core::tools::policy::ApprovalRoute::Connection,
        meta: rsia_core::tools::policy::ApprovalRequestMeta::default(),
        display: None,
        cwd: std::path::PathBuf::from("/ws"),
        execution: None,
    }
}

pub fn user_message(text: &str) -> (Value, MessageId) {
    let id = MessageId::new();
    let params = json!({
        "request_id": "req-1",
        "message": {
            "id": id.to_string(),
            "role": "user",
            "content": [{"type": "text", "text": text}],
            "source": {"producer": "client"},
            "is_error": false,
            "created_at": 1793232000000i64
        },
        "attachments": []
    });
    (params, id)
}

pub fn receipt_turn_id(value: &Value) -> TurnId {
    serde_json::from_value(value["turn_id"].clone()).expect("a turn id in the receipt")
}

pub fn receipt_disposition(value: &Value) -> Disposition {
    serde_json::from_value(value["disposition"].clone()).expect("a disposition in the receipt")
}
