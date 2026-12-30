//! Turn start: the single-open-turn gate and the frozen context build
//! (spec 37 §3, §4).
//!
//! [`TurnContextService::start`] owns the whole turn-start sequence: acquire
//! the per-session gate, read the session binding and workspace generation,
//! resolve configuration and the selected provider/model, freeze the
//! instruction, skill, and runtime snapshots, build the immutable context,
//! compare it against the previous turn for staleness, and persist it before
//! returning. Nothing here writes an event: `turn.start` belongs to the
//! method layer, and a row whose event never lands is swept by
//! [`TurnContextStore::mark_orphans`] at startup.
//!
//! The gate is the runtime half of rule 17. A second `start` for a session
//! that already holds a [`TurnLease`] returns [`TurnContextError::Conflict`]
//! without writing a second row, and the lease releases the session when the
//! caller drops the returned [`TurnStart`].

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::{Arc, Mutex};

use rsia_core::config::channel::MAX_APPROVAL_TIMEOUT_SECS;
use rsia_core::config::{
    CapabilitySnapshot, ConfigError, ConfigRequest, ConfigStore, EffectiveCapabilities,
    LoadOutcome, ModelSpec, PromptUpdate, ProviderConfig, ResolvedConfig, SecurityProfile,
    channel::DEFAULT_APPROVAL_TIMEOUT_SECS, effective_reasoning, plan_route,
    resolve_effective_capabilities,
};
use rsia_core::context::model_limits::{
    CatalogStatus, LimitsInput, ModelCalibration, ModelCalibrationCell, ModelLimits, ModelRoute,
    classify_endpoint, normalize_base_url, resolve_model_limits,
};
use rsia_core::context::prefix::PrefixTracker;
use rsia_core::context::turn_context::{
    RuntimeFacts, StaleField, TurnBuild, TurnContextError as CoreTurnContextError,
    TurnContextFacts, TurnContextInput, TurnContextStore, TurnContextStoreError,
    build_turn_context, provider_config_digest, stale_fields,
};
use rsia_core::context::{InstructionBinding, WorkspaceInstructionBinding, scan_instructions};
use rsia_core::sandbox::SandboxService;
use rsia_core::tools::policy::{DEFAULT_APPROVAL_TIMEOUT_MS, GroupScopeError, GroupToolScope};
use rsia_core::tools::{
    BuiltinToolProvider, ToolRegistry, ToolView, builtin_tool_specs, tool_token_budget,
};
use rsia_core::{
    StorageError,
    domain::{SessionBinding, WorkspaceRoot},
};
use rsia_extension::{BacklogEntry, CredentialHandle, GroupPathDisplay, ToolId, ToolSpec};
use rsia_protocol::{
    AgentId, ApprovalPolicy, BlobRef, Budget, ErrorCode, ErrorObject, PeerId, PresetRef,
    PromptMode, PromptRole, RootMode, RoutePlan, SandboxMode, SessionId, SessionPostureView,
    Timestamp, TurnContextId, TurnId, WorkspaceTrust,
};
use rsia_provider::config::resolve_credential;
use rsia_provider::oauth::OAuthTokenManager;
use rsia_provider::secret::{SecretScrubber, SecretStore};
use rsia_runtime::{DEFAULT_MAX_TOOL_ROUNDS, DEFAULT_TURN_WALL_TIME_MS, MAX_TOOL_ROUNDS_CEILING};
use rsia_storage::registry::{Registry, RegistryError, minimal_preset_id, path_within};
use rsia_storage::{DataPaths, SqliteIndex};
use thiserror::Error;

use crate::channel::scope::GroupScopeResolver;
use crate::log::DaemonLog;
use crate::mcp::{McpHost, McpToolProvider};
use crate::memory::MemoryStore;
use crate::model_limits::{ModelLimitsResolution, ModelLimitsService};
use crate::publication::ConfigService;
use crate::skill_cache::{KnownWorkspace, SkillCache};
use crate::sync::lock;
use crate::turn::GroupAuditFacts;

/// Why a turn could not start.
#[derive(Debug, Error)]
pub enum TurnContextError {
    /// The session already holds an open turn.
    #[error("session {session} already has an open turn")]
    Conflict {
        /// The session that is already busy.
        session: SessionId,
    },
    /// A required registry or storage value is missing.
    #[error("{what} not found")]
    NotFound {
        /// What is missing, for example `workspace_root`.
        what: &'static str,
    },
    /// The resolved configuration is invalid.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// The registry failed.
    #[error(transparent)]
    Registry(#[from] RegistryError),
    /// The index or another storage call failed.
    #[error(transparent)]
    Storage(#[from] StorageError),
    /// The turn context store failed to write or read a row, payload, or blob.
    #[error(transparent)]
    Store(#[from] TurnContextStoreError),
    /// The pure build pipeline rejected the frozen inputs.
    #[error(transparent)]
    Core(#[from] CoreTurnContextError),
    /// A frozen payload references a blob that does not exist.
    #[error("blob {} is missing", blob.as_str())]
    BlobMissing {
        /// The missing reference.
        blob: BlobRef,
    },
    /// The session's cwd is not inside any root of its pinned generation.
    #[error("cwd {path} is outside the workspace")]
    CwdOutsideWorkspace {
        /// The cwd recorded in the session header.
        path: String,
    },
    /// The session's cwd no longer exists on disk.
    #[error("cwd {path} is missing")]
    SessionCwdMissing {
        /// The cwd recorded in the session header.
        path: String,
    },
    /// The narrowed group scope is not a subset of the preset it came from.
    #[error("group tool scope is outside the preset: {0}")]
    GroupScope(#[from] GroupScopeError),
}

impl TurnContextError {
    /// Project the failure onto the frozen wire error catalog.
    ///
    /// The method layer that lands `turn.start` calls this; keeping the
    /// mapping here means the service and the wire cannot disagree about what
    /// a failed start looks like.
    #[must_use]
    pub fn to_error_object(&self) -> ErrorObject {
        match self {
            Self::Conflict { session } => {
                ErrorObject::from_code(ErrorCode::Conflict_, "session already has an open turn")
                    .with_details(serde_json::json!({ "session_id": session.to_string() }))
            }
            Self::NotFound { what } => {
                ErrorObject::from_code(ErrorCode::NotFound_, format!("{what} not found"))
            }
            Self::Config(error) => {
                ErrorObject::from_code(ErrorCode::ConfigInvalid, error.message.clone())
            }
            Self::CwdOutsideWorkspace { .. } => {
                ErrorObject::from_code(ErrorCode::Validation_, self.to_string()).with_details(
                    serde_json::json!({ "reason": "cwd_outside_workspace", "field": "cwd" }),
                )
            }
            Self::SessionCwdMissing { path } => {
                ErrorObject::from_code(ErrorCode::NotFound_, self.to_string()).with_details(
                    serde_json::json!({ "reason": "session_cwd_missing", "path": path }),
                )
            }
            Self::GroupScope(_) => ErrorObject::from_code(
                ErrorCode::InternalError,
                ErrorCode::InternalError.default_message(),
            ),
            Self::Registry(RegistryError::NotFound {
                what: "workspace_generation",
                ..
            }) => ErrorObject::from_code(ErrorCode::NotFound_, "workspace generation not found")
                .with_details(serde_json::json!({ "reason": "workspace_definition_missing" })),
            Self::Registry(RegistryError::NotFound { what, id }) => {
                ErrorObject::from_code(ErrorCode::NotFound_, format!("{what} {id} not found"))
            }
            Self::Registry(RegistryError::Conflict { reason, .. }) => {
                ErrorObject::from_code(ErrorCode::Conflict_, reason.to_string())
            }
            Self::Registry(RegistryError::VersionConflict { .. }) => {
                ErrorObject::from_code(ErrorCode::VersionConflict, self.to_string())
            }
            Self::Store(TurnContextStoreError::NotFound { .. })
            | Self::Store(TurnContextStoreError::BlobMismatch { .. })
            | Self::BlobMissing { .. } => {
                ErrorObject::from_code(ErrorCode::NotFound_, self.to_string())
            }
            Self::Core(CoreTurnContextError::ContextBudget(_)) => {
                ErrorObject::from_code(ErrorCode::BudgetExceeded, self.to_string())
            }
            Self::Core(CoreTurnContextError::PromptUpdateUnsupported) => {
                ErrorObject::from_code(ErrorCode::ConfigInvalid, self.to_string())
            }
            // A named provider absent from `[[providers]]`, or a model the
            // provider does not list, is an operator configuration mistake in
            // the deployment `[model]` (or the agent's pinned policy), not an
            // internal failure, so it reports as `config_invalid`.
            Self::Core(
                error @ (CoreTurnContextError::ProviderConfigNotFound
                | CoreTurnContextError::ModelNotFound),
            ) => ErrorObject::from_code(
                ErrorCode::ConfigInvalid,
                format!("configured model selection is invalid: {error}"),
            ),
            _ => ErrorObject::from_code(
                ErrorCode::InternalError,
                ErrorCode::InternalError.default_message(),
            ),
        }
    }

    /// The stable variant name a channel command logs when model resolution
    /// fails (spec 110.9 §4.3).
    pub(crate) fn reason(&self) -> Cow<'static, str> {
        match self {
            Self::Conflict { .. } => "Conflict".into(),
            Self::NotFound { .. } => "NotFound".into(),
            Self::Config(_) => "Config".into(),
            Self::Registry(_) => "Registry".into(),
            Self::Storage(_) => "Storage".into(),
            Self::Store(_) => "Store".into(),
            Self::Core(inner) => format!("Core/{}", core_reason(inner)).into(),
            Self::BlobMissing { .. } => "BlobMissing".into(),
            Self::CwdOutsideWorkspace { .. } => "CwdOutsideWorkspace".into(),
            Self::SessionCwdMissing { .. } => "SessionCwdMissing".into(),
            Self::GroupScope(_) => "GroupScope".into(),
        }
    }
}

/// The stable inner variant name for a core turn-context failure.
fn core_reason(error: &CoreTurnContextError) -> &'static str {
    match error {
        CoreTurnContextError::PromptUpdateUnsupported => "PromptUpdateUnsupported",
        CoreTurnContextError::ContextBuild(_) => "ContextBuild",
        CoreTurnContextError::ContextBudget(_) => "ContextBudget",
        CoreTurnContextError::ProviderConfigNotFound => "ProviderConfigNotFound",
        CoreTurnContextError::ModelNotFound => "ModelNotFound",
        CoreTurnContextError::InvalidRuntime(_) => "InvalidRuntime",
        CoreTurnContextError::MessageSeqMissing { .. } => "MessageSeqMissing",
    }
}

/// The wall clock and runtime facts a turn freezes.
///
/// The two reads are one trait so a test can pin both: a fixed timestamp
/// makes `created_at` deterministic and fixed facts keep the rendered runtime
/// snapshot stable.
pub trait TurnContextClock: Send + Sync {
    /// The creation timestamp of the turn context.
    fn now(&self) -> Timestamp;
    /// The runtime facts captured at turn start.
    ///
    /// # Errors
    ///
    /// Returns [`CoreTurnContextError::InvalidRuntime`] when a fact is not
    /// representable.
    fn runtime(&self) -> Result<RuntimeFacts, CoreTurnContextError>;
}

/// The process clock: the system time and [`RuntimeFacts::capture`].
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl TurnContextClock for SystemClock {
    fn now(&self) -> Timestamp {
        let millis = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_millis() as i64)
            .unwrap_or_default();
        Timestamp::from_millis(millis)
    }

    fn runtime(&self) -> Result<RuntimeFacts, CoreTurnContextError> {
        RuntimeFacts::capture()
    }
}

/// The sessions that currently hold an open turn.
#[derive(Debug, Default)]
pub struct TurnGate {
    open: Mutex<HashSet<SessionId>>,
}

impl TurnGate {
    /// A gate with no open turn.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Take the turn slot for `session`.
    ///
    /// # Errors
    ///
    /// Returns [`TurnContextError::Conflict`] when the session already holds a
    /// lease.
    pub fn begin(self: &Arc<Self>, session: SessionId) -> Result<TurnLease, TurnContextError> {
        let mut open = lock(&self.open);
        if !open.insert(session) {
            return Err(TurnContextError::Conflict { session });
        }
        Ok(TurnLease {
            gate: Arc::clone(self),
            session,
        })
    }

    /// Whether `session` currently holds a lease.
    #[must_use]
    pub fn is_open(&self, session: SessionId) -> bool {
        lock(&self.open).contains(&session)
    }
}

/// One session's exclusive turn slot; dropping it releases the session.
#[derive(Debug)]
pub struct TurnLease {
    gate: Arc<TurnGate>,
    session: SessionId,
}

impl Drop for TurnLease {
    fn drop(&mut self) {
        lock(&self.gate.open).remove(&self.session);
    }
}

/// A completed turn start: the frozen build, what changed since the previous
/// turn, and the gate slot the caller holds until the turn ends.
#[derive(Debug)]
pub struct TurnStart {
    /// The immutable context and the first budgeted context.
    pub build: TurnBuild,
    /// The rule-5 groups that changed since the previous turn.
    pub stale: Vec<StaleField>,
    /// The Agent's Session-level limits for this turn; zero means no limit.
    pub session_budget: Budget,
    /// The most tool batches this turn may execute; zero means no limit.
    pub max_tool_rounds: u32,
    /// The session header had no cwd and the primary root was used.
    pub cwd_missing: bool,
    /// Every ready MCP tool spec captured when the turn started.
    pub mcp_specs: Vec<ToolSpec>,
    /// The frozen group tool scope, `None` for a client-origin turn.
    pub group_scope: Option<GroupToolScope>,
    /// The audit facts this turn's group tool calls are logged with.
    pub group_audit: Option<GroupAuditFacts>,
    /// The channel conversation a channel turn came from, `None` otherwise.
    pub approval_key: Option<rsia_channel::ConversationKey>,
    /// Releases the session when the turn ends.
    lease: TurnLease,
}

impl TurnStart {
    /// Take the build, the stale fields, the limits, and the gate slot.
    ///
    /// The caller owns the lease for as long as the turn runs; it releases the
    /// session when dropped.
    #[must_use]
    pub fn into_parts(self) -> TurnParts {
        TurnParts {
            build: self.build,
            stale: self.stale,
            session_budget: self.session_budget,
            max_tool_rounds: self.max_tool_rounds,
            mcp_specs: self.mcp_specs,
            group_scope: self.group_scope,
            group_audit: self.group_audit,
            approval_key: self.approval_key,
            lease: self.lease,
        }
    }

    /// Whether the turn fell back to the primary root because the header had no cwd.
    #[must_use]
    pub const fn cwd_missing(&self) -> bool {
        self.cwd_missing
    }
}

/// The per-turn overrides a subagent start needs (spec 87.2 §3.3, §3.6).
#[derive(Debug, Clone, PartialEq)]
pub struct TurnStartOptions {
    /// The prompt role; `Parent` for every ordinary session.
    pub role: PromptRole,
    /// The turn's budget limits when the caller reserves them.
    pub budget_limits: Option<Budget>,
    /// The tool-round limit when the caller sets it.
    pub max_tool_rounds: Option<u32>,
    /// When present, the child's visible non-task tools are restricted to it.
    pub allowed_tool_ids: Option<Vec<ToolId>>,
    /// Whether this turn was started by a cron delivery.
    pub cron_origin: bool,
    /// Tool ids removed on top of the group scope's exclusion.
    pub excluded_tool_ids: Vec<ToolId>,
    /// Tool-id prefixes removed on top of the group scope's exclusion.
    pub excluded_tool_prefixes: Vec<String>,
    /// The limits a prefetch already resolved for this turn.
    ///
    /// The start path uses it only when its configuration generation, provider,
    /// and model match the values it just read; otherwise it resolves from the
    /// cache again.
    pub model_limits: Option<ModelLimitsResolution>,
    /// Whether the turn came from a group conversation (spec 110.2 §3.3).
    ///
    /// The scope resolver fails such a turn closed when it has no frozen row,
    /// and the group prompt shows display paths and the group guidelines.
    pub group_origin: bool,
    /// Whether the request that started this turn came from the local operator.
    ///
    /// The wire `turn.start` path copies `RequestMeta.local_operator`; an
    /// internal kernel turn sets it explicitly, and a subagent inherits its
    /// parent's frozen fact. It can only narrow the derived fact: a cron,
    /// channel, or group turn is never local even when the flag is set.
    pub local_operator: bool,
    /// The group backlog frozen at dequeue.
    pub group_backlog: Vec<BacklogEntry>,
    /// The channel conversation the turn came from.
    ///
    /// A channel turn freezes the channel approval route from it, direct or
    /// group; a local attach carries `None` and keeps the client route.
    pub approval_key: Option<rsia_channel::ConversationKey>,
    /// The sender whose message started the turn, when a channel started it.
    ///
    /// `None` for a local client and for a subagent, which inherits its
    /// parent's scope instead.
    pub sender_id: Option<PeerId>,
    /// The frozen scope of a parent turn a subagent must keep.
    ///
    /// A child is never allowed to widen it: the parent's `read_only` posture
    /// stays `read_only` even though the child has no frozen scope row.
    pub inherited_group_scope: Option<GroupToolScope>,
    /// The parent turn's audit facts, so a child's tool call is attributed to
    /// the human who triggered the delegation.
    pub inherited_group_audit: Option<GroupAuditFacts>,
    /// The parent turn's frozen profile, present only for a subagent start.
    pub inherited_security_profile: Option<SecurityProfile>,
    /// The `(provider_id, model)` pair a subagent keeps from its parent turn.
    pub provider_override: Option<(String, String)>,
}

impl Default for TurnStartOptions {
    fn default() -> Self {
        Self {
            role: PromptRole::Parent,
            budget_limits: None,
            max_tool_rounds: None,
            allowed_tool_ids: None,
            cron_origin: false,
            excluded_tool_ids: Vec::new(),
            excluded_tool_prefixes: Vec::new(),
            model_limits: None,
            group_origin: false,
            local_operator: false,
            group_backlog: Vec::new(),
            approval_key: None,
            sender_id: None,
            inherited_group_scope: None,
            inherited_group_audit: None,
            inherited_security_profile: None,
            provider_override: None,
        }
    }
}

/// What one turn-start prefetch resolved before the durable acceptance.
///
/// `limits` is absent when no catalog service is installed; `credential` is
/// present only when a catalog read was due and the secret store could resolve
/// one, so the launcher reuses it instead of reading the store again.
#[derive(Debug, Default)]
pub struct PrefetchedTurn {
    /// The frozen limits, calibration, and catalog status for this turn.
    pub limits: Option<ModelLimitsResolution>,
    /// The credential the catalog read used.
    pub credential: Option<CredentialHandle>,
}

/// The owned parts of a started turn, handed to the launcher.
#[derive(Debug)]
pub struct TurnParts {
    /// The immutable context and the first budgeted context.
    pub build: TurnBuild,
    /// The rule-5 groups that changed since the previous turn.
    pub stale: Vec<StaleField>,
    /// The Agent's Session-level limits for this turn; zero means no limit.
    pub session_budget: Budget,
    /// The most tool batches this turn may execute; zero means no limit.
    pub max_tool_rounds: u32,
    /// Every ready MCP tool spec captured when the turn started.
    pub mcp_specs: Vec<ToolSpec>,
    /// The frozen group tool scope, `None` for a client-origin turn.
    pub group_scope: Option<GroupToolScope>,
    /// The audit facts this turn's group tool calls are logged with.
    pub group_audit: Option<GroupAuditFacts>,
    /// The channel conversation a channel turn came from, `None` otherwise.
    pub approval_key: Option<rsia_channel::ConversationKey>,
    /// Releases the session when the turn ends.
    pub lease: TurnLease,
}

/// Builds one turn's frozen context from the registry, configuration, and
/// data root.
pub struct TurnContextService {
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    registry: Arc<dyn Registry>,
    store: Arc<dyn TurnContextStore>,
    gate: Arc<TurnGate>,
    clock: Arc<dyn TurnContextClock>,
    /// The published configuration, when the process has one. Without it the
    /// service falls back to reading disk through [`ConfigStore`], which keeps
    /// isolated turn tests working without a publication.
    config: Option<Arc<ConfigService>>,
    /// The session-scoped model override projection, when the daemon has one
    /// (spec 60.19 §3.5).
    session_models: Option<Arc<crate::session_model::SessionModelOverrides>>,
    /// The session-scoped effort override projection (spec 60.20 §3.5).
    session_efforts: Option<Arc<crate::session_effort::SessionEffortOverrides>>,
    /// The process-wide skill catalog, so a turn freezes a cached snapshot
    /// instead of rescanning every root.
    skills: Arc<SkillCache>,
    /// The workspace memory files every turn start and every `memory.write`
    /// shares.
    memory: Arc<MemoryStore>,
    /// The daemon log a corrupt memory file is reported to, when present.
    log: Option<Arc<DaemonLog>>,
    /// The process model-limit cache; absent in isolated tests that only need
    /// configuration-derived limits.
    model_limits: Option<Arc<ModelLimitsService>>,
    /// The secret source a catalog read resolves its credential from.
    secrets: Option<Arc<dyn SecretStore>>,
    /// Refreshes OAuth bundles a catalog read resolves its credential from.
    /// `None` in isolated tests that never hold a token bundle.
    oauth: Option<Arc<OAuthTokenManager>>,
    /// The last outbound prefix for each Session observed by this process.
    ///
    /// Entries are not evicted; each holds one route, two hashes, and the
    /// per-message hashes of the last request.
    prefix_trackers: Mutex<HashMap<SessionId, Arc<PrefixTracker>>>,
    /// The process MCP host, when the daemon has one. A turn snapshots its
    /// ready specs so a later loss cannot change the turn's tool table.
    mcp: Option<Arc<McpHost>>,
    /// The process sandbox service. A turn reads the last completed full probe
    /// so its policy segment states the enforcement, backend, and egress
    /// policy actually in force.
    sandbox: Option<Arc<SandboxService>>,
    /// Serializes the temporary MCP registration two concurrent turn starts
    /// would otherwise race on (`self.tools` is shared).
    mcp_snapshot: Mutex<()>,
    tools: ToolRegistry,
    /// Held so the builtin provider stays registered for the service lifetime.
    /// Dropping this handle unregisters every builtin tool.
    _builtin_registration: rsia_extension::Registration,
}

impl TurnContextService {
    /// A service over the process clock and a fresh gate.
    #[must_use]
    pub fn new(
        paths: DataPaths,
        index: Arc<SqliteIndex>,
        registry: Arc<dyn Registry>,
        store: Arc<dyn TurnContextStore>,
    ) -> Self {
        Self::with_clock(paths, index, registry, store, Arc::new(SystemClock))
    }

    /// A service over an injected clock, for tests with fixed facts.
    #[must_use]
    pub fn with_clock(
        paths: DataPaths,
        index: Arc<SqliteIndex>,
        registry: Arc<dyn Registry>,
        store: Arc<dyn TurnContextStore>,
        clock: Arc<dyn TurnContextClock>,
    ) -> Self {
        let memory = Arc::new(MemoryStore::new(paths.workspaces.clone()));
        let tools = ToolRegistry::new(Arc::new(rsia_extension::RegistrationHost::new(0)));
        let builtin_registration = tools
            .register_provider(
                "builtin",
                Arc::new(BuiltinToolProvider::new(builtin_tool_specs())),
            )
            .expect("builtin tool specs are valid");
        Self {
            paths,
            index,
            registry,
            store,
            gate: Arc::new(TurnGate::new()),
            clock,
            config: None,
            session_models: None,
            session_efforts: None,
            skills: Arc::new(SkillCache::new()),
            memory,
            log: None,
            model_limits: None,
            secrets: None,
            oauth: None,
            prefix_trackers: Mutex::new(HashMap::new()),
            mcp: None,
            sandbox: None,
            mcp_snapshot: Mutex::new(()),
            tools,
            _builtin_registration: builtin_registration,
        }
    }

    /// Use `skills` as the shared skill cache.
    ///
    /// The daemon installs one cache for the process so turns and
    /// `session.attach` observe the same partitions.
    #[must_use]
    pub fn with_skill_cache(mut self, skills: Arc<SkillCache>) -> Self {
        self.skills = skills;
        self
    }

    /// The workspace memory store this service and the turn tooling share.
    #[must_use]
    pub fn memory(&self) -> &Arc<MemoryStore> {
        &self.memory
    }

    /// Report an unreadable memory file to `log`.
    #[must_use]
    pub fn with_log(mut self, log: Arc<DaemonLog>) -> Self {
        self.log = Some(log);
        self
    }

    /// The shared skill cache, so the method layer can record workspaces and
    /// list known partitions.
    #[must_use]
    pub fn skills(&self) -> Arc<SkillCache> {
        Arc::clone(&self.skills)
    }

    fn prefix_tracker(&self, session: SessionId) -> Arc<PrefixTracker> {
        let mut trackers = lock(&self.prefix_trackers);
        Arc::clone(
            trackers
                .entry(session)
                .or_insert_with(|| Arc::new(PrefixTracker::detached())),
        )
    }

    /// Whether `workspace` is registered in the workspace list.
    ///
    /// An ephemeral workspace is never listed; registration forbids `e_` ids,
    /// so the short-circuit below only avoids a list read. One turn start reads
    /// this once: memory and the skill roots both key off the listing fact, and
    /// `workspace_list.json` must not be read twice for it. Session attach
    /// reads the same fact through this method so the two paths cannot drift. A
    /// bound `skills.list` reads it through this method as well, so the
    /// session's catalog and its next turn cannot disagree about the listing.
    /// Read configuration from the process's published pair instead of disk.
    ///
    /// With a service installed, the turn's resolved configuration and its
    /// `config_generation` come from one [`ConfigService::resolved_for`] call,
    /// so a publication cannot land between the two reads.
    #[must_use]
    pub fn with_config_service(mut self, config: Arc<ConfigService>) -> Self {
        self.config = Some(config);
        self
    }

    /// Resolve a session-scoped model override at turn start (spec 60.19).
    #[must_use]
    pub fn with_session_models(
        mut self,
        session_models: Arc<crate::session_model::SessionModelOverrides>,
    ) -> Self {
        self.session_models = Some(session_models);
        self
    }

    /// Resolve a session-scoped effort override at turn start (spec 60.20).
    #[must_use]
    pub fn with_session_efforts(
        mut self,
        session_efforts: Arc<crate::session_effort::SessionEffortOverrides>,
    ) -> Self {
        self.session_efforts = Some(session_efforts);
        self
    }

    /// Use `model_limits` as the process model-limit cache and catalog seam.
    #[must_use]
    pub fn with_model_limits(mut self, model_limits: Arc<ModelLimitsService>) -> Self {
        self.model_limits = Some(model_limits);
        self
    }

    /// Snapshot `mcp`'s ready tools at every turn start.
    #[must_use]
    pub fn with_mcp(mut self, mcp: Arc<McpHost>) -> Self {
        self.mcp = Some(mcp);
        self
    }

    /// Read this turn's sandbox facts from `sandbox`.
    #[must_use]
    pub fn with_sandbox(mut self, sandbox: Arc<SandboxService>) -> Self {
        self.sandbox = Some(sandbox);
        self
    }

    /// Resolve a catalog credential from `secrets` when a read is due.
    #[must_use]
    pub fn with_secrets(mut self, secrets: Arc<dyn SecretStore>) -> Self {
        self.secrets = Some(secrets);
        self
    }

    /// Refresh OAuth bundles through `oauth` during a catalog credential read.
    #[must_use]
    pub fn with_oauth(mut self, oauth: Option<Arc<OAuthTokenManager>>) -> Self {
        self.oauth = oauth;
        self
    }

    /// The gate the service uses, so the method layer can share one instance.
    #[must_use]
    pub fn gate(&self) -> Arc<TurnGate> {
        Arc::clone(&self.gate)
    }

    /// Start a turn for `session`, freezing and persisting its context.
    ///
    /// # Errors
    ///
    /// [`TurnContextError::Conflict`] when the session already has an open
    /// turn, a registry or storage lookup failure, a configuration failure, or
    /// the build pipeline's rejection of the frozen inputs.
    ///
    /// # Note
    ///
    /// This convenience constructor has no production caller: every start
    /// goes through [`start_with_options`](Self::start_with_options) so it can
    /// pass the request's `local_operator`. A new caller that starts a turn on
    /// behalf of a person must not use it, because the default freezes the
    /// turn non-local.
    pub fn start(
        &self,
        session: SessionId,
        turn_id: TurnId,
    ) -> Result<TurnStart, TurnContextError> {
        self.start_with_options(session, turn_id, TurnStartOptions::default())
    }

    /// Start a turn for `session` with per-turn role, budget, round, and tool
    /// options.
    ///
    /// An ordinary caller uses [`start`](Self::start), which delegates here
    /// with [`TurnStartOptions::default`]; the defaults reproduce the parent
    /// start exactly.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`start`](Self::start).
    pub fn start_with_options(
        &self,
        session: SessionId,
        turn_id: TurnId,
        options: TurnStartOptions,
    ) -> Result<TurnStart, TurnContextError> {
        // Rule 17: the gate is taken before any read or write, so a second
        // start cannot observe or persist a row.
        let lease = self.gate.begin(session)?;

        let binding = self.registry.session_binding(session)?;
        // Trust is read once, before any workspace-origin source is gated. A
        // read failure reads as untrusted (spec 240.3 §3.5).
        let workspace_trust =
            crate::workspace_trust::read(self.registry.as_ref(), &binding.workspace_id);
        let listed = self
            .registry
            .is_workspace_listed(binding.workspace_id.clone())
            .unwrap_or(false);
        // An untrusted workspace contributes no memory either: trust is a
        // separate gate from being listed (spec 240.3 §3.4).
        let memory_scope =
            (workspace_trust == WorkspaceTrust::Trusted).then(|| binding.workspace_id.clone());
        let generation = self.registry.resolve_workspace_generation(
            binding.workspace_id.clone(),
            binding.workspace_generation,
        )?;

        let primary_root = generation
            .primary_root()
            .ok_or(TurnContextError::NotFound {
                what: "workspace_root",
            })?;
        // Capabilities are resolved for this exact preset revision before the
        // group scope narrows them, so the scope can never be built from a
        // different revision (spec 44.1 §3.2 rule 4).
        let preset_capabilities = self.registry.tool_capabilities(PresetRef {
            preset_id: binding.preset_id,
            generation: binding.preset_generation,
        })?;
        let mut cwd_missing = false;
        let cwd = match self.registry.session_cwd(session)? {
            Some(cwd) => {
                if !Path::new(&cwd).exists() {
                    return Err(TurnContextError::SessionCwdMissing { path: cwd });
                }
                cwd
            }
            None => {
                cwd_missing = true;
                primary_root.to_string_lossy().into_owned()
            }
        };
        if !generation
            .roots
            .iter()
            .any(|root| path_within(&root.path, Path::new(&cwd)))
        {
            return Err(TurnContextError::CwdOutsideWorkspace { path: cwd });
        }

        // The group scope is resolved before any ToolView or runtime roots are
        // built, so a closed scope narrows the whole turn rather than just the
        // tool table. A client-origin turn with no frozen row is unchanged.
        // A subagent inherits its parent's frozen scope instead of resolving
        // one: the child keeps the parent's posture and can never widen it.
        let mut group_turn = crate::channel::scope::GroupConversation {
            group: options.group_origin,
            memory_off: false,
        };
        let mut scope = match options.inherited_group_scope.clone() {
            Some(inherited) => {
                group_turn.group = true;
                let narrowed = inherited_scope(
                    inherited,
                    &preset_capabilities,
                    options.allowed_tool_ids.as_ref(),
                );
                // The child's workspace generation must still contain every
                // root and the cwd the parent pinned. A generation change
                // closes the scope rather than letting the child reach a path
                // its own workspace no longer grants.
                if inherited_scope_fits(&narrowed, &generation.roots) {
                    Some(narrowed)
                } else {
                    self.warn(&format!(
                        "channel.scope.closed session={session} profile={} \
                         reason=inherited_roots_outside",
                        narrowed.profile.as_str()
                    ));
                    Some(GroupToolScope::none(generation.roots.clone()))
                }
            }
            None => {
                let resolved = GroupScopeResolver::new(Arc::clone(&self.index), self.log.clone())
                    .resolve_with_conversation(
                    session,
                    options.group_origin,
                    &preset_capabilities,
                    generation.roots.clone(),
                )?;
                group_turn = resolved.conversation;
                resolved.scope
            }
        };
        let (cwd, turn_roots) = match &scope {
            Some(scope) => (
                scope
                    .cwd
                    .as_ref()
                    .map(|path| path.to_string_lossy().into_owned())
                    .unwrap_or_else(|| cwd.clone()),
                scope.roots.clone(),
            ),
            None => (cwd.clone(), generation.roots.clone()),
        };
        let (config, published_generation) =
            self.load_config(binding.agent_id.clone(), binding.workspace_id.clone())?;
        let ((provider_id, model_name), route_plan) = match options.provider_override.clone() {
            Some((provider_id, model)) => ((provider_id, model), None),
            None => self.resolve_model(&session, &config, &binding)?,
        };
        let deployment = &config.deployment;
        let provider = deployment
            .providers
            .iter()
            .find(|provider| provider.provider_id == provider_id)
            .ok_or(CoreTurnContextError::ProviderConfigNotFound)?;
        let model = provider
            .models
            .iter()
            .find(|model| model.model == model_name)
            .ok_or(CoreTurnContextError::ModelNotFound)?;
        // A session effort override sits above the model's effective effort.
        // A level the current model does not declare falls back to the model
        // default; the override itself stays in the log for a later model
        // (spec 60.20 §3.5).
        let override_effort =
            self.session_efforts
                .as_ref()
                .and_then(|efforts| match efforts.current(session) {
                    Ok(level) => level,
                    Err(error) => {
                        self.warn(&format!(
                            "session_effort_read_failed session={session} error={error}"
                        ));
                        None
                    }
                });
        let effective_effort = override_effort
            .filter(|level| {
                model
                    .reasoning
                    .as_ref()
                    .is_none_or(|reasoning| reasoning.supports(*level))
            })
            .or_else(|| effective_reasoning(model).map(|effective| effective.effort));
        // Hash the reasoning block the request will actually carry: the
        // override (when supported), else the configured effort, else the
        // product default (spec 149 §3.8). Without one of these the model keeps
        // its exact configured bytes.
        let digest_model = match effective_effort {
            Some(level) => {
                let mut digest_model = model.clone();
                digest_model.reasoning = Some(rsia_core::config::ReasoningConfig {
                    effort: level,
                    supported: model.reasoning.as_ref().and_then(|r| r.supported.clone()),
                });
                digest_model
            }
            None => model.clone(),
        };
        let provider_digest = provider_config_digest(provider, &digest_model)
            .map_err(|error| ConfigError::invalid("providers", error.to_string()))?;
        let config_generation = self.config_generation(published_generation)?;
        let now = self.clock.now();
        let route = route_for(provider, &model_name);
        let (catalog_status, model_limits, model_calibration, effective_capabilities) = self
            .freeze_model_limits(
                &route,
                provider,
                model,
                options.model_limits,
                config_generation,
                clock_millis(now),
            )?;

        let is_subagent = options.role == PromptRole::Subagent;
        let inherited = options.inherited_security_profile.filter(|_| is_subagent);
        let requested =
            crate::security_profile::requested_profile(binding.security_profile.as_deref())?;
        let requested = if is_subagent && inherited.is_none() {
            crate::security_profile::fallback_profile(
                &self.index,
                self.registry.as_ref(),
                session,
                &config.deployment,
            )?
            .or(requested)
        } else {
            requested
        };
        let non_local =
            options.cron_origin || options.approval_key.is_some() || options.group_origin;
        let local_operator = !non_local && options.local_operator;
        // Trust does not participate in execution authorization: the same
        // session profile, roots, deny rules, and approvals freeze the same
        // posture whether or not the workspace is trusted.
        let profile = crate::security_profile::select_profile(
            requested,
            inherited,
            &config.agent,
            &binding.agent_id,
            non_local,
        )?;
        let preset =
            self.index
                .permission_preset(profile.as_str())?
                .ok_or(TurnContextError::NotFound {
                    what: "permission_preset",
                })?;
        let sandbox_mode = parse_sandbox(&preset.sandbox)?;
        let sandbox_facts = match self.sandbox.as_ref() {
            Some(service) => {
                let effective = self
                    .registry
                    .session_sandbox_or(session, service.config())?;
                service.for_config(&effective).facts(sandbox_mode)
            }
            None => None,
        };
        let approval_policy = parse_approval(&preset.approval)?;

        let context_budget = deployment.resolved_context_budget()?;
        // v1 applies only the Agent `BudgetOverride`; the Session override is
        // separate (`session_budget`) and the Preset-level override arrives with
        // p86.
        // An override is subject to the same ceiling as the configured value.
        let max_tool_rounds =
            resolve_max_tool_rounds(options.max_tool_rounds.or(config.agent.max_tool_rounds))?;
        let configured_budget = budget_from_override(
            config.agent.budget.as_ref(),
            Some(DEFAULT_TURN_WALL_TIME_MS),
        );
        let budget_limits = options.budget_limits.unwrap_or(configured_budget);
        let session_budget = budget_from_override(config.agent.session_budget.as_ref(), None);
        let include_workspace_context = workspace_trust == WorkspaceTrust::Trusted;
        let instruction_snapshot = scan_instructions(&InstructionBinding {
            home: &self.paths.root,
            workspace: Some(WorkspaceInstructionBinding {
                id: &binding.workspace_id,
                primary_root: Some(primary_root),
            }),
            cwd: Path::new(&cwd),
            include_workspace_context,
        });
        // The listed fact gates the central root only: an ephemeral or
        // unlisted workspace has no central skills (spec 34.3 §3.1 rule 4,
        // v2.1). The project root's third source is scanned only for a trusted
        // workspace (spec 240.3 §3.4).
        let skill_workspace = listed.then(|| binding.workspace_id.clone());
        // An untrusted checkout contributes no project skills (spec 240.3
        // §3.4). The global and central sources stay.
        let skill_project_root = include_workspace_context.then_some(primary_root);
        // Every known workspace is recorded with its primary root so
        // `skills.list` can enumerate the same third source a turn reads. The
        // `primary_root` lookup above already rejected a generation with no
        // root, so the entry always has one.
        self.skills.note_workspace(KnownWorkspace {
            id: binding.workspace_id.clone(),
            primary_root: primary_root.to_path_buf(),
            listed,
        });
        // The workspace configuration layer is no longer part of the resolved
        // configuration, so the documented default applies: global skills are
        // inherited. The third source is the workspace's own `.agents/skills`
        // under its primary root, shared with other tools.
        let skill_snapshot = self.skills.snapshot(&crate::skill_cache::skill_roots(
            &self.paths,
            skill_workspace.clone(),
            skill_project_root,
        ));

        // A group binding that turned memory off gets an empty snapshot for
        // this turn, so no Workspace/Agent/User memory segment is produced.
        // A turn whose frozen scope is absent has no memory permission at all,
        // so it skips the disk read entirely; the core build suppresses the
        // same snapshot when the input's memory_scope is None, so this skip
        // only avoids the read. Instructions, skills, and tools are untouched.
        let memory = match memory_scope.as_ref() {
            Some(workspace) if !group_turn.memory_off => {
                match self.memory.load(workspace.clone()) {
                    Ok(snapshot) => snapshot,
                    Err(error) => {
                        if let Some(log) = &self.log {
                            log.warn(&format!(
                                "workspace_memory_unreadable path={} error={error}",
                                self.paths.workspace_memory(workspace.clone()).display()
                            ));
                        }
                        Arc::new(rsia_extension::MemorySnapshot::default())
                    }
                }
            }
            _ => Arc::new(rsia_extension::MemorySnapshot::default()),
        };

        // The user profile is read once, at turn start, and frozen into the
        // request. A group binding that turned memory off gets no profile for
        // this turn, matching the WorkspaceMemory suppression above. An
        // unreadable file is reported and never fails the turn.
        let user = if group_turn.memory_off {
            None
        } else {
            match rsia_core::config::read_user(&self.paths.root) {
                Ok(user) => user,
                Err(error) => {
                    if let Some(log) = &self.log {
                        log.warn(&format!(
                            "user_md_unreadable path={} error={error}",
                            self.paths.root.join("USER.md").display()
                        ));
                    }
                    None
                }
            }
        };

        let mut runtime = self.clock.runtime()?;
        runtime.roots = runtime_roots(&turn_roots);

        let prompt_mode = if binding.preset_id == minimal_preset_id() {
            PromptMode::Minimal
        } else {
            PromptMode::Composed
        };
        let capabilities = match &scope {
            Some(scope) => scope.capabilities.clone(),
            None => preset_capabilities.clone(),
        };
        let allowed_tool_ids = match &scope {
            Some(scope) => scope
                .allowed_tools
                .clone()
                .map(|ids| ids.into_iter().collect::<BTreeSet<_>>()),
            None => options
                .allowed_tool_ids
                .map(|ids| ids.into_iter().collect::<BTreeSet<_>>()),
        };
        let mut excluded_tool_ids = match &scope {
            Some(scope) => scope
                .excluded_tools
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>(),
            None => BTreeSet::new(),
        };
        excluded_tool_ids.extend(options.excluded_tool_ids.iter().cloned());
        let goal = deployment.goal_config();
        excluded_tool_ids.extend(crate::goal::hidden_tool_ids(goal.enabled));
        let tool_total = context_budget
            .effective_total(
                model_limits.context_window,
                model_limits.call_input_limit(0),
            )
            .map_err(CoreTurnContextError::ContextBudget)?;
        let mut view = ToolView {
            preset_id: Some(binding.preset_id),
            preset_generation: binding.preset_generation,
            capabilities,
            max_count: 0,
            max_tool_tokens: tool_token_budget(tool_total),
            role: options.role,
            allowed_tool_ids,
            excluded_tool_ids,
            excluded_tool_prefixes: options.excluded_tool_prefixes.clone(),
        };
        // The lock spans the snapshot and both branches: `self.tools` is
        // shared, so without it a concurrent start could open a turn while
        // another's temporary MCP registration is installed.
        let snapshot_guard = lock(&self.mcp_snapshot);
        let mcp_specs = self
            .mcp
            .as_ref()
            .map(|host| host.ready_specs())
            .unwrap_or_default();
        // A `read_only` scope's allow-list is intersected with the preset's own
        // visible ids. The host snapshot is taken here, under the same lock as
        // `open_turn`, so a concurrent registration cannot split the turn's
        // view. A preset with `fs_read` but without `fs.read` yields the
        // remainder (or zero tools) rather than a failed subset proof.
        if let Some(current) = scope.clone() {
            let preset_view = ToolView {
                preset_id: Some(binding.preset_id),
                preset_generation: binding.preset_generation,
                capabilities: preset_capabilities.clone(),
                max_count: 0,
                max_tool_tokens: 0,
                role: options.role,
                allowed_tool_ids: None,
                excluded_tool_ids: BTreeSet::new(),
                excluded_tool_prefixes: Vec::new(),
            };
            let preset_visible: Vec<ToolId> = self
                .tools
                .visible(&preset_view)
                .specs
                .iter()
                .map(|spec| spec.id.clone())
                .collect();
            let narrowed = current.intersect_visible(&preset_visible);
            view.allowed_tool_ids = narrowed
                .allowed_tools
                .clone()
                .map(|ids| ids.into_iter().collect::<BTreeSet<_>>());
            scope = Some(narrowed);
        }
        let tools = if mcp_specs.is_empty() {
            self.tools.open_turn(view).visible_tools().specs.clone()
        } else {
            // The persistent registry has no MCP provider; register one just
            // for this snapshot, then drop it so no later turn sees a stale
            // table.
            let registration = self
                .tools
                .register_provider("mcp", Arc::new(McpToolProvider::frozen(mcp_specs.clone())))
                .expect("MCP tool ids are prefix-disjoint from builtins");
            let visible = self.tools.open_turn(view).visible_tools().specs.clone();
            drop(registration);
            visible
        };
        drop(snapshot_guard);
        // The persistent builtin provider carries the `shell.exec` description
        // for the default foreground budget and sticky off; any other operator
        // value replaces that text with the one the operator's budget and
        // sticky switch state (spec 52.4 §2.1 item 5, spec 52.6 §3 rule 11).
        let mut tools = tools;
        patch_shell_exec_text(
            &mut tools,
            deployment.foreground_budget(),
            deployment.sticky_shell(),
        );

        // The constructors cannot see the preset's visible ids, so the subset
        // proof runs once the view has selected the turn's tools. A failure is
        // an internal error: the scope is never widened or downgraded to make
        // the turn start.
        if let Some(current) = &scope {
            let visible_ids: Vec<ToolId> = tools.iter().map(|spec| spec.id.clone()).collect();
            current.assert_subset(&preset_capabilities, &visible_ids)?;
        }
        let group_scope = scope.as_ref().map(|scope| scope.record(Some(primary_root)));
        let group_paths = group_turn.group.then(|| group_path_display(scope.as_ref()));
        // Every narrowed turn audits its tool calls, whether a channel started
        // it or a local attach inherited the frozen scope. A local attach has
        // no sender, so its line omits `sender_hash` rather than inventing one.
        let inherited_sender = options
            .inherited_group_audit
            .as_ref()
            .and_then(|facts| facts.sender.clone());
        let group_audit = scope.as_ref().map(|scope| GroupAuditFacts {
            profile: scope.profile,
            sender: options.sender_id.clone().or(inherited_sender),
            turn_id,
        });

        let input = TurnContextInput {
            id: TurnContextId::new(),
            session_id: session,
            turn_id,
            session: binding.clone(),
            cwd: cwd.clone(),
            provider: provider_id,
            model: model_name.clone(),
            reasoning_effort: effective_effort,
            model_limits,
            effective_capabilities,
            model_calibration,
            catalog_status,
            prefix_tracker: self.prefix_tracker(session),
            prefix_route: route.key(),
            wire_format: provider.compat.reasoning_format,
            sandbox_mode,
            workspace_trust,
            local_operator,
            sandbox_facts,
            approval_policy,
            permission_preset: preset.name,
            config_generation,
            prompt_update: PromptUpdate::InPlace,
            prompt_mode,
            prompt_role: options.role,
            tools,
            provider_config_digest: provider_digest,
            instructions: Arc::new(instruction_snapshot),
            skills: skill_snapshot,
            memory,
            user,
            memory_scope,
            group_backlog: options.group_backlog,
            group_paths,
            group_scope,
            runtime,
            context_budget,
            budget_limits,
            plan_mode: false,
            route: route_plan,
            created_at: now,
        };

        // Rule 5 compares a restored context against current values. The
        // workspace current value is the live row's generation, not the
        // generation this session still pins.
        let previous = self.store.latest_context(session)?;
        let stale = previous
            .as_ref()
            .map(|previous| {
                stale_fields(
                    previous,
                    &TurnContextFacts {
                        config_generation,
                        provider: input.provider.clone(),
                        model: input.model.clone(),
                        cwd: input.cwd.clone(),
                        workspace_id: binding.workspace_id,
                        workspace_generation: binding.workspace_generation,
                        preset_prompt_hash: binding.preset_prompt_hash.clone(),
                    },
                )
            })
            .unwrap_or_default();

        let mut build = build_turn_context(input)?;
        build.goal = goal;
        self.store.save(&build)?;

        Ok(TurnStart {
            build,
            stale,
            session_budget,
            max_tool_rounds,
            cwd_missing,
            mcp_specs,
            group_scope: scope,
            group_audit,
            approval_key: options.approval_key,
            lease,
        })
    }

    /// The effective values of `session`'s latest frozen turn.
    ///
    /// # Errors
    ///
    /// A store failure; a session with no context returns `None`.
    pub fn latest_posture(
        &self,
        session: SessionId,
    ) -> Result<Option<SessionPostureView>, TurnContextError> {
        let Some(context) = self.store.latest_context(session)? else {
            return Ok(None);
        };
        let view = SessionPostureView {
            profile: context.permission_preset().to_owned(),
            sandbox: context.sandbox_mode(),
            approval: context.approval_policy(),
            trust: context.workspace_trust(),
            execution: None,
        };
        Ok(Some(view))
    }

    /// The latest frozen `local_operator` fact for `session`.
    ///
    /// `None` before the session's first turn. The kernel's autonomous goal
    /// and todo rounds call this so an internal round reports the origin its
    /// session actually froze instead of fabricating a local-operator turn.
    ///
    /// # Errors
    ///
    /// A store failure; a session with no context returns `None`.
    pub fn latest_local_operator(
        &self,
        session: SessionId,
    ) -> Result<Option<bool>, TurnContextError> {
        Ok(self
            .store
            .latest_context(session)?
            .map(|context| context.local_operator()))
    }

    /// The model the session's latest turn context froze.
    ///
    /// `None` before the session's first turn. A channel session reports the
    /// model a new turn would run on only after it has one.
    ///
    /// # Errors
    ///
    /// Returns the store failure when the latest row cannot be read.
    pub fn current_model(
        &self,
        session: SessionId,
    ) -> Result<Option<String>, TurnContextStoreError> {
        Ok(self
            .store
            .latest(session)?
            .map(|stored| stored.context.model().to_string()))
    }

    /// The `(provider_id, model)` pair the session's next turn would freeze,
    /// resolved by the same function turn start uses (spec 110.9 §3.2).
    ///
    /// # Errors
    ///
    /// Registry, configuration, storage, or model-selection failures.
    pub fn effective_model(
        &self,
        session: SessionId,
    ) -> Result<(String, String), TurnContextError> {
        let binding = self.registry.session_binding(session)?;
        let (config, _) =
            self.load_config(binding.agent_id.clone(), binding.workspace_id.clone())?;
        let ((provider_id, model_name), _) = self.resolve_model(&session, &config, &binding)?;
        let pair = (provider_id, model_name);
        // The turn-start path validates the pair through its own provider/model
        // lookup. `/new` has no such lookup, so it checks here and reports the
        // failure (spec 110.9 §3.2).
        if !pair_is_offered(&config.deployment, &pair) {
            return Err(CoreTurnContextError::ModelNotFound.into());
        }
        Ok(pair)
    }

    /// The approval wait a turn of `session` freezes, in milliseconds.
    ///
    /// A channel conversation resolves the bot's `[channels.feishu]
    /// approval_timeout_secs` through the scope row and the session binding,
    /// clamped to `1..=3600`. A session outside a channel keeps the 60-second
    /// client default.
    #[must_use]
    pub fn approval_timeout_ms(&self, session: SessionId) -> u64 {
        let conversation = match self.index.channel_conversation_by_session(session) {
            Ok(Some(row)) => row,
            Ok(None) => return DEFAULT_APPROVAL_TIMEOUT_MS,
            Err(error) => {
                self.warn(&format!(
                    "turn.approval_timeout_lookup_failed session={session} error={error}"
                ));
                return DEFAULT_APPROVAL_TIMEOUT_MS;
            }
        };
        match self.channel_approval_timeout_secs(session, &conversation) {
            Ok(secs) => channel_timeout_ms(Some(secs)),
            Err(error) => {
                self.warn(&format!(
                    "turn.approval_timeout_config_failed session={session} error={error}"
                ));
                channel_timeout_ms(None)
            }
        }
    }

    /// The configured `approval_timeout_secs` of the conversation's bot.
    fn channel_approval_timeout_secs(
        &self,
        session: SessionId,
        conversation: &rsia_storage::channel::ChannelConversationRow,
    ) -> Result<u64, TurnContextError> {
        let binding = self.registry.session_binding(session)?;
        let (config, _) = self.load_config(binding.agent_id, binding.workspace_id)?;
        let Some(channels) = config.deployment.channels.as_ref() else {
            return Ok(DEFAULT_APPROVAL_TIMEOUT_SECS);
        };
        let bots = channels.resolve().map_err(TurnContextError::Config)?;
        Ok(bots
            .iter()
            .find(|bot| {
                bot.channel_id == conversation.channel_id && bot.bot_id == conversation.bot_id
            })
            .map_or(DEFAULT_APPROVAL_TIMEOUT_SECS, |bot| {
                bot.approval_timeout_secs
            }))
    }

    /// Report one degraded timeout resolution without failing the turn.
    fn warn(&self, line: &str) {
        if let Some(log) = &self.log {
            log.warn(line);
        }
    }

    /// Resolve the selected route's model limits and catalog credential before
    /// the durable acceptance.
    ///
    /// Reading the catalog can await, so it happens here rather than inside
    /// [`Self::start_with_options`]. A catalog failure is never an error: the
    /// resolution falls back to configuration and the conservative window.
    ///
    /// # Errors
    ///
    /// Returns the same registry and configuration failures as
    /// [`Self::start_with_options`]. A failed catalog read is not one of them.
    pub async fn prefetch_model_limits(
        &self,
        session: SessionId,
        scrubber: &SecretScrubber,
    ) -> Result<PrefetchedTurn, TurnContextError> {
        self.prefetch_model_limits_with(session, None, None, None, scrubber)
            .await
    }

    /// Resolve limits for `session`, reusing `credential` when the caller
    /// already holds one for the same provider route.
    ///
    /// A subagent passes its parent's credential so the same route reads the
    /// same cache entry without a second secret-store read. `expected_provider`
    /// is the provider that credential was issued for. When the freshly read
    /// configuration selects a different provider or base URL, the credential
    /// is dropped rather than sent to an unintended endpoint.
    ///
    /// `route` overrides the pair the session binding would select. A subagent
    /// passes its parent's frozen `(provider, model)` so the prefetch resolves
    /// the same route the child turn is about to start with.
    pub async fn prefetch_model_limits_with(
        &self,
        session: SessionId,
        route: Option<(&str, &str)>,
        credential: Option<&CredentialHandle>,
        expected_provider: Option<&ProviderConfig>,
        scrubber: &SecretScrubber,
    ) -> Result<PrefetchedTurn, TurnContextError> {
        let Some(service) = self.model_limits.as_deref() else {
            return Ok(PrefetchedTurn::default());
        };
        let binding = self.registry.session_binding(session)?;
        let (config, published_generation) =
            self.load_config(binding.agent_id.clone(), binding.workspace_id)?;
        // A subagent's frozen pair wins; every other turn prefetches the limit
        // of the route's preferred candidate, so the limits match the turn.
        let (provider_id, model_name) = match route {
            Some((provider_id, model_name)) => (provider_id.to_owned(), model_name.to_owned()),
            None => {
                let route_plan = plan_route(
                    &config.agent,
                    &config.deployment.providers,
                    &capability_snapshot(&config, self.model_limits.as_deref()),
                );
                route_selection(&binding.agent_id, route_plan.as_ref(), &config)?
            }
        };
        let provider = config
            .deployment
            .providers
            .iter()
            .find(|provider| provider.provider_id == provider_id)
            .ok_or(CoreTurnContextError::ProviderConfigNotFound)?;
        if !provider.models.iter().any(|spec| spec.model == model_name) {
            return Err(CoreTurnContextError::ModelNotFound.into());
        }
        let route = route_for(provider, &model_name);
        let generation = self.config_generation(published_generation)?;
        let now_ms = clock_millis(self.clock.now());
        let mut credential = credential.cloned().filter(|_| {
            expected_provider.is_none_or(|expected| {
                expected.provider_id == provider.provider_id
                    && normalize_base_url(&expected.base_url)
                        == normalize_base_url(&provider.base_url)
            })
        });
        if credential.is_none() && self.secrets.is_some() && service.needs_fetch(&route, now_ms) {
            credential = self.resolve_catalog_credential(provider, scrubber).await;
        }
        let limits = service
            .resolve(&route, provider, &model_name, credential.as_ref(), now_ms)
            .await
            .with_config_generation(generation);
        Ok(PrefetchedTurn {
            limits: Some(limits),
            credential,
        })
    }

    /// Resolve the credential one catalog read uses.
    ///
    /// A keychain or file read can block, so it runs on the blocking pool. A
    /// failed resolution is not a failed turn: the read proceeds without a
    /// credential and the catalog maps its own rejection.
    async fn resolve_catalog_credential(
        &self,
        provider: &ProviderConfig,
        scrubber: &SecretScrubber,
    ) -> Option<CredentialHandle> {
        let store = self.secrets.as_ref().map(Arc::clone)?;
        match resolve_credential(provider, store, scrubber, self.oauth.as_deref()).await {
            Ok(Some(credential)) => Some(credential),
            Ok(None) => None,
            Err(error) => {
                tracing::debug!(error = %error, "model-catalog credential unavailable");
                None
            }
        }
    }

    /// The configuration generation the turn freezes.
    fn config_generation(&self, published: Option<u64>) -> Result<u64, TurnContextError> {
        match published {
            Some(generation) => Ok(generation),
            None => Ok(self.index.config_generation()?),
        }
    }

    /// Freeze one route's limits, calibration cell, and catalog status.
    ///
    /// A prefetched resolution is used only when it was made for the same
    /// configuration generation, provider, and model; otherwise the cache is
    /// read without a network call. With no service installed the limits come
    /// from configuration alone.
    fn freeze_model_limits(
        &self,
        route: &ModelRoute,
        provider: &ProviderConfig,
        model: &ModelSpec,
        supplied: Option<ModelLimitsResolution>,
        config_generation: u64,
        now_ms: u64,
    ) -> Result<
        (
            CatalogStatus,
            ModelLimits,
            Arc<ModelCalibrationCell>,
            EffectiveCapabilities,
        ),
        TurnContextError,
    > {
        let Some(service) = self.model_limits.as_deref() else {
            let outcome = resolve_model_limits(LimitsInput {
                model: &model.model,
                config_window: model.context_window,
                config_max_output_tokens: model.max_output_tokens,
                catalog: None,
                catalog_trust: provider.compat.catalog_trust,
                output_counts_in_window: provider.compat.output_counts_in_window,
                header: None,
                endpoint_family: classify_endpoint(&provider.base_url),
            })
            .map_err(CoreTurnContextError::ContextBudget)?;
            return Ok((
                CatalogStatus::NotConfigured,
                outcome.limits,
                Arc::new(ModelCalibrationCell::detached(ModelCalibration::default())),
                resolve_effective_capabilities(model, None),
            ));
        };
        let resolution = match supplied {
            Some(resolution)
                if resolution.config_generation == Some(config_generation)
                    && resolution.provider_id == route.provider_id
                    && resolution.model == route.model =>
            {
                resolution
            }
            _ => service.resolve_cached(route, provider, &model.model, now_ms),
        };
        let calibration = service.calibration_cell(route, resolution.calibration.clone());
        let effective_capabilities =
            resolve_effective_capabilities(model, Some(&resolution.catalog_capabilities));
        Ok((
            resolution.catalog_status,
            resolution.limits,
            calibration,
            effective_capabilities,
        ))
    }

    /// Resolve the layered configuration for `agent` and `workspace`.
    ///
    /// The published path returns the generation from the same snapshot read;
    /// the disk path returns `None` and keeps the separate index read.
    fn load_config(
        &self,
        agent_id: rsia_protocol::AgentId,
        workspace_id: rsia_protocol::WorkspaceId,
    ) -> Result<(rsia_core::config::ResolvedConfig, Option<u64>), TurnContextError> {
        if let Some(config) = self.config.as_ref() {
            let (resolved, generation) = config.resolved_for(agent_id, workspace_id)?;
            return Ok((resolved, Some(generation)));
        }
        let mut store = ConfigStore::new(self.paths.root.clone(), ConfigRequest { agent_id });
        let env: BTreeMap<String, String> = std::env::vars().collect();
        match store.reload(&env) {
            LoadOutcome::Resolved(config) => Ok((*config, None)),
            LoadOutcome::SafeDefaults { errors } => {
                let detail = errors
                    .iter()
                    .map(|error| format!("{}: {}", error.origin, error.message))
                    .collect::<Vec<_>>()
                    .join("; ");
                Err(TurnContextError::Config(ConfigError::invalid(
                    "agent",
                    format!("no usable configuration: {detail}"),
                )))
            }
        }
    }

    /// Resolve the pair turn start and the channel `/new` reply share.
    ///
    /// Precedence: agent pin > session override (offered pair only) > frozen
    /// route's first candidate > environment-overlaid `[model]` default. The
    /// route plan is returned for turn start to freeze; `/new` discards it.
    fn resolve_model(
        &self,
        session: &SessionId,
        config: &ResolvedConfig,
        binding: &SessionBinding,
    ) -> Result<((String, String), Option<RoutePlan>), TurnContextError> {
        let deployment = &config.deployment;
        let session_override = if config.agent.model.is_none() {
            self.session_models
                .as_ref()
                .and_then(|models| match models.current(*session) {
                    Ok(pair) => pair,
                    Err(error) => {
                        self.warn(&format!(
                            "session_model_read_failed session={session} error={error}"
                        ));
                        None
                    }
                })
                .filter(|pair| pair_is_offered(deployment, pair))
        } else {
            None
        };
        let route_plan = if session_override.is_some() {
            None
        } else {
            plan_route(
                &config.agent,
                &deployment.providers,
                &capability_snapshot(config, self.model_limits.as_deref()),
            )
        };
        let pair = match session_override {
            Some(pair) => pair,
            None => route_selection(&binding.agent_id, route_plan.as_ref(), config)?,
        };
        Ok((pair, route_plan))
    }
}

/// Select the `(provider_id, model)` pair an agent runs with.
///
/// A frozen route's first candidate wins; otherwise a pinned agent policy, and
/// finally the deployment `[model]` default. Neither missing pair is an error
/// here: the caller reports it.
fn select_model(
    config: &rsia_core::config::ResolvedConfig,
) -> Result<(String, String), TurnContextError> {
    if let Some(binding) = &config.agent.model {
        return Ok((binding.provider_id.clone(), binding.model.clone()));
    }
    let default = config
        .deployment
        .model
        .as_ref()
        .ok_or(TurnContextError::NotFound {
            what: "deployment_model",
        })?;
    Ok((
        default.default_provider.clone(),
        default.default_model.clone(),
    ))
}

/// Whether the deployment still offers `pair` (spec 60.19 review focus 1).
fn pair_is_offered(
    deployment: &rsia_core::config::DeploymentConfig,
    pair: &(String, String),
) -> bool {
    deployment
        .providers
        .iter()
        .find(|provider| provider.provider_id == pair.0)
        .is_some_and(|provider| provider.models.iter().any(|model| model.model == pair.1))
}

/// The catalog capabilities cached for every configured route candidate.
///
/// Only the local cache is read: a turn never adds a network read here. A
/// cold route contributes nothing, which leaves an undeclared flag unknown
/// rather than unsupported; [`plan_route`] only skips on a fact, so an
/// unfetched candidate stays attemptable.
fn capability_snapshot(
    config: &rsia_core::config::ResolvedConfig,
    service: Option<&ModelLimitsService>,
) -> CapabilitySnapshot {
    let Some(service) = service else {
        return CapabilitySnapshot::default();
    };
    let Some(policy) = config.agent.route.as_ref() else {
        return CapabilitySnapshot::default();
    };
    let mut snapshot = CapabilitySnapshot::default();
    for candidate in &policy.candidates {
        let Some(provider) = config
            .deployment
            .providers
            .iter()
            .find(|provider| provider.provider_id == candidate.provider_id)
        else {
            continue;
        };
        let route = route_for(provider, &candidate.model);
        if let Some(capabilities) = service.catalog_capabilities(&route) {
            snapshot.insert(
                candidate.provider_id.clone(),
                candidate.model.clone(),
                capabilities,
            );
        }
    }
    snapshot
}

/// The `(provider_id, model)` pair the turn runs as its preferred candidate.
///
/// A route's first entry is the preferred candidate. An empty plan cannot be
/// produced by a validated configuration, so it is reported as a configuration
/// failure rather than guessed at.
fn route_selection(
    agent: &AgentId,
    route: Option<&RoutePlan>,
    config: &rsia_core::config::ResolvedConfig,
) -> Result<(String, String), TurnContextError> {
    let Some(route) = route else {
        return select_model(config);
    };
    let Some(first) = route.entries.first() else {
        return Err(ConfigError::invalid(
            format!("agents.{agent}.route"),
            "the frozen route plan has no candidates",
        )
        .into());
    };
    Ok((
        first.candidate.provider_id.clone(),
        first.candidate.model.clone(),
    ))
}

/// The clock's instant as the model-limit cache's millisecond key.
fn clock_millis(timestamp: Timestamp) -> u64 {
    u64::try_from(timestamp.as_millis()).unwrap_or(0)
}

/// The catalog cache key for one published provider/model pair.
fn route_for(provider: &ProviderConfig, model: &str) -> ModelRoute {
    ModelRoute::new(
        &provider.provider_id,
        &provider.base_url,
        model,
        provider.secret_ref.as_deref(),
    )
}

/// Map a `permission_presets.sandbox` value onto the wire enum.
fn parse_sandbox(raw: &str) -> Result<SandboxMode, TurnContextError> {
    SandboxMode::parse(raw).ok_or_else(|| {
        TurnContextError::Config(ConfigError::invalid(
            "permission_presets.sandbox",
            format!("unknown sandbox mode {raw:?}"),
        ))
    })
}

/// Map a `permission_presets.approval` value onto the wire enum.
fn parse_approval(raw: &str) -> Result<ApprovalPolicy, TurnContextError> {
    ApprovalPolicy::parse(raw).ok_or_else(|| {
        TurnContextError::Config(ConfigError::invalid(
            "permission_presets.approval",
            format!("unknown approval policy {raw:?}"),
        ))
    })
}

/// The effective limits an agent's budget override names, without usage.
///
/// A zero field means "no limit". When the override omits `wall_time_ms`,
/// `default_wall_time_ms` supplies the turn-level fuse.
fn budget_from_override(
    overrides: Option<&rsia_core::config::BudgetOverride>,
    default_wall_time_ms: Option<u64>,
) -> Budget {
    let mut budget = Budget {
        wall_time_ms: default_wall_time_ms.unwrap_or(0),
        ..Budget::default()
    };
    let Some(overrides) = overrides else {
        return budget;
    };
    if let Some(value) = overrides.tokens_in {
        budget.tokens_in = value;
    }
    if let Some(value) = overrides.tokens_out {
        budget.tokens_out = value;
    }
    if let Some(value) = overrides.wall_time_ms {
        budget.wall_time_ms = value;
    }
    if let Some(value) = overrides.tool_calls {
        budget.tool_calls = value;
    }
    if let Some(value) = overrides.network_bytes {
        budget.network_bytes = value;
    }
    if let Some(value) = overrides.sandbox_fuel {
        budget.sandbox_fuel = value;
    }
    if let Some(value) = overrides.sandbox_memory_bytes {
        budget.sandbox_memory_bytes = value;
    }
    if let Some(value) = overrides.cost_micros {
        budget.cost_micros = value;
    }
    budget
}

/// The configured tool-round limit, defaulting to unlimited.
fn resolve_max_tool_rounds(raw: Option<u32>) -> Result<u32, ConfigError> {
    let value = raw.unwrap_or(DEFAULT_MAX_TOOL_ROUNDS);
    if value > MAX_TOOL_ROUNDS_CEILING {
        return Err(ConfigError::invalid(
            "max_tool_rounds",
            format!("{value} exceeds the ceiling {MAX_TOOL_ROUNDS_CEILING}"),
        ));
    }
    Ok(value)
}

/// Render the pinned generation's roots for the runtime snapshot.
///
/// The primary root comes first, then the rest by path; each entry is
/// `path (rw|ro)` with `, primary` on the primary root.
fn runtime_roots(roots: &[WorkspaceRoot]) -> Vec<String> {
    let mut ordered: Vec<&WorkspaceRoot> = roots.iter().collect();
    ordered.sort_by(|left, right| {
        right
            .primary
            .cmp(&left.primary)
            .then_with(|| left.path.cmp(&right.path))
    });
    ordered
        .into_iter()
        .map(|root| {
            let mode = match root.mode {
                RootMode::Rw => "rw",
                RootMode::Ro => "ro",
            };
            if root.primary {
                format!("{} ({mode}, primary)", root.path.display())
            } else {
                format!("{} ({mode})", root.path.display())
            }
        })
        .collect()
}

/// The paths a group prompt shows instead of the host paths (spec 110.2 §3.3).
///
/// A `read_only` scope that pins a shared directory says so by pinning the
/// turn's cwd; every other group scope reports the workspace. Neither case
/// carries the absolute path, so a group prompt cannot learn a host location.
fn group_path_display(scope: Option<&GroupToolScope>) -> GroupPathDisplay {
    let label = match scope {
        Some(scope) if scope.cwd.is_some() => "(shared)",
        _ => "(workspace)",
    };
    GroupPathDisplay {
        cwd: label.to_string(),
        roots: vec![label.to_string()],
    }
}

/// A parent scope narrowed to the child's preset.
///
/// A child that runs a narrower preset than its parent keeps only the
/// capabilities both grant. The posture, roots, cwd, and allow-list are
/// untouched, so the inherited scope can never widen the child.
fn inherited_scope(
    mut scope: GroupToolScope,
    preset: &[rsia_extension::Capability],
    allowed: Option<&Vec<ToolId>>,
) -> GroupToolScope {
    scope
        .capabilities
        .retain(|capability| preset.contains(capability));
    if let Some(allowed) = allowed {
        // A child is granted only the tools its parent's delegation named.
        // When the inherited posture had no allow-list, the child's list
        // becomes one, which is strictly narrower than the preset.
        scope.allowed_tools = Some(match scope.allowed_tools.take() {
            Some(inherited) => inherited
                .into_iter()
                .filter(|id| allowed.contains(id))
                .collect(),
            None => allowed.clone(),
        });
    }
    scope
}

/// Whether an inherited scope still fits the child's workspace roots.
///
/// A path that cannot be canonicalized falls back to its own spelling, so a
/// missing directory is judged by its lexical location; a path outside every
/// root fails closed.
fn inherited_scope_fits(scope: &GroupToolScope, roots: &[WorkspaceRoot]) -> bool {
    let within = |path: &Path| {
        let candidate = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        roots.iter().any(|root| {
            let root_path = std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone());
            path_within(&root_path, &candidate)
        })
    };
    scope.roots.iter().all(|root| within(&root.path)) && scope.cwd.as_deref().is_none_or(within)
}

/// The milliseconds a channel approval waits for one configured value.
///
/// Zero and an absent value take the 300-second channel default; every other
/// value is clamped to the documented `1..=3600` seconds.
fn channel_timeout_ms(secs: Option<u64>) -> u64 {
    match secs.filter(|secs| *secs > 0) {
        Some(secs) => secs
            .clamp(1, MAX_APPROVAL_TIMEOUT_SECS)
            .saturating_mul(1000),
        None => DEFAULT_APPROVAL_TIMEOUT_SECS.saturating_mul(1000),
    }
}

/// Rewrites a tool snapshot's `shell.exec` text for the operator's foreground
/// budget (spec 52.4 §2.1 item 5) and sticky switch (spec 52.6 §3 rule 11).
///
/// The persistent builtin provider builds every spec for the default budget
/// and sticky off; an operator who sets `0`, a custom budget, or sticky reuse
/// gets the matching description and `cwd` field description, so the frozen
/// snapshot agrees with the turn's frozen-table check.
fn patch_shell_exec_text(tools: &mut [ToolSpec], budget: Option<u64>, sticky: bool) {
    if !sticky && budget == Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS) {
        return;
    }
    let patched = rsia_core::tools::shell::shell_exec_spec_with_default_handoff(budget, sticky);
    for spec in tools {
        if spec.id.as_str() == rsia_core::tools::shell::SHELL_EXEC_ID {
            spec.description.clone_from(&patched.description);
            spec.schema.clone_from(&patched.schema);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_core::config::BudgetOverride;
    use rsia_core::context::turn_context::TurnContextError as CoreTurnContextError;
    use rsia_protocol::{ErrorCode, SessionId};
    use rsia_runtime::{DEFAULT_MAX_TOOL_ROUNDS, DEFAULT_TURN_WALL_TIME_MS};

    use super::{
        TurnContextError, TurnGate, budget_from_override, channel_timeout_ms,
        patch_shell_exec_text, resolve_max_tool_rounds,
    };

    #[test]
    fn the_snapshot_description_states_the_operators_own_budget() {
        let default_spec = rsia_core::tools::shell::shell_exec_spec();
        let mut custom = rsia_core::tools::builtin_tool_specs();
        patch_shell_exec_text(&mut custom, Some(400), false);
        let shell = custom
            .iter()
            .find(|spec| spec.id.as_str() == rsia_core::tools::shell::SHELL_EXEC_ID)
            .expect("shell.exec is a builtin");
        assert!(
            shell.description.contains("400 ms"),
            "{}",
            shell.description
        );
        assert_eq!(
            shell.description,
            rsia_core::tools::shell::shell_exec_spec_with_default_handoff(Some(400), false)
                .description
        );

        let mut off = rsia_core::tools::builtin_tool_specs();
        patch_shell_exec_text(&mut off, None, false);
        let shell = off
            .iter()
            .find(|spec| spec.id.as_str() == rsia_core::tools::shell::SHELL_EXEC_ID)
            .expect("shell.exec is a builtin");
        assert!(
            !shell.description.contains("default window"),
            "{}",
            shell.description
        );
        assert_eq!(
            shell.description,
            rsia_core::tools::shell::shell_exec_spec_with_default_handoff(None, false).description
        );

        let mut untouched = rsia_core::tools::builtin_tool_specs();
        patch_shell_exec_text(
            &mut untouched,
            Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS),
            false,
        );
        let shell = untouched
            .iter()
            .find(|spec| spec.id.as_str() == rsia_core::tools::shell::SHELL_EXEC_ID)
            .expect("shell.exec is a builtin");
        assert_eq!(shell.description, default_spec.description);
    }

    #[test]
    fn the_snapshot_text_follows_the_sticky_switch() {
        let mut sticky = rsia_core::tools::builtin_tool_specs();
        patch_shell_exec_text(
            &mut sticky,
            Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS),
            true,
        );
        let shell = sticky
            .iter()
            .find(|spec| spec.id.as_str() == rsia_core::tools::shell::SHELL_EXEC_ID)
            .expect("shell.exec is a builtin");
        let expected = rsia_core::tools::shell::shell_exec_spec_with_default_handoff(
            Some(rsia_core::config::DEFAULT_FOREGROUND_BUDGET_MS),
            true,
        );
        assert_eq!(shell.description, expected.description);
        assert_eq!(
            shell.schema, expected.schema,
            "the `cwd` field description flips with the switch"
        );
        assert!(
            shell.description.contains("Within one turn"),
            "{}",
            shell.description
        );
    }

    #[test]
    fn a_channel_timeout_is_clamped_and_zero_means_the_default() {
        assert_eq!(channel_timeout_ms(Some(1)), 1_000);
        assert_eq!(channel_timeout_ms(Some(3600)), 3_600_000);
        assert_eq!(channel_timeout_ms(Some(25)), 25_000);
        assert_eq!(channel_timeout_ms(Some(0)), 300_000);
        assert_eq!(channel_timeout_ms(None), 300_000);
        assert_eq!(channel_timeout_ms(Some(99_999)), 3_600_000);
    }

    #[test]
    fn a_missing_round_limit_means_unlimited() {
        assert_eq!(
            resolve_max_tool_rounds(None).expect("the default is valid"),
            DEFAULT_MAX_TOOL_ROUNDS
        );
        assert_eq!(DEFAULT_MAX_TOOL_ROUNDS, 0);
        assert_eq!(resolve_max_tool_rounds(Some(0)).expect("zero is valid"), 0);
    }

    #[test]
    fn a_round_limit_above_the_ceiling_is_a_config_error() {
        let error = resolve_max_tool_rounds(Some(10_001)).expect_err("the ceiling rejects it");
        assert_eq!(error.field.as_deref(), Some("max_tool_rounds"));
    }

    #[test]
    fn a_turn_budget_defaults_its_wall_clock_but_an_explicit_zero_stays_unlimited() {
        let defaulted = budget_from_override(None, Some(DEFAULT_TURN_WALL_TIME_MS));
        assert_eq!(defaulted.wall_time_ms, 7_200_000);

        let unlimited = budget_from_override(
            Some(&BudgetOverride {
                wall_time_ms: Some(0),
                ..BudgetOverride::default()
            }),
            Some(DEFAULT_TURN_WALL_TIME_MS),
        );
        assert_eq!(unlimited.wall_time_ms, 0);
        assert_eq!(budget_from_override(None, None).wall_time_ms, 0);
    }

    #[test]
    fn a_missing_provider_or_model_is_a_config_error() {
        for error in [
            CoreTurnContextError::ProviderConfigNotFound,
            CoreTurnContextError::ModelNotFound,
        ] {
            let object = TurnContextError::Core(error).to_error_object();
            assert_eq!(object.code_enum(), ErrorCode::ConfigInvalid);
        }
    }

    #[test]
    fn a_second_begin_conflicts_and_drop_releases_the_slot() {
        let gate = Arc::new(TurnGate::new());
        let session = SessionId::new();
        let lease = gate.begin(session).expect("first begin");
        assert!(gate.is_open(session));
        assert!(matches!(
            gate.begin(session),
            Err(TurnContextError::Conflict { .. })
        ));
        drop(lease);
        assert!(!gate.is_open(session));
        assert!(gate.begin(session).is_ok());
    }
}
