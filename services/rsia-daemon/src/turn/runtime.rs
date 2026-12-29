//! The owned turn bundle the `turn.start` handler and `run_turn` share
//! (spec 38 §3).
//!
//! The bundle is a plain struct of `Arc`s: it names every effect a turn needs
//! without holding `DaemonShared`, so the handler can build it at startup and
//! a spawned turn task can keep it alive after the request returns.

use std::sync::{Arc, OnceLock};

use rsia_core::EventStore;
use rsia_core::sandbox::SandboxService;
use rsia_core::tools::fs::WriteLocks;
use rsia_core::turn::{Clock, IdSource, TurnMeter};
use rsia_extension::ClientEnv;
use rsia_protocol::ProtocolVersion;
use rsia_provider::secret::SecretStore;
use rsia_storage::registry::Registry;
use rsia_storage::{JsonlEventStore, SqliteIdempotencyStore, SqliteIndex};

use crate::approval::ApprovalHub;
use crate::client_env::ClientEnvStore;
use crate::log::DaemonLog;
use crate::mcp::McpHost;
use crate::permissions::PermissionService;
use crate::publication::ConfigService;
use crate::session_events::SessionEventWriter;
use crate::todo::TodoWriteStore;
use crate::turn::active::ActiveTurnRegistry;
use crate::turn::compaction::CompactionService;
use crate::turn::inputs::SessionInputQueue;
use crate::turn::route::RouteCooldowns;
use crate::turn::session_meter::SessionMeterService;
use crate::turn::session_warning::SessionWarningTracker;
use crate::turn::shell_sessions::DaemonShellSessions;
use crate::turn_context::TurnContextService;
use crate::workspace_lease::WorkspaceLeases;

/// The sink told when a tool call is denied because no approver is routed.
pub trait ApprovalDeniedSink: Send + Sync {
    /// Report one denied call in `session`.
    fn denied(&self, session: rsia_protocol::SessionId);
}

/// Everything one turn needs that outlives the request.
pub struct TurnRuntime {
    /// Turn start: the single-open-turn gate and the frozen context build.
    pub context: Arc<TurnContextService>,
    /// The authoritative session log.
    pub events: Arc<dyn EventStore>,
    /// The concrete session log store, for the read-only approval-history scan.
    ///
    /// Invariant: this aliases the `JsonlEventStore` behind `events`, so a
    /// replayed session log is exactly the log every other reader sees.
    pub event_log: Arc<JsonlEventStore>,
    /// The session-scoped model override projection (p60.19).
    pub session_models: Arc<crate::session_model::SessionModelOverrides>,
    /// The session-scoped effort override projection (p60.20).
    pub session_efforts: Arc<crate::session_effort::SessionEffortOverrides>,
    /// The process-wide append path; the one writer of `events`.
    pub writer: Arc<SessionEventWriter>,
    /// The session-scoped todo store shared by every turn.
    pub todo: Arc<TodoWriteStore>,
    /// The session-scoped goal store shared by every turn.
    pub goal: Arc<crate::goal::GoalStore>,
    /// Sessions, agents, and workspaces.
    pub registry: Arc<dyn Registry>,
    /// The read index rows a turn updates.
    pub index: Arc<SqliteIndex>,
    /// Per-turn usage accumulation.
    pub meter: Arc<TurnMeter>,
    /// Candidate cooldowns shared by every turn, so a failing endpoint is
    /// skipped until its deadline passes (p124 §3 rule 14).
    pub route_cooldowns: Arc<RouteCooldowns>,
    /// Session-level usage across turns and its `turns.usage_json` projection.
    pub session_meter: Arc<SessionMeterService>,
    /// In-memory `session.warning` dedupe state.
    pub session_warnings: Arc<SessionWarningTracker>,
    /// Replayed receipts for `turn.start`.
    pub idempotency: Arc<SqliteIdempotencyStore>,
    /// The published configuration, including the provider instance built from
    /// the same publication.
    pub config: Arc<ConfigService>,
    /// The turn loop's only time source.
    pub clock: Arc<dyn Clock>,
    /// The turn loop's only message-identifier source.
    pub ids: Arc<dyn IdSource>,
    /// The process log.
    pub log: Arc<DaemonLog>,
    /// The provider credential source a turn resolves its `secret_ref` from.
    pub secrets: Arc<dyn SecretStore>,
    /// Refreshes OAuth token bundles with single-flight per provider.
    pub oauth: Arc<rsia_provider::oauth::OAuthTokenManager>,
    /// The in-flight turns `turn.cancel` and `session.cancel` reach.
    pub active: Arc<ActiveTurnRegistry>,
    /// The version every notification declares.
    pub protocol_version: ProtocolVersion,
    /// The approval hub `approval.respond` and the tool loop share.
    pub approvals: Arc<ApprovalHub>,
    /// The process-wide permission-rule service every turn evaluates through.
    pub permissions: Arc<PermissionService>,
    /// The process connection registry for control-path delivery.
    pub connections: Arc<crate::connection::ConnectionSenders>,
    /// The attachment hub every committed event is announced through.
    pub attachment_hub: Arc<crate::attachment_hub::AttachmentHub>,
    /// The single-flight compaction service every turn shares.
    pub compaction: Arc<CompactionService>,
    /// The sandbox probe service each turn prepares once before its loop.
    pub sandbox: Arc<SandboxService>,
    /// The recorded host processes this daemon started.
    pub host_processes: Arc<rsia_core::process::identity::IdentityRegistry>,
    /// The daemon-held process session registry every turn scopes (spec 52.7
    /// §3 rule 10).
    pub shell_sessions: Arc<DaemonShellSessions>,
    /// The per-session proxy a `proxy` egress turn reaches.
    pub sandbox_proxy: Arc<crate::sandbox_proxy::SandboxProxyRegistry>,
    /// The daemon's cross-session write lease adapter.
    pub leases: Arc<WorkspaceLeases>,
    /// The process-wide per-file lock table every turn shares.
    pub write_locks: Arc<WriteLocks>,
    /// The process-wide delegation supervisor, created on first use.
    pub subagent: OnceLock<Arc<crate::subagent::SubagentSupervisor>>,
    /// The process MCP host every turn snapshots and dispatches through.
    pub mcp: Arc<McpHost>,
    /// Notified when a tool call is denied because no approver is routed.
    pub approval_denied: std::sync::OnceLock<Arc<dyn ApprovalDeniedSink>>,
    /// The cron service, once the daemon has built it.
    pub cron: std::sync::OnceLock<std::sync::Weak<crate::cron::CronService>>,
    /// Attachment validation and blob reads for `turn.start`.
    pub attachments: Arc<dyn crate::attachment::AttachmentService>,
    /// The context's blob reader, over the same attachment service.
    pub blob_reader: Arc<crate::attachment::AttachmentBlobReader>,
    /// Input submitted while a turn was open, per session (spec 145).
    pub inputs: Arc<SessionInputQueue>,
    /// The per-session client environment snapshots (spec 246).
    pub client_env: Arc<ClientEnvStore>,
    /// The goal round driver's view of [`Self::inputs`]. Startup installs a
    /// probe over the same queue; tests may set their own.
    pub queued_input: OnceLock<Arc<dyn crate::goal::QueuedInput>>,
}

impl TurnRuntime {
    /// The client environment snapshot `session` was created with, if any.
    #[must_use]
    pub fn client_env_for(&self, session: rsia_protocol::SessionId) -> Option<ClientEnv> {
        self.client_env.get(session)
    }

    /// The sandbox configuration `session` was created with, or the process
    /// default when its row carries no snapshot.
    ///
    /// # Errors
    ///
    /// Returns the registry failure when the session row is missing or its
    /// stored snapshot no longer parses. A corrupt snapshot fails closed rather
    /// than falling back to the process default.
    pub fn sandbox_config_for(
        &self,
        session: rsia_protocol::SessionId,
    ) -> Result<rsia_core::sandbox::SandboxConfig, rsia_storage::registry::RegistryError> {
        self.registry
            .session_sandbox_or(session, self.sandbox.config())
    }

    /// The sandbox service `session` runs under: the process service when its
    /// row carries no snapshot, a child for its own config otherwise.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::sandbox_config_for`].
    pub fn sandbox_for(
        &self,
        session: rsia_protocol::SessionId,
    ) -> Result<Arc<SandboxService>, rsia_storage::registry::RegistryError> {
        // No frozen policy snapshot is produced at turn start yet (spec 309
        // §1.6 P-4), so the process-level caller fails closed to `scoped`.
        self.sandbox_for_scope(session, rsia_protocol::security::ReadScope::Scoped)
    }

    /// The sandbox service `session` runs under with `read_scope` injected.
    ///
    /// # Errors
    ///
    /// Returns the same failures as [`Self::sandbox_config_for`].
    pub fn sandbox_for_scope(
        &self,
        session: rsia_protocol::SessionId,
        read_scope: rsia_protocol::security::ReadScope,
    ) -> Result<Arc<SandboxService>, rsia_storage::registry::RegistryError> {
        let config = self.sandbox_config_for(session)?;
        Ok(self.sandbox.for_config_with_read_scope(&config, read_scope))
    }

    /// The process-wide delegation supervisor, created on first use.
    ///
    /// The `Arc` cycle with the runtime is deliberate: both live for the
    /// process, and the supervisor needs the runtime to spawn child jobs.
    #[must_use]
    pub fn subagent(self: &Arc<Self>) -> Arc<crate::subagent::SubagentSupervisor> {
        Arc::clone(
            self.subagent.get_or_init(|| {
                Arc::new(crate::subagent::SubagentSupervisor::new(Arc::clone(self)))
            }),
        )
    }
}
