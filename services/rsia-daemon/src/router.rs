//! The method router and the per-connection handler seam.
//!
//! The router's universe is [`Method::ALL`]. Every catalog name is present in
//! the map from the moment it is built, so dispatch can tell three cases apart
//! before any parameter work happens: a name outside the catalog, a catalog
//! name whose handler is still the sentinel, and a wired handler.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Instant;

use rsia_core::sandbox::SandboxService;
use rsia_core::tools::policy::CancelCause;
use rsia_protocol::{
    AttachmentId, Capability, ConnectionSlots, DomainError, ErrorCode, ErrorObject,
    MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION, Method, Outgoing, ProtocolVersion, SessionId,
    split_reserved,
};
use rsia_provider::oauth::OAuthTokenManager;
use rsia_storage::{DataPaths, SqliteIndex};
use serde_json::Value;
use tokio::sync::{mpsc, watch};

use crate::activity::{ConnectionActivity, InFlight};
use crate::approval::ApprovalHub;
use crate::attachment_hub::AttachmentHub;
use crate::connection::{ConnectionSenders, NotificationQueue};
use crate::handlers::{
    CapabilitiesHandler, ClientCapabilitiesHandler, HealthHandler, SecurityStatusHandler,
};
use crate::log::DaemonLog;
use crate::provider_test::ProviderTestHandler;
use crate::publication::ConfigService;
use crate::shell_user::UserShellRuns;
use crate::sync::lock;
use crate::turn::{SessionCancelHandler, TurnCancelHandler, TurnRuntime, TurnStartHandler};
use crate::write_authorization::WriteAuthorizationService;

/// The result a handler produces.
pub type HandlerFuture<'a> = Pin<Box<dyn Future<Output = Result<Value, ErrorObject>> + Send + 'a>>;

/// One method implementation.
pub trait Handler: Send + Sync {
    /// Run the method. Parameters are already validated and canonical.
    fn handle<'a>(
        &'a self,
        params: Value,
        meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a>;
}

/// Envelope metadata a command handler may need.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RequestMeta {
    /// The command's idempotency key, when one was supplied.
    pub idempotency_key: Option<String>,
    /// Whether this request arrived on the same-uid Unix socket.
    ///
    /// The connection owns this fact and the dispatch path copies it here. A
    /// future remote transport leaves it `false`; direct handler calls default
    /// to `false`, which is the fail-closed value.
    pub local_operator: bool,
}

/// The process state every handler reads.
///
/// It is a read-only projection of startup: no new persistence format and no
/// mutable daemon state beyond the shutdown channel.
pub struct DaemonShared {
    /// Every path under the data root.
    pub paths: DataPaths,
    /// When the daemon reached its accept loop, for `uptime_ms`.
    pub started_at: Instant,
    /// The protocol version this daemon speaks.
    pub protocol_version: ProtocolVersion,
    /// The shared index handle.
    pub index: Arc<SqliteIndex>,
    /// The registry, absent when it could not be opened at startup.
    pub registry: Option<Arc<dyn rsia_storage::registry::Registry>>,
    /// Sends `true` when shutdown begins.
    pub shutdown: watch::Sender<bool>,
    /// The process log; handler failures go here rather than to stderr.
    pub log: Arc<DaemonLog>,
    /// The published configuration this process serves.
    pub config: Arc<ConfigService>,
    /// Builds a provider for one probe without touching the published set.
    pub provider_builder: Arc<rsia_provider::ProviderBuilder>,
    /// Replays `provider.test` results for ten minutes.
    pub provider_test_cache: Arc<crate::provider_test::TestCache>,
    /// The write leases held by the sessions this process serves.
    pub workspace_leases: Arc<crate::workspace_lease::WorkspaceLeases>,
    /// The workspace write authorization store the write gate evaluates,
    /// absent when the registry could not be opened at startup.
    pub write_authorizations: Option<Arc<WriteAuthorizationService>>,
    /// The turn loop's process-wide dependencies, absent when the registry
    /// could not be opened at startup.
    pub turn: Option<Arc<TurnRuntime>>,
    /// The emergency stop state and its serialized writes.
    pub estop: Arc<crate::estop::EstopService>,
    /// The startup sandbox probe and its cached status.
    pub sandbox: Arc<SandboxService>,
    /// The per-session proxy a `proxy` egress turn reaches.
    pub sandbox_proxy: Arc<crate::sandbox_proxy::SandboxProxyRegistry>,
    /// The secret backend every handler reads references from.
    pub secrets: Arc<dyn rsia_provider::secret::SecretStore>,
    /// Refreshes OAuth token bundles and holds the per-provider flight locks.
    pub oauth: Arc<OAuthTokenManager>,
    /// The outbound queue of every live connection.
    pub connections: Arc<ConnectionSenders>,
    /// The attachment hub every committed event is announced through.
    pub attachment_hub: Arc<AttachmentHub>,
    /// The process MCP host.
    pub mcp: Arc<crate::mcp::McpHost>,
    /// The channel runtime, absent when channels are not configured.
    pub channel: Option<Arc<crate::channel::service::ChannelService>>,
    /// The cron runtime, absent when the process has no registry.
    pub cron: Option<Arc<crate::CronService>>,
}

/// Build the process state unit tests read, with no provider configured.
///
/// Its attachment hub is delivery-only: no `SessionEventWriter` is installed,
/// so closing a hub attachment panics by design, and dispatching
/// `session.attach` cannot append `attachment.opened`. A test that creates a
/// hub attachment through a served connection, or closes one, must build the
/// shared state with [`test_shared_with_hub`] and a hub that has a writer
/// installed, or use the `method_fixture` harness.
#[cfg(test)]
pub(crate) fn test_shared(
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    shutdown: watch::Sender<bool>,
    log: Arc<DaemonLog>,
) -> DaemonShared {
    test_shared_with(paths, index, shutdown, log, None)
}

/// Build the process state unit tests read with an optional registry.
///
/// Its hub is the delivery-only hub [`test_shared`] describes; use
/// [`test_shared_with_hub`] when the test closes an attachment.
#[cfg(test)]
pub(crate) fn test_shared_with(
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    shutdown: watch::Sender<bool>,
    log: Arc<DaemonLog>,
    registry: Option<Arc<dyn rsia_storage::registry::Registry>>,
) -> DaemonShared {
    let attachment_hub = Arc::new(AttachmentHub::new(
        crate::config::DAEMON_PROTOCOL_VERSION,
        Arc::new(rsia_core::turn::SystemClock),
        Arc::clone(&log),
    ));
    test_shared_with_hub(paths, index, shutdown, log, registry, attachment_hub)
}

/// Build the process state unit tests read with a caller-supplied attachment
/// hub.
///
/// Pass a hub with an installed `SessionEventWriter` when a served connection
/// may attach or close an attachment; a writer-less hub panics by design when
/// it closes one.
#[cfg(test)]
pub(crate) fn test_shared_with_hub(
    paths: DataPaths,
    index: Arc<SqliteIndex>,
    shutdown: watch::Sender<bool>,
    log: Arc<DaemonLog>,
    registry: Option<Arc<dyn rsia_storage::registry::Registry>>,
    attachment_hub: Arc<AttachmentHub>,
) -> DaemonShared {
    let workspace_leases = Arc::new(crate::workspace_lease::WorkspaceLeases::new(
        Arc::clone(&index),
        Arc::new(rsia_core::turn::SystemClock),
    ));
    let sandbox = Arc::new(SandboxService::for_test(
        rsia_core::sandbox::SandboxConfig::default(),
        rsia_core::sandbox::SandboxPaths {
            data_root: paths.root.clone(),
            socket: paths.socket.clone(),
        },
        rsia_core::sandbox::detect_platform(&rsia_core::sandbox::PlatformFacts::system()),
    ));
    let provider_builder = Arc::new(rsia_provider::ProviderBuilder {
        transport: Arc::new(
            rsia_provider::reqwest_transport::ReqwestTransport::new()
                .expect("the test HTTP client builds"),
        ),
        diagnostics: Arc::new(rsia_provider::diagnostics::NoDiagnostics),
        limits_observer: None,
    });
    let mcp = crate::mcp::McpHost::inactive(Arc::clone(&log));
    let estop = Arc::new(crate::estop::EstopService::new(
        Arc::clone(&index),
        Arc::new(rsia_core::turn::SystemClock),
    ));
    // `turn` is always `None` in this state, so no write gate reads this
    // service and a router test cannot reach a second live store: the handler
    // registered below is the only owner of this instance.
    let write_authorizations = registry.as_ref().map(|registry| {
        Arc::new(WriteAuthorizationService::open(
            &paths,
            Arc::clone(registry),
            Arc::new(rsia_core::turn::SystemClock),
        ))
    });
    let config = Arc::new(ConfigService::open(crate::publication::ConfigServiceDeps {
        paths: paths.clone(),
        store: Arc::clone(&index) as Arc<dyn crate::publication::PublicationStore>,
        registry: None,
        builder: Arc::clone(&provider_builder) as Arc<dyn crate::publication::ProviderFactory>,
        clock: Arc::new(rsia_core::turn::SystemClock),
        log: Arc::clone(&log),
        env: Arc::new(std::collections::BTreeMap::new()),
        writer: Arc::new(rsia_storage::paths::PlatformFs),
    }));
    DaemonShared {
        paths,
        started_at: Instant::now(),
        protocol_version: crate::config::DAEMON_PROTOCOL_VERSION,
        index,
        registry,
        shutdown,
        log,
        config,
        provider_builder,
        provider_test_cache: Arc::new(crate::provider_test::TestCache::new()),
        workspace_leases,
        write_authorizations,
        turn: None,
        estop,
        sandbox,
        sandbox_proxy: Arc::new(crate::sandbox_proxy::SandboxProxyRegistry::new(Arc::new(
            rsia_core::sandbox::NoopAudit,
        ))),
        secrets: Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
        oauth: Arc::new(OAuthTokenManager::disabled()),
        connections: Arc::new(ConnectionSenders::new()),
        attachment_hub,
        mcp,
        channel: None,
        cron: None,
    }
}

/// One accepted connection's outward-facing and internal state.
pub struct ConnectionContext {
    /// The connection's stable identifier.
    pub id: u64,
    /// The queue carrying this connection's notifications.
    pub outbound: NotificationQueue,
    activity: Arc<ConnectionActivity>,
    attachments: Mutex<ConnectionSlots>,
    attachments_issued: Mutex<crate::session::ConnectionAttachments>,
    /// The session this connection may start turns on.
    ///
    /// v1 keeps one active session per connection. `session.attach` (p69)
    /// allows several read-only attachments, but the command path needs a
    /// single unambiguous session for `turn.start`, so a second attach to a
    /// different session is refused rather than silently replacing the first.
    active_session: Mutex<Option<SessionId>>,
    /// The capabilities this connection advertised through `client.capabilities`.
    capabilities: Mutex<BTreeSet<Capability>>,
    /// The connection's at-most-one active user shell run.
    user_shell: Arc<UserShellRuns>,
    /// The connection's raw writer channel, when the transport has one.
    frame: Option<mpsc::Sender<Outgoing>>,
    /// Whether this connection is the same-uid local operator socket.
    local_operator: bool,
}

impl ConnectionContext {
    /// A context with no in-flight request, no attachment, and no session.
    pub fn new(id: u64, outbound: NotificationQueue) -> Self {
        Self {
            id,
            outbound,
            activity: ConnectionActivity::new(),
            attachments: Mutex::new(ConnectionSlots::new(MAX_ACTIVE_ATTACHMENTS_PER_CONNECTION)),
            attachments_issued: Mutex::new(crate::session::ConnectionAttachments::default()),
            active_session: Mutex::new(None),
            capabilities: Mutex::new(BTreeSet::new()),
            user_shell: Arc::new(UserShellRuns::new()),
            frame: None,
            local_operator: false,
        }
    }

    /// Mark this connection as the same-uid local operator socket.
    #[must_use]
    pub fn with_local_operator(mut self) -> Self {
        self.local_operator = true;
        self
    }

    /// Whether this connection is the same-uid local operator socket.
    #[must_use]
    pub fn is_local_operator(&self) -> bool {
        self.local_operator
    }

    /// Attach the connection's raw writer channel.
    ///
    /// Control frames use it only when the attachment's ordered queue is
    /// already closed.
    #[must_use]
    pub fn with_frame_writer(mut self, frame: mpsc::Sender<Outgoing>) -> Self {
        self.frame = Some(frame);
        self
    }

    /// The connection's raw writer channel, when the transport has one.
    #[must_use]
    pub fn frame_writer(&self) -> Option<mpsc::Sender<Outgoing>> {
        self.frame.clone()
    }

    /// The connection's single-flight user shell registry.
    #[must_use]
    pub fn user_shell_runs(&self) -> &Arc<UserShellRuns> {
        &self.user_shell
    }

    /// Cancels and joins the connection's active user shell run.
    pub async fn shutdown_user_shell(&self) {
        self.user_shell.shutdown().await;
    }

    /// Bind this connection to `session`, as `session.attach` will.
    ///
    /// The first attach wins; attaching the same session again is idempotent.
    /// v1 has one command slot per connection, so attaching a different
    /// session returns `Conflict_` instead of overwriting the first binding.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Conflict_`] when a different session is already bound.
    pub fn attach_session(&self, session: SessionId) -> Result<(), DomainError> {
        let mut active = lock(&self.active_session);
        match *active {
            Some(current) if current == session => Ok(()),
            Some(current) => Err(DomainError::new(
                ErrorCode::Conflict_,
                "the connection already has an active session",
            )
            .with_details(serde_json::json!({
                "session_id": current.to_string(),
                "requested_session_id": session.to_string()
            }))),
            None => {
                *active = Some(session);
                Ok(())
            }
        }
    }

    /// The session this connection is attached to, if any.
    #[must_use]
    pub fn active_session(&self) -> Option<SessionId> {
        *lock(&self.active_session)
    }

    /// Record the capabilities the connection advertised, accumulating over
    /// repeated `client.capabilities` calls.
    pub fn set_capabilities(&self, accepts: impl IntoIterator<Item = Capability>) {
        lock(&self.capabilities).extend(accepts);
    }

    /// Whether the connection has advertised `capability`.
    #[must_use]
    pub fn has_capability(&self, capability: Capability) -> bool {
        lock(&self.capabilities).contains(&capability)
    }

    /// The queue carrying this connection's notifications.
    #[must_use]
    pub fn outbound_sender(&self) -> NotificationQueue {
        self.outbound.clone()
    }

    /// The activity counters the connection loop and the idle reaper read.
    pub(crate) fn activity(&self) -> &Arc<ConnectionActivity> {
        &self.activity
    }

    /// Mark the start of a request; the returned guard ends it on drop.
    pub fn begin_request(&self) -> InFlight {
        self.activity.request_started()
    }

    /// Take one attachment slot, or fail with `Conflict_` at the connection cap.
    pub fn open_attachment(&self) -> Result<(), DomainError> {
        let mut slots = lock(&self.attachments);
        slots.try_acquire()?;
        self.activity.attachment_opened();
        Ok(())
    }

    /// Release one attachment slot. Returns false when none was held.
    pub fn close_attachment(&self) -> bool {
        let released = lock(&self.attachments).release();
        if released {
            self.activity.attachment_closed();
        }
        released
    }

    /// Take one slot and record `id`; the caller must release it on failure.
    ///
    /// # Errors
    ///
    /// [`ErrorCode::Conflict_`] at the connection's attachment cap.
    pub fn reserve_attachment(&self, id: AttachmentId) -> Result<(), DomainError> {
        if !lock(&self.attachments_issued).record(id) {
            return Ok(());
        }
        if let Err(error) = self.open_attachment() {
            lock(&self.attachments_issued).take(id);
            return Err(error);
        }
        Ok(())
    }

    /// Release the slot for `id`, if this connection issued it.
    pub fn release_attachment(&self, id: AttachmentId) -> bool {
        if lock(&self.attachments_issued).take(id) {
            self.close_attachment()
        } else {
            false
        }
    }

    /// Release every issued id whose hub attachment no longer exists.
    ///
    /// A hub-initiated close removes the hub slot without touching this
    /// connection's reservation, so the next attach reconciles before taking a
    /// new slot. Live attachments stay reserved.
    pub fn release_stale_attachments(&self, hub: &AttachmentHub) {
        let stale = {
            let issued = lock(&self.attachments_issued);
            issued.stale(|id| hub.contains(id))
        };
        for id in stale {
            self.release_attachment(id);
        }
    }
}

/// The per-process method registry.
pub struct Router {
    methods: BTreeMap<&'static str, Arc<dyn Handler>>,
    sentinel: Arc<dyn Handler>,
    approval_hub: Option<Arc<ApprovalHub>>,
    connections: Arc<ConnectionSenders>,
    attachment_hub: Arc<AttachmentHub>,
}

impl Router {
    /// Fill every catalog name, wiring the read-only methods and
    /// `turn.start` when the runtime exists, and leaving the rest on the
    /// `NotImplemented` sentinel.
    pub fn from_catalog(shared: Arc<DaemonShared>) -> Self {
        let sentinel: Arc<dyn Handler> = Arc::new(NotImplementedHandler);
        let approval_hub = shared.turn.as_ref().map(|turn| Arc::clone(&turn.approvals));
        let mut methods = BTreeMap::new();
        for method in Method::ALL {
            methods.insert(method.name, Arc::clone(&sentinel));
        }
        methods.insert(
            "daemon.health",
            Arc::new(HealthHandler::new(Arc::clone(&shared))),
        );
        methods.insert(
            "daemon.capabilities",
            Arc::new(CapabilitiesHandler::new(Arc::clone(&shared))),
        );
        methods.insert(
            "security.status",
            Arc::new(SecurityStatusHandler::new(Arc::clone(&shared))),
        );
        methods.insert(
            "security.estop",
            Arc::new(crate::estop::handlers::SecurityEstopHandler::new(
                Arc::clone(&shared),
            )),
        );
        methods.insert(
            "security.resume",
            Arc::new(crate::estop::handlers::SecurityResumeHandler::new(
                Arc::clone(&shared),
            )),
        );
        methods.insert(
            "provider.test",
            Arc::new(ProviderTestHandler::new(Arc::clone(&shared))),
        );
        methods.insert(
            "credential.put",
            Arc::new(crate::credential::CredentialPutHandler::new(Arc::clone(
                &shared,
            ))),
        );
        methods.insert(
            "credential.delete",
            Arc::new(crate::credential::CredentialDeleteHandler::new(Arc::clone(
                &shared,
            ))),
        );
        methods.insert(
            "credential.status",
            Arc::new(crate::credential::CredentialStatusHandler::new(Arc::clone(
                &shared,
            ))),
        );
        methods.insert(
            "log.record",
            Arc::new(crate::log_record::LogRecordHandler::new(Arc::clone(
                &shared.log,
            ))),
        );
        methods.insert(
            "config.status",
            Arc::new(crate::publication::handlers::ConfigStatusHandler::new(
                Arc::clone(&shared),
            )),
        );
        methods.insert(
            "config.get",
            Arc::new(crate::publication::handlers::ConfigGetHandler::new(
                Arc::clone(&shared),
            )),
        );
        methods.insert(
            "config.apply",
            Arc::new(crate::publication::handlers::ConfigApplyHandler::new(
                Arc::clone(&shared),
            )),
        );
        methods.insert(
            "config.models",
            Arc::new(crate::config_models::ConfigModelsHandler::new(Arc::clone(
                &shared,
            ))),
        );
        methods.insert(
            "client.capabilities",
            Arc::new(ClientCapabilitiesHandler::new(
                approval_hub.clone(),
                Arc::clone(&shared.log),
            )),
        );
        let registry = shared.registry.clone();
        methods.insert(
            "workspace.list",
            Arc::new(crate::workspace::WorkspaceListHandler::new(
                registry.clone(),
            )),
        );
        methods.insert(
            "workspace.get",
            Arc::new(crate::workspace::WorkspaceGetHandler::new(registry.clone())),
        );
        methods.insert(
            "workspace.add",
            Arc::new(
                crate::workspace::WorkspaceAddHandler::new(registry.clone()).with_trust_audit(
                    crate::workspace::WorkspaceTrustAudit::new(
                        Arc::clone(&shared.connections),
                        Arc::clone(&shared.log),
                    ),
                ),
            ),
        );
        methods.insert(
            "workspace.update",
            Arc::new(
                crate::workspace::WorkspaceUpdateHandler::new(registry.clone()).with_trust_audit(
                    crate::workspace::WorkspaceTrustAudit::new(
                        Arc::clone(&shared.connections),
                        Arc::clone(&shared.log),
                    ),
                ),
            ),
        );
        methods.insert(
            "workspace.remove",
            Arc::new(crate::workspace::WorkspaceRemoveHandler::new(
                registry.clone(),
            )),
        );
        methods.insert(
            "workspace.reorder",
            Arc::new(crate::workspace::WorkspaceReorderHandler::new(
                registry.clone(),
            )),
        );
        if let Some(write_authorizations) = shared.write_authorizations.as_ref() {
            methods.insert(
                "workspace.write_authorization",
                Arc::new(
                    crate::workspace_write_authorization::WorkspaceWriteAuthorizationHandler::new(
                        registry.clone(),
                        Arc::clone(write_authorizations),
                    )
                    .with_audit(
                        crate::workspace_write_authorization::WorkspaceWriteAuthorizationAudit::new(
                            Arc::clone(&shared.connections),
                            Arc::clone(&shared.log),
                        ),
                    ),
                ),
            );
        }
        methods.insert(
            "agent.list",
            Arc::new(crate::agent::AgentListHandler::new(registry.clone())),
        );
        methods.insert(
            "agent.get",
            Arc::new(crate::agent::AgentGetHandler::new(
                registry.clone(),
                shared.paths.root.clone(),
            )),
        );
        methods.insert(
            "preset.resolve",
            Arc::new(crate::agent::PresetResolveHandler::new(registry.clone())),
        );
        let mut create =
            crate::session::SessionCreateHandler::new(registry.clone(), Arc::clone(&shared.config));
        if let Some(turn) = shared.turn.as_ref() {
            create = create.with_client_env(Arc::clone(&turn.client_env), Arc::clone(&shared.log));
        }
        methods.insert("session.create", Arc::new(create));
        methods.insert(
            "session.list",
            Arc::new(crate::session::SessionListHandler::new(registry.clone())),
        );
        methods.insert(
            "session.detach",
            Arc::new(
                crate::session::SessionDetachHandler::new()
                    .with_attachments(Arc::clone(&shared.attachment_hub)),
            ),
        );
        methods.insert(
            "session.attach",
            Arc::new(crate::session::SessionAttachHandler::new(
                registry.clone(),
                shared.turn.clone(),
            )),
        );
        let mut delete = crate::session::SessionDeleteHandler::new(
            registry.clone(),
            approval_hub.clone(),
            shared
                .turn
                .as_ref()
                .map(|turn| Arc::clone(&turn.permissions)),
            Some(Arc::clone(&shared.sandbox_proxy)),
        )
        .with_attachments(Arc::clone(&shared.attachment_hub));
        if let Some(turn) = shared.turn.as_ref() {
            delete = delete
                .with_inputs(Arc::clone(&turn.inputs))
                .with_client_env(Arc::clone(&turn.client_env))
                .with_write_authorizations(Arc::clone(&turn.write_authorizations));
        }
        methods.insert("session.delete", Arc::new(delete));
        if let Some(turn) = shared.turn.as_ref() {
            methods.insert(
                "session.ui_page",
                Arc::new(crate::ui_page::SessionUiPageHandler::new(
                    registry,
                    Some(Arc::clone(turn)),
                )),
            );
            methods.insert(
                "skills.list",
                Arc::new(crate::skills::SkillsListHandler::new(Arc::clone(&shared))),
            );
            methods.insert(
                "turn.start",
                Arc::new(TurnStartHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "turn.cancel",
                Arc::new(TurnCancelHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "session.cancel",
                Arc::new(SessionCancelHandler::new(
                    Arc::clone(turn),
                    Arc::clone(&shared.workspace_leases),
                )),
            );
            methods.insert(
                "session.model",
                Arc::new(crate::session_model::SessionModelHandler::new(Arc::clone(
                    turn,
                ))),
            );
            methods.insert(
                "session.effort",
                Arc::new(crate::session_effort::SessionEffortHandler::new(
                    Arc::clone(turn),
                )),
            );
            methods.insert(
                "session.goal.get",
                Arc::new(crate::goal::SessionGoalGetHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "session.goal.clear",
                Arc::new(crate::goal::SessionGoalClearHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "approval.respond",
                Arc::new(crate::approval::ApprovalRespondHandler::new(Arc::clone(
                    turn,
                ))),
            );
            methods.insert(
                "approval.rules.list",
                Arc::new(crate::approval::RulesListHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "approval.rules.add",
                Arc::new(crate::approval::RulesAddHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "approval.rules.revoke",
                Arc::new(crate::approval::RulesRevokeHandler::new(Arc::clone(turn))),
            );
            methods.insert(
                "shell.user_exec",
                Arc::new(crate::shell_user::UserShellExecHandler::new(Arc::clone(
                    turn,
                ))),
            );
            methods.insert(
                "shell.user_cancel",
                Arc::new(crate::shell_user::UserShellCancelHandler::new(Arc::clone(
                    turn,
                ))),
            );
        }
        if let Some(channel) = shared.channel.as_ref() {
            let cache = Arc::new(crate::channel::methods::ChannelCommandCache::new());
            methods.insert(
                "channel.status",
                Arc::new(crate::channel::methods::ChannelStatusHandler::new(
                    Arc::clone(channel),
                )),
            );
            methods.insert(
                "channel.bindings",
                Arc::new(crate::channel::methods::ChannelBindingsHandler::new(
                    Arc::clone(channel),
                )),
            );
            methods.insert(
                "channel.pair.pending",
                Arc::new(crate::channel::methods::ChannelPairPendingHandler::new(
                    Arc::clone(channel),
                )),
            );
            methods.insert(
                "channel.pair.approve",
                Arc::new(crate::channel::methods::ChannelPairApproveHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.pair.deny",
                Arc::new(crate::channel::methods::ChannelPairDenyHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.unbind",
                Arc::new(crate::channel::methods::ChannelUnbindHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.bindings.set_memory",
                Arc::new(
                    crate::channel::methods::ChannelBindingSetMemoryHandler::new(
                        Arc::clone(channel),
                        Arc::clone(&cache),
                    ),
                ),
            );
            methods.insert(
                "channel.bindings.set_tools",
                Arc::new(crate::channel::methods::ChannelBindingSetToolsHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.member.list",
                Arc::new(crate::channel::methods::ChannelMemberListHandler::new(
                    Arc::clone(channel),
                )),
            );
            methods.insert(
                "channel.member.add",
                Arc::new(crate::channel::methods::ChannelMemberAddHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.member.remove",
                Arc::new(crate::channel::methods::ChannelMemberRemoveHandler::new(
                    Arc::clone(channel),
                    Arc::clone(&cache),
                )),
            );
            methods.insert(
                "channel.member.set_role",
                Arc::new(crate::channel::methods::ChannelMemberSetRoleHandler::new(
                    Arc::clone(channel),
                    cache,
                )),
            );
        }
        let attachments: Arc<dyn crate::attachment::AttachmentService> = Arc::new(
            crate::attachment::BlobAttachmentService::new(shared.paths.clone()),
        );
        let uploads = Arc::new(crate::blob::BlobUploads::new(shared.paths.tmp.clone()));
        methods.insert(
            "blob.put",
            Arc::new(crate::blob::BlobPutHandler::new(
                uploads,
                Arc::clone(&attachments),
            )),
        );
        methods.insert(
            "blob.get",
            Arc::new(crate::blob::BlobGetHandler::new(attachments)),
        );
        if let Some(cron) = shared.cron.as_ref() {
            for (name, handler) in crate::cron::methods::handlers(Arc::clone(cron)) {
                methods.insert(name, handler);
            }
        }
        methods.insert(
            "mcp.login",
            Arc::new(crate::mcp::methods::McpLoginHandler::new(Arc::clone(
                &shared.mcp,
            ))),
        );
        Self {
            methods,
            sentinel,
            approval_hub,
            connections: Arc::clone(&shared.connections),
            attachment_hub: Arc::clone(&shared.attachment_hub),
        }
    }

    /// The outbound queue of every live connection.
    #[must_use]
    pub fn connections(&self) -> Arc<ConnectionSenders> {
        Arc::clone(&self.connections)
    }

    /// The process-wide attachment hub.
    #[must_use]
    pub fn attachment_hub(&self) -> Arc<AttachmentHub> {
        Arc::clone(&self.attachment_hub)
    }

    /// The process-wide approval hub, when a turn runtime exists.
    #[must_use]
    pub fn approval_hub(&self) -> Option<&Arc<ApprovalHub>> {
        self.approval_hub.as_ref()
    }

    /// Unregister a closed connection as an approver and, when it was the last
    /// approver for its session, cancel that session's pending approvals.
    pub fn connection_closed(&self, id: u64, session: Option<SessionId>) {
        let Some(hub) = self.approval_hub.as_ref() else {
            return;
        };
        let Some(session) = session else {
            return;
        };
        if hub.router().unregister_approver(session, id) == 0 {
            hub.broker().cancel_session(session, CancelCause::Cancelled);
        }
    }

    /// Replace a catalog entry with a real handler.
    ///
    /// A name outside the catalog is ignored: the catalog is frozen, so
    /// registration can never introduce a method the protocol does not name.
    pub fn register(&mut self, method: &'static str, handler: Arc<dyn Handler>) {
        if self.methods.contains_key(method) {
            self.methods.insert(method, handler);
        }
    }

    /// Route one request.
    ///
    /// Out-of-catalog and unwired names are decided before parameter
    /// validation, so a client never sees `InvalidParams` for a method that
    /// does not exist or does not run yet.
    pub async fn dispatch(
        &self,
        method: &str,
        params: Value,
        conn: &ConnectionContext,
    ) -> Result<Value, ErrorObject> {
        let Some(found) = Method::find(method) else {
            return Err(ErrorObject::from_code(
                ErrorCode::MethodNotFound,
                ErrorCode::MethodNotFound.default_message(),
            ));
        };
        let Some(handler) = self.methods.get(method) else {
            // `from_catalog` inserts every catalog name and `register` only
            // replaces existing keys, so a miss is a broken router, not an
            // unwired method.
            return Err(ErrorObject::from_code(
                ErrorCode::InternalError,
                ErrorCode::InternalError.default_message(),
            ));
        };
        if Arc::ptr_eq(handler, &self.sentinel) {
            return Err(ErrorObject::from_code(
                ErrorCode::NotImplemented,
                ErrorCode::NotImplemented.default_message(),
            ));
        }
        let (reserved, body) = split_reserved(&params);
        (found.params_canonical)(&body).map_err(ErrorObject::from)?;
        let meta = RequestMeta {
            idempotency_key: reserved.idempotency_key,
            local_operator: conn.is_local_operator(),
        };
        handler.handle(body, &meta, conn).await
    }
}

/// The placeholder for every catalog method that has no implementation yet.
struct NotImplementedHandler;

impl Handler for NotImplementedHandler {
    fn handle<'a>(
        &'a self,
        _params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async {
            Err(ErrorObject::from_code(
                ErrorCode::NotImplemented,
                ErrorCode::NotImplemented.default_message(),
            ))
        })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use rsia_protocol::{ErrorCode, daemon_capabilities};
    use rsia_storage::{Overrides, PlatformEnv, SqliteIndex, resolve_with};
    use serde_json::json;
    use tokio::sync::watch;

    use crate::connection::NotificationQueue;
    use crate::log::DaemonLog;

    use super::*;

    fn shared() -> Arc<DaemonShared> {
        let root = tempfile::tempdir().unwrap();
        let overrides = Overrides {
            root: Some(root.path().to_path_buf()),
            socket: None,
        };
        let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
        std::mem::forget(root);
        let (shutdown, _receiver) = watch::channel(false);
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        std::mem::forget(dir);
        Arc::new(test_shared(
            paths,
            Arc::new(SqliteIndex::open_in_memory().unwrap()),
            shutdown,
            log,
        ))
    }

    fn context() -> ConnectionContext {
        let (outbound, _inbound) = NotificationQueue::channel();
        ConnectionContext::new(1, outbound)
    }

    fn shared_with_registry() -> (
        Arc<DaemonShared>,
        Arc<rsia_storage::registry::RegistryService>,
    ) {
        let root = tempfile::tempdir().unwrap();
        let overrides = Overrides {
            root: Some(root.path().to_path_buf()),
            socket: None,
        };
        let paths = resolve_with(&overrides, &PlatformEnv::default()).unwrap();
        std::mem::forget(root);
        let registry =
            Arc::new(rsia_storage::registry::RegistryService::open(paths.clone()).unwrap());
        let (shutdown, _receiver) = watch::channel(false);
        let dir = tempfile::tempdir().unwrap();
        let log = Arc::new(DaemonLog::open(dir.path()).unwrap());
        std::mem::forget(dir);
        let shared = DaemonShared {
            registry: Some(Arc::clone(&registry) as Arc<dyn rsia_storage::registry::Registry>),
            ..test_shared(
                paths,
                Arc::new(SqliteIndex::open_in_memory().unwrap()),
                shutdown,
                log,
            )
        };
        (Arc::new(shared), registry)
    }

    #[tokio::test]
    async fn the_router_serves_agent_list_from_the_registry() {
        let (shared, registry) = shared_with_registry();
        let id = rsia_protocol::AgentId::parse("agent-a").unwrap();
        rsia_testkit::seed_agent(
            registry.as_ref(),
            id.clone(),
            rsia_testkit::agent_config(id.clone(), "Scout"),
        )
        .unwrap();
        let router = Router::from_catalog(shared);

        let value = router
            .dispatch("agent.list", json!({}), &context())
            .await
            .expect("agent.list is wired");
        let items = value["items"].as_array().expect("items");
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["agent_id"], json!("agent-a"));
        assert_eq!(items[0]["name"], json!("Scout"));
    }

    #[tokio::test]
    async fn out_of_catalog_is_method_not_found_and_unwired_is_not_implemented() {
        let router = Router::from_catalog(shared());
        let conn = context();
        assert_eq!(
            router
                .dispatch("workspace.rename", json!({}), &conn)
                .await
                .unwrap_err()
                .code,
            -32601
        );
        assert_eq!(
            router
                .dispatch("preset.list", json!({}), &conn)
                .await
                .unwrap_err()
                .code,
            1035
        );
        assert_eq!(
            router
                .dispatch("preset.list", json!({"bogus": 1}), &conn)
                .await
                .unwrap_err()
                .code,
            1035,
            "NotImplemented must be decided before InvalidParams"
        );
        assert_ne!(
            router
                .dispatch("mcp.login", json!({"bogus": 1}), &conn)
                .await
                .unwrap_err()
                .code,
            1035,
            "mcp.login must no longer be a sentinel"
        );
    }

    #[tokio::test]
    async fn mcp_login_is_wired_and_rejects_an_unknown_server() {
        let router = Router::from_catalog(shared());
        let error = router
            .dispatch(
                "mcp.login",
                json!({"server": "nope", "manual": true}),
                &context(),
            )
            .await
            .expect_err("an unknown MCP server is rejected");
        assert_eq!(error.code, ErrorCode::NotFound_.number());
    }

    #[tokio::test]
    async fn dispatch_rejects_workspace_and_agent_rename() {
        let router = Router::from_catalog(shared());
        let conn = context();
        for method in ["workspace.rename", "agent.rename"] {
            let error = router
                .dispatch(method, json!({}), &conn)
                .await
                .expect_err("unknown method");
            assert_eq!(error.code, ErrorCode::MethodNotFound.number(), "{method}");
        }
    }

    #[tokio::test]
    async fn client_capabilities_is_acknowledged() {
        let router = Router::from_catalog(shared());
        let conn = context();
        let ack = router
            .dispatch(
                "client.capabilities",
                json!({"accepts": ["approval"]}),
                &conn,
            )
            .await
            .unwrap();
        assert_eq!(ack, json!({"accepted": true, "idempotent_replay": false}));
    }

    #[tokio::test]
    async fn the_workspace_methods_are_wired() {
        let router = Router::from_catalog(shared());
        let conn = context();
        for method in [
            "workspace.list",
            "workspace.get",
            "workspace.add",
            "workspace.update",
            "workspace.remove",
            "workspace.reorder",
        ] {
            let error = router
                .dispatch(method, json!({"bogus": 1}), &conn)
                .await
                .unwrap_err();
            assert_eq!(error.code, -32602, "{method} must be wired and validated");
        }
    }

    #[tokio::test]
    async fn a_wired_handler_is_validated_before_it_runs() {
        let router = Router::from_catalog(shared());
        let conn = context();
        let error = router
            .dispatch("daemon.health", json!({"bogus": 1}), &conn)
            .await
            .unwrap_err();
        assert_eq!(error.code, -32602);
        assert_eq!(error.data.unwrap()["details"]["path"], "params.bogus");
    }

    #[tokio::test]
    async fn health_and_capabilities_are_served() {
        let router = Router::from_catalog(shared());
        let conn = context();
        let health = router
            .dispatch("daemon.health", json!({}), &conn)
            .await
            .unwrap();
        assert_eq!(health["protocol_version"], "1.0");
        assert!(health["uptime_ms"].as_u64().is_some());
        let caps = router
            .dispatch("daemon.capabilities", json!({}), &conn)
            .await
            .unwrap();
        assert_eq!(
            caps,
            serde_json::to_value(daemon_capabilities("1.0")).unwrap()
        );
    }

    #[tokio::test]
    async fn register_replaces_the_sentinel() {
        let mut router = Router::from_catalog(shared());
        struct Echo;
        impl Handler for Echo {
            fn handle<'a>(
                &'a self,
                _params: Value,
                _meta: &'a RequestMeta,
                _conn: &'a ConnectionContext,
            ) -> HandlerFuture<'a> {
                Box::pin(async { Ok(json!({"ok": true})) })
            }
        }
        router.register("agent.list", Arc::new(Echo));
        let conn = context();
        assert_eq!(
            router
                .dispatch("agent.list", json!({}), &conn)
                .await
                .unwrap(),
            json!({"ok": true})
        );
    }

    #[tokio::test]
    async fn a_wired_handler_receives_the_reserved_stripped_body() {
        struct Echo;
        impl Handler for Echo {
            fn handle<'a>(
                &'a self,
                params: Value,
                _meta: &'a RequestMeta,
                _conn: &'a ConnectionContext,
            ) -> HandlerFuture<'a> {
                Box::pin(async move { Ok(params) })
            }
        }
        let mut router = Router::from_catalog(shared());
        router.register("agent.list", Arc::new(Echo));
        let conn = context();
        let body = router
            .dispatch(
                "agent.list",
                json!({"protocol_version": "1.0", "idempotency_key": "k"}),
                &conn,
            )
            .await
            .unwrap();
        assert_eq!(body, json!({}));
    }

    #[tokio::test]
    async fn begin_request_tracks_in_flight_and_wakes_the_reaper() {
        let conn = context();
        assert!(conn.activity.is_idle());
        let notify = conn.activity.notify();
        let notified = notify.notified();
        let guard = conn.begin_request();
        assert!(!conn.activity.is_idle());
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("a started request must wake the reaper");
        let notify = conn.activity.notify();
        let notified = notify.notified();
        drop(guard);
        assert!(conn.activity.is_idle());
        tokio::time::timeout(Duration::from_secs(1), notified)
            .await
            .expect("a finished request must wake the reaper");
    }

    #[tokio::test]
    async fn attachment_slots_open_and_close_through_the_context() {
        let conn = context();
        assert!(!conn.close_attachment());
        assert!(conn.activity.is_idle());
        for _ in 0..8 {
            conn.open_attachment().unwrap();
        }
        assert!(!conn.activity.is_idle());
        assert_eq!(
            conn.open_attachment().unwrap_err().code,
            ErrorCode::Conflict_
        );
        for _ in 0..8 {
            assert!(conn.close_attachment());
        }
        assert!(conn.activity.is_idle());
        assert!(!conn.close_attachment());
    }

    #[test]
    fn reserved_attachments_are_released_exactly_once() {
        let conn = context();
        let first = rsia_protocol::AttachmentId::new();
        let second = rsia_protocol::AttachmentId::new();
        conn.reserve_attachment(first).unwrap();
        conn.reserve_attachment(second).unwrap();
        assert!(conn.release_attachment(first));
        assert!(
            !conn.release_attachment(first),
            "a second release frees nothing"
        );
        assert!(conn.release_attachment(second));
    }

    #[test]
    fn releasing_an_unissued_id_does_not_free_a_slot() {
        let conn = context();
        for _ in 0..8 {
            conn.reserve_attachment(rsia_protocol::AttachmentId::new())
                .unwrap();
        }
        assert!(!conn.release_attachment(rsia_protocol::AttachmentId::new()));
        assert_eq!(
            conn.reserve_attachment(rsia_protocol::AttachmentId::new())
                .unwrap_err()
                .code,
            ErrorCode::Conflict_,
            "the unissued release must not have freed a slot"
        );
    }

    #[test]
    fn reserving_the_same_id_twice_takes_one_slot() {
        let conn = context();
        let id = rsia_protocol::AttachmentId::new();
        conn.reserve_attachment(id).unwrap();
        conn.reserve_attachment(id).unwrap();
        for _ in 0..7 {
            conn.reserve_attachment(rsia_protocol::AttachmentId::new())
                .expect("the duplicate id did not take a second slot");
        }
        assert_eq!(
            conn.reserve_attachment(rsia_protocol::AttachmentId::new())
                .unwrap_err()
                .code,
            ErrorCode::Conflict_
        );
    }

    #[tokio::test]
    async fn security_status_defaults_when_the_row_is_missing() {
        let router = Router::from_catalog(shared());
        let conn = context();
        let status = router
            .dispatch("security.status", json!({}), &conn)
            .await
            .unwrap();
        assert_eq!(
            status,
            json!({
                "engaged": false,
                "scope": "global",
                "host_ssh": {
                    "host_git_ssh": "unavailable",
                    "host_bare_ssh": "unavailable",
                    "sandbox_git_https": "available",
                    "sandbox_ssh": "denied",
                    "execution_target": "host",
                    "authentication_refs": ["host_identity_file"],
                    "reasons": [
                        "ssh_host_profile_missing",
                        "git_https_provided_by_sandbox",
                        "sandbox_ssh_denied_by_policy"
                    ]
                }
            })
        );
    }

    #[tokio::test]
    async fn config_status_is_wired_and_serializes_its_published_fields() {
        let router = Router::from_catalog(shared());
        let conn = context();
        let status = router
            .dispatch("config.status", json!({}), &conn)
            .await
            .expect("config.status is registered");
        assert!(
            status["saved"]
                .as_str()
                .is_some_and(|saved| saved.starts_with("sha256:")),
            "saved: {status}"
        );
        assert_eq!(status["applied"], "");
        assert_eq!(status["generation"], "0", "generation is a string");
        assert_eq!(status["restart_required"], false);
        assert!(
            status.get("cold_paths").is_none(),
            "empty optionals are omitted"
        );
        assert!(status.get("overridden_paths").is_none());
        assert!(status.get("error").is_none());
    }
}
