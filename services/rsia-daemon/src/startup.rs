//! Startup preparation: the single-instance lock, the schema, recovery, and
//! the bound socket.
//!
//! [`prepare`] runs the startup stages in the order the feature spec fixes:
//! directories, lock, index, recovery, socket path, socket preparation, bind,
//! permissions, identity. A stage that fails stops the run, and the error
//! names the stage; nothing after a failure is attempted. The returned
//! [`Prepared`] owns the lock and, on unix, the listener, so a caller that
//! drops it releases both.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::EventStore;
use rsia_core::StorageError;
use rsia_core::config::ConfigError;
use rsia_core::context::model_limits::ModelLimitsObserver;
use rsia_core::context::turn_context::TurnContextStore;
use rsia_core::sandbox::HostTools;
use rsia_core::sandbox::{NoopAudit, PlatformFacts, SandboxPaths, SandboxService, detect_platform};
use rsia_core::tools::policy::{ApprovalRouter, ApprovalSender, ChannelApprovalDelivery};
use rsia_core::tools::shell::spill;
use rsia_core::turn::{SystemClock, TurnMeter, UlidIdSource};
use rsia_protocol::LogSource;
use rsia_provider::ProviderBuilder;
use rsia_provider::catalog::HttpModelCatalog;
use rsia_provider::oauth::{OAuthTokenManager, SystemOAuthClock};
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_provider::transport::Transport;
use rsia_storage::paths::PlatformFs;
use rsia_storage::paths::{
    LockGuard, SocketState, acquire_lock, check_socket_path, ensure_dirs, prepare_socket,
    set_socket_permissions,
};
use rsia_storage::registry::{PresetFileSandboxSource, Registry, RegistryService};
use rsia_storage::{
    DataPaths, JsonlEventStore, LayoutError, LevelFilter, LogRecord, SqliteIdempotencyStore,
    SqliteIndex, SqliteTurnContextStore,
};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::sync::watch;

use crate::announce::{ConnectionAnnouncer, EventAnnouncer, FanoutAnnouncer};
use crate::approval::{ApprovalHub, DaemonApprovalSender};
use crate::attachment_hub::AttachmentHub;
use crate::channel::events::ChannelEventHub;
use crate::channel::factory::{AdapterFactory, ChannelAdapterFactory};
use crate::channel::service::{ChannelService, ChannelServiceDeps};
use crate::config::{DAEMON_PROTOCOL_VERSION, DaemonRunConfig};
use crate::connection::ConnectionSenders;
use crate::cron::{
    CronEventAnnouncer, CronService, CronServiceDeps, CronShellArchive, DaemonCronDelivery,
    HostShellExecutor, SandboxShellExecutor, ShellDelivery, ShellExecutor, SystemSandboxGateway,
    TokioSleeper,
};
use crate::error::StartupError;
use crate::log::{DaemonLog, LogLevel, resolve_level};
use crate::model_limits::ModelLimitsService;
use crate::power::{DaemonWork, InhibitSwitch, SleepInhibitor, inhibit_switch, platform_backend};
use crate::publication::{
    ConfigService, ConfigServiceDeps, ProviderFactory, PublicationStore, PublicationWriter,
};
use crate::router::DaemonShared;
use crate::session_events::SessionEventWriter;
use crate::skill_cache::SkillCache;
use crate::turn::{CompactionService, TurnRuntime, TurnStartHandler};
use crate::turn_context::TurnContextService;
use crate::workspace_lease::WorkspaceLeases;

/// The recovery steps that later features run at startup.
///
/// Each name runs or logs a line in the order the spec fixes;
/// `running_turn_failed` and `session_row_import` run their real step, and the
/// other two only log their name until their own feature lands.
pub const RECOVERY_DELEGATED: [&str; 4] = [
    "transaction_isolation",
    "session_index_rebuild",
    "running_turn_failed",
    "session_row_import",
];

/// Everything a started daemon owns, after preparation succeeds.
///
/// The lock stays held and, on unix, the listener stays bound for as long as
/// this value lives: dropping it releases the lock and closes the socket before
/// the caller can remove the path.
pub struct Prepared {
    /// Every path under the data root.
    pub paths: DataPaths,
    /// The process state the handlers read.
    pub shared: Arc<DaemonShared>,
    /// The socket the daemon is bound to.
    pub socket: PathBuf,
    /// The daemon log, already carrying the recovery lines.
    pub log: Arc<DaemonLog>,
    /// The idle-sleep inhibitor, absent when the config or env turns it off or
    /// the platform has no backend. `run` starts it; dropping it spawns nothing.
    pub power: Option<SleepInhibitor<DaemonWork>>,
    max_connections: usize,
    connection_idle_timeout: Duration,
    shutdown_grace: Duration,
    #[cfg(unix)]
    listener: UnixListener,
    #[cfg(not(unix))]
    listener: (),
    identity: SocketIdentity,
    _lock: LockGuard,
}

/// The owned pieces the accept supervisor takes over from a [`Prepared`].
///
/// The startup module keeps the fields private, so serving starts by taking
/// the whole value apart instead of borrowing one field at a time. The lock
/// stays with the caller so it lives exactly as long as the daemon.
pub(crate) struct PreparedParts {
    #[cfg(unix)]
    pub listener: UnixListener,
    #[cfg(not(unix))]
    pub listener: (),
    pub identity: SocketIdentity,
    pub socket: PathBuf,
    pub shared: Arc<DaemonShared>,
    pub log: Arc<DaemonLog>,
    /// The single-instance lock, released when the daemon stops.
    pub lock: LockGuard,
    /// Concurrent connection ceiling.
    pub max_connections: usize,
    /// Idle timeout for a connection with no in-flight request and no attachment.
    pub connection_idle_timeout: Duration,
    /// Longest wait for in-flight requests during shutdown.
    pub shutdown_grace: Duration,
}

impl Prepared {
    /// The line the daemon prints, or logs, once it may accept connections.
    pub fn ready_line(&self) -> String {
        format!(
            "rsia daemon ready pid={} socket={} protocol={}.{}",
            std::process::id(),
            self.socket.display(),
            DAEMON_PROTOCOL_VERSION.major,
            DAEMON_PROTOCOL_VERSION.minor
        )
    }

    /// Take the listener and the startup settings for the accept supervisor.
    pub(crate) fn into_parts(self) -> PreparedParts {
        PreparedParts {
            listener: self.listener,
            identity: self.identity,
            socket: self.socket,
            shared: self.shared,
            log: self.log,
            lock: self._lock,
            max_connections: self.max_connections,
            connection_idle_timeout: self.connection_idle_timeout,
            shutdown_grace: self.shutdown_grace,
        }
    }
}

/// The `(device, inode)` pair of the socket file this process created.
///
/// The pair is the only evidence that a path still names the socket this
/// process bound. The shutdown path removes the file only while the pair
/// matches, so a path another process reused is never deleted.
#[cfg(unix)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity {
    device: u64,
    inode: u64,
}

#[cfg(unix)]
impl SocketIdentity {
    /// Capture the identity of the file at `path`.
    ///
    /// `symlink_metadata` is used on purpose: a symlink planted at the path
    /// has its own identity and never matches, so it is never removed as
    /// though it were the bound socket.
    pub fn capture(path: &Path) -> io::Result<Self> {
        use std::os::unix::fs::MetadataExt;

        let metadata = std::fs::symlink_metadata(path)?;
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    /// Whether `path` is still the file this identity was captured from.
    pub fn matches(&self, path: &Path) -> bool {
        Self::capture(path).is_ok_and(|other| other == *self)
    }

    /// Remove `path` if and only if it still is this process's socket.
    ///
    /// Returns whether the file was removed. A path that has changed, or that
    /// has disappeared, is left alone: some other process owns it now.
    pub fn remove_if_ours(&self, path: &Path) -> bool {
        if !self.matches(path) {
            return false;
        }
        std::fs::remove_file(path).is_ok()
    }
}

/// A socket identity on a platform without `dev`/`ino`.
///
/// Nothing is captured and nothing is ever removed, because there is no
/// evidence that a path still names this process's socket.
#[cfg(not(unix))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SocketIdentity;

#[cfg(not(unix))]
impl SocketIdentity {
    /// Capture nothing.
    pub fn capture(_path: &Path) -> io::Result<Self> {
        Ok(Self)
    }

    /// Never matches, because nothing was captured.
    pub fn matches(&self, _path: &Path) -> bool {
        false
    }

    /// Never removes anything.
    pub fn remove_if_ours(&self, _path: &Path) -> bool {
        false
    }
}

/// Prepare the daemon to accept connections.
///
/// Stages run in the fixed order the spec names, and no stage is skipped or
/// reordered. The lock is acquired third and held by the returned value; the
/// listener is bound before the socket permissions are narrowed so no client
/// can ever connect to a wider mode.
/// The session registry, with the bridge socket root on the platform that has a
/// bridge.
///
/// `socket_root` is `None` on macOS: a Seatbelt sandbox reaches the proxy over
/// loopback, so binding a unix socket there would be work nothing reads.
fn proxy_registry(
    log: &Arc<DaemonLog>,
    socket_root: Option<PathBuf>,
    permissions: Arc<crate::permissions::PermissionService>,
) -> crate::sandbox_proxy::SandboxProxyRegistry {
    let registry = crate::sandbox_proxy::SandboxProxyRegistry::new(
        Arc::new(crate::turn::ProxyAuditLog {
            log: Arc::clone(log),
        }),
        permissions,
    );
    match socket_root {
        Some(root) => registry.with_socket_root(root),
        None => registry,
    }
}

/// The directory a session's bridge socket is bound under.
///
/// One directory per instance under the data root, so two sessions and two
/// instances never share a socket.
#[cfg(target_os = "linux")]
fn bridge_socket_root(root: &Path) -> Option<PathBuf> {
    Some(root.join("tmp").join("proxy"))
}

/// macOS has no bridge, so it binds no socket.
#[cfg(not(target_os = "linux"))]
fn bridge_socket_root(_root: &Path) -> Option<PathBuf> {
    None
}

pub async fn prepare(config: &DaemonRunConfig) -> Result<Prepared, StartupError> {
    let secrets: Arc<dyn rsia_provider::secret::SecretStore> = Arc::new(
        rsia_provider::secret::SystemSecretStore::new(&config.paths.root),
    );
    prepare_with_secrets(config, secrets).await
}

/// [`prepare`] with an explicit secret backend.
///
/// Tests use this to keep channel startup independent of the developer's OS
/// keychain; production always passes [`rsia_provider::secret::SystemSecretStore`].
pub async fn prepare_with_secrets(
    config: &DaemonRunConfig,
    secrets: Arc<dyn rsia_provider::secret::SecretStore>,
) -> Result<Prepared, StartupError> {
    let oauth = Arc::new(
        OAuthTokenManager::with_reqwest(Arc::new(SystemOAuthClock)).map_err(|_| {
            StartupError::Config(ConfigError::invalid(
                "providers",
                "cannot build the OAuth client",
            ))
        })?,
    );
    ensure_dirs(&config.paths).map_err(StartupError::Layout)?;
    let lock = acquire_lock(&config.paths).map_err(StartupError::Lock)?;
    let index = Arc::new(open_index(&config.paths)?);
    // The index is the rebuildable read projection: every durable append also
    // writes its row, so `session_messages` and the channel outbox's body read
    // see the same events the log holds.
    let store = Arc::new(
        JsonlEventStore::open(&config.paths.sessions)
            .with_index(Arc::clone(&index) as Arc<dyn rsia_storage::EventIndex>),
    );
    recover_sessions(&store)?;
    let log = Arc::new(open_log(
        &config.paths,
        config.log_level,
        config.log_env.as_deref(),
        config.log_source_env.as_deref(),
        config.log_category_env.as_deref(),
    )?);
    // Residual per-turn spill directories from a previous run must not
    // outlive it. A cleanup failure warns and does not stop startup.
    let spill_base = spill::spill_base(&config.paths.root);
    match spill::clear_base(&spill_base) {
        Ok(removed) => log.line(&format!("spill.cleanup removed={removed}")),
        Err(error) => log.warn(&format!("spill.cleanup failed error={error}")),
    }
    // Host children recorded by a previous run are identified by pid and
    // start time before any signal is sent. This runs before the sandbox
    // probe so orphan cleanup does not depend on a backend being available.
    let host_processes =
        Arc::new(rsia_core::process::identity::IdentityRegistry::for_data_root(&config.paths.root));
    let reaped = host_processes.reap_recorded();
    if let Some(detail) = &reaped.error {
        log.warn(&format!("host.reap_unverified detail={detail}"));
    } else {
        log.info(&format!(
            "host.reap reaped={} skipped={} unverified={}",
            reaped.reaped, reaped.skipped, reaped.unverified
        ));
    }
    // The stop survives restarts: every request re-reads the same row. A row
    // that cannot be decoded is fail-closed to an engaged global stop, so
    // startup warns and keeps running instead of refusing to serve.
    let estop = Arc::new(
        crate::estop::EstopService::new(Arc::clone(&index), Arc::new(SystemClock))
            .with_reaper(Arc::clone(&host_processes) as Arc<dyn crate::estop::HostProcessReaper>),
    );
    if let Some(detail) = estop.snapshot().degraded {
        log.warn(&format!(
            "security.state_unreadable fail_closed=engaged detail={detail}"
        ));
    }
    // Every lease row belongs to a process that no longer exists, so the table
    // is emptied before anything can read it. A failed clear stops startup
    // rather than leaving rows a client could mistake for live leases.
    let workspace_leases = Arc::new(WorkspaceLeases::new(
        Arc::clone(&index),
        Arc::new(SystemClock),
    ));
    match workspace_leases.clear_on_startup() {
        Ok(count) => log.line(&format!("workspace_leases cleared count={count}")),
        Err(error) => {
            return Err(StartupError::Storage {
                step: "workspace_leases",
                source: StorageError::Database {
                    detail: format!("{error}"),
                },
            });
        }
    }
    // The steps before `running_turn_failed` only log their name. The turn
    // recovery and the import run below, in the order the spec fixes, and each
    // logs its own line with counts.
    debug_assert_eq!(
        RECOVERY_DELEGATED[RECOVERY_DELEGATED.len() - 1],
        "session_row_import"
    );
    for step in RECOVERY_DELEGATED
        .iter()
        .filter(|step| !matches!(**step, "running_turn_failed" | "session_row_import"))
    {
        log.line(&format!("recovery step delegated step={step}"));
    }
    // A turn the previous process left open is closed before the import reads
    // the log, so the row it rebuilds already sees the appended `turn.end`.
    let closed = crate::turn::recover_running_turns(&store, &index, &SystemClock, &log).map_err(
        |source| StartupError::Recovery {
            step: "running_turn_failed",
            source,
        },
    )?;
    log.line(&format!(
        "recovery step=running_turn_failed closed={}",
        closed.len()
    ));
    let registry: Option<Arc<dyn Registry>> = match RegistryService::open(config.paths.clone()) {
        Ok(registry) => Some(Arc::new(registry)),
        Err(error) => {
            log.line(&format!(
                "recovery step=session_row_import registry_unavailable=true detail={error}"
            ));
            None
        }
    };
    if let Some(registry) = registry.as_ref() {
        crate::import::run_import(&store, &index, registry.as_ref(), &log)?;
        // A child the previous process left active is marked interrupted and
        // archived before the orphan sweep runs, so its result is durable
        // before the socket accepts work.
        let marked = crate::subagent::recovery::recover_interrupted_children(
            registry.as_ref(),
            &store,
            &index,
            &SystemClock,
            &log,
        )
        .map_err(|source| StartupError::Recovery {
            step: "subagent_interrupted",
            source,
        })?;
        log.line(&format!(
            "recovery step=subagent_interrupted marked={marked}"
        ));
    }
    // A turn.end that predates the usage projection, or a crash between its
    // append and its row write, is repaired here. Best effort: usage is
    // advisory, and a corrupt row is already surfaced as `degraded`.
    let backfill = match rsia_storage::backfill_turn_usage(&store, &index) {
        Ok(report) => {
            log.line(&format!(
                "usage_backfill written={} degraded={}",
                report.written,
                report.degraded.len()
            ));
            report
        }
        Err(error) => {
            log.warn(&format!("usage_backfill failed: {error}"));
            rsia_storage::BackfillReport::default()
        }
    };
    // A turn row whose `turn.start` event never landed must not shadow the
    // next turn. The sweep runs after the import, which is the last step that
    // can add rows before the socket accepts work.
    let context_store = Arc::new(SqliteTurnContextStore::new(
        config.paths.clone(),
        Arc::clone(&index),
    ));
    context_store
        .mark_orphans()
        .map_err(|error| StartupError::Storage {
            step: "turn_context_orphans",
            source: StorageError::Database {
                detail: error.to_string(),
            },
        })?;
    check_socket_path(&config.paths.socket).map_err(socket_path_error)?;
    match prepare_socket(&config.paths.socket).map_err(socket_state_error)? {
        SocketState::Live => {
            return Err(StartupError::SocketLive {
                path: config.paths.socket.clone(),
            });
        }
        SocketState::Absent | SocketState::Stale => {}
    }
    let listener = bind_listener(&config.paths.socket)?;
    set_socket_permissions(&config.paths.socket).map_err(|error| StartupError::Permission {
        path: config.paths.socket.clone(),
        detail: error.to_string(),
    })?;
    let identity =
        SocketIdentity::capture(&config.paths.socket).map_err(|error| StartupError::Storage {
            step: "socket_identity",
            source: StorageError::Io {
                path: config.paths.socket.clone(),
                detail: error.to_string(),
            },
        })?;

    let (shutdown, _) = watch::channel(false);
    let transport: Arc<dyn Transport> = Arc::new(ReqwestTransport::new().map_err(|_| {
        StartupError::Config(ConfigError::invalid(
            "providers",
            "cannot build the HTTP client",
        ))
    })?);
    // One process-wide limit cache; the catalog reads only model metadata and
    // every failure falls back to configuration, so a broken endpoint cannot
    // fail a turn. The provider reports every response's headers into the same
    // cache the turn-start resolution and the turn's calibration sink read.
    let model_limits = Arc::new(ModelLimitsService::new(
        config.paths.cache.join("model_limits.json"),
        Some(Arc::new(HttpModelCatalog::new(Arc::clone(&transport)))),
    ));
    let provider_builder = Arc::new(ProviderBuilder {
        transport: Arc::clone(&transport),
        diagnostics: Arc::new(crate::provider::DaemonDiagnostics::new(Arc::clone(&log))),
        limits_observer: Some(Arc::clone(&model_limits) as Arc<dyn ModelLimitsObserver>),
    });
    let config_service = Arc::new(ConfigService::open(ConfigServiceDeps {
        paths: config.paths.clone(),
        store: Arc::clone(&index) as Arc<dyn PublicationStore>,
        registry: registry.clone(),
        builder: Arc::clone(&provider_builder) as Arc<dyn ProviderFactory>,
        clock: Arc::new(SystemClock),
        log: Arc::clone(&log),
        env: Arc::new(std::env::vars().collect()),
        writer: Arc::new(PlatformFs) as Arc<dyn PublicationWriter>,
    }));
    // An invalid configuration no longer stops startup: reconciliation records
    // the redacted error and the daemon serves the last publication, or
    // `SafeDefaults` when nothing was ever published.
    config_service
        .reconcile_startup()
        .map_err(|error| StartupError::Storage {
            step: "config_publication",
            source: StorageError::Database {
                detail: error.to_string(),
            },
        })?;
    let published = config_service.snapshot().0;
    // One rule store per process: every turn evaluates through this service,
    // so a rule written by one session is visible to the next call in every
    // turn without a second cache or generation counter.
    let permissions = Arc::new(
        crate::permissions::PermissionService::new(
            config.paths.root.clone(),
            config.paths.workspaces.clone(),
            Arc::clone(&config_service),
        )
        .with_log(Arc::clone(&log)),
    );
    permissions.log_grant_migration();
    if budget_total_defaulted(&published.deployment) {
        log.line("context.budget_default_changed total=none");
    }
    if published.deployment.providers.is_empty() {
        log.warn(
            "no provider configured; run `rsia provider test` after adding [[providers]] to config.toml",
        );
    }
    // The probe runs once here, so `security.status` only reads its cached
    // report and never re-runs it per request.
    let sandbox_config = published.sandbox_config().unwrap_or_default();
    // A preset's `[sandbox]` table is captured at session creation. The base is
    // the deployment table frozen with this publication, not the live config,
    // so a later `config.apply` stays a cold path for already-created sessions.
    if let Some(registry) = registry.as_ref() {
        registry.install_sandbox_source(Arc::new(PresetFileSandboxSource::new(
            config.paths.presets.clone(),
            published.deployment.sandbox.clone().unwrap_or_default(),
        )));
    }
    // The host tools are resolved once from the startup PATH (spec 243); a
    // session PATH never changes them.
    let (host_tools, host_path_entries) = HostTools::from_process_env();
    for line in host_tool_lines(&host_tools, host_path_entries) {
        log.line(&line);
    }
    let sandbox = Arc::new(SandboxService::new(
        sandbox_config.clone(),
        SandboxPaths {
            data_root: config.paths.root.clone(),
            socket: config.paths.socket.clone(),
        },
        detect_platform(&PlatformFacts::system()),
        Arc::new(NoopAudit),
        host_tools,
    ));
    sandbox.cheap_probe();
    // Only the Linux bridge needs a unix socket, and only it pays for one: a
    // Seatbelt sandbox reaches the proxy over loopback, so macOS binds nothing
    // under the data root and reports no socket.
    let sandbox_proxy = Arc::new(proxy_registry(
        &log,
        bridge_socket_root(&config.paths.root),
        Arc::clone(&permissions),
    ));
    log.line(&format!(
        "sandbox startup probe selected={} enforcement={} (full probe on the first sandboxed turn)",
        sandbox.selected_str(),
        sandbox.enforcement_str()
    ));
    // The registry is the only source of a session binding, so without it
    // `turn.start` stays on the `NotImplemented` sentinel and the daemon still
    // serves every read-only method.
    // One router, one connection registry, and one sender serve the whole
    // process: the hub routes through the same router the method layer reads,
    // and every notice leaves through the queue the connection registered.
    let approval_router = Arc::new(ApprovalRouter::new());
    let connections = Arc::new(ConnectionSenders::new());
    // The rule service was built before the registry existed; it needs it to
    // broadcast `security.state_changed` when a rule file is unreadable.
    permissions.attach_connections(Arc::clone(&connections));
    let approval_sender = Arc::new(DaemonApprovalSender::new(
        Arc::clone(&connections),
        Arc::clone(&approval_router),
        DAEMON_PROTOCOL_VERSION,
        Arc::clone(&log),
    ));
    // One skill cache for the process: turns freeze snapshots from it and
    // `session.attach` records the workspaces `skills.list` enumerates.
    let skills = Arc::new(SkillCache::new());
    // The MCP host is built from the published `[mcp]` table; `run` starts it
    // in the background so a slow server never delays the ready line.
    let mcp = match registry.as_ref() {
        Some(_) => crate::mcp::McpHost::new(
            published.deployment.mcp.clone(),
            config.paths.root.clone(),
            Arc::clone(&log),
            Arc::clone(&secrets),
        ),
        None => crate::mcp::McpHost::inactive(Arc::clone(&log)),
    };
    // One clock serves the turn runtime and the channel runtime, so a channel
    // event and the turn it observes carry the same time source.
    let clock: Arc<dyn rsia_core::turn::Clock> = Arc::new(SystemClock);
    // A daemon with no configured bot never builds a channel service, so it
    // never pays the hub's copy and buffer on every committed event.
    let channels_configured = published
        .deployment
        .channels
        .as_ref()
        .is_some_and(rsia_core::config::channel::ChannelsConfig::has_bots);
    // One hub owns every attachment's delivery. It is created before the
    // announcer because the announcer holds a weak handle to it; the writer is
    // installed once it exists below.
    let attachment_hub = Arc::new(AttachmentHub::new(
        DAEMON_PROTOCOL_VERSION,
        Arc::clone(&clock),
        Arc::clone(&log),
    ));
    // A failed control-path send closes that connection's attachments, so the
    // registry needs the one hub before the socket accepts work.
    connections.install_attachments(Arc::clone(&attachment_hub));
    // The writer announces every committed event to the connection announcer
    // and, when a channel runtime will exist, the channel hub. The hub buffers
    // before the channel service subscribes in `start`, so startup loses
    // nothing.
    let channel_events = Arc::new(ChannelEventHub::new());
    let mut announcers: Vec<Arc<dyn EventAnnouncer>> = vec![Arc::new(ConnectionAnnouncer::new(
        Arc::clone(&attachment_hub),
    ))];
    // Only a process with a registry can start a turn, so only it needs the
    // cron observer channel. The announcer must join the fan-out before the
    // writer is built.
    let mut cron_events = None;
    if registry.is_some() {
        let (announcer, events) = CronEventAnnouncer::channel();
        announcers.push(announcer as Arc<dyn EventAnnouncer>);
        cron_events = Some(events);
    }
    if channels_configured {
        announcers.push(Arc::clone(&channel_events) as Arc<dyn EventAnnouncer>);
    }
    let turn = match registry.as_ref() {
        Some(registry) => {
            let events: Arc<dyn EventStore> = store.clone();
            let session_models = Arc::new(crate::session_model::SessionModelOverrides::new(
                Arc::clone(&events),
            ));
            let session_efforts = Arc::new(crate::session_effort::SessionEffortOverrides::new(
                Arc::clone(&events),
            ));
            let store_port: Arc<dyn TurnContextStore> = context_store.clone();
            let approvals = Arc::new(
                ApprovalHub::new(
                    approval_router,
                    Arc::clone(&approval_sender) as Arc<dyn ApprovalSender>,
                )
                // The answers write their session grants into the same ledger
                // the permission service reads, and issue one-shot permits
                // into the one permit store (spec 316.2 §3.2.3).
                .with_grants(
                    Arc::clone(permissions.ledger()),
                    Arc::new(rsia_core::security::PermitStore::new()),
                )
                .with_registry(Arc::clone(registry) as Arc<dyn Registry>),
            );
            let announcer: Arc<dyn EventAnnouncer> = Arc::new(FanoutAnnouncer::new(announcers));
            // Recovery wrote through the store directly, so the one writer is
            // built after it and before the socket accepts work (spec §3.5.5).
            let writer = Arc::new(SessionEventWriter::with_announcer(
                Arc::clone(&events),
                Arc::clone(&clock),
                Some(announcer),
            ));
            attachment_hub.install_writer(Arc::clone(&writer));
            let todo = Arc::new(crate::todo::TodoWriteStore::new(
                Arc::clone(&events),
                Arc::clone(&writer),
            ));
            let goal = Arc::new(
                crate::goal::GoalStore::new(
                    Arc::clone(&events),
                    Arc::clone(&writer),
                    Arc::clone(&clock),
                    Some(Arc::clone(&config_service)),
                )
                .with_log(Arc::clone(&log)),
            );
            let session_meter = crate::turn::SessionMeterService::new(
                Arc::clone(&index),
                Arc::clone(&clock),
                Arc::clone(&log),
            );
            for session in &backfill.degraded {
                session_meter.mark_degraded(*session);
            }
            let attachments: Arc<dyn crate::attachment::AttachmentService> = Arc::new(
                crate::attachment::BlobAttachmentService::new(config.paths.clone()),
            );
            let blob_reader = Arc::new(crate::attachment::AttachmentBlobReader::new(Arc::clone(
                &attachments,
            )));
            let context = Arc::new(
                TurnContextService::new(
                    config.paths.clone(),
                    Arc::clone(&index),
                    Arc::clone(registry),
                    store_port,
                )
                .with_config_service(Arc::clone(&config_service))
                .with_session_models(Arc::clone(&session_models))
                .with_session_efforts(Arc::clone(&session_efforts))
                .with_skill_cache(Arc::clone(&skills))
                .with_log(Arc::clone(&log))
                .with_model_limits(Arc::clone(&model_limits))
                .with_secrets(Arc::clone(&secrets))
                .with_oauth(Some(Arc::clone(&oauth)))
                .with_mcp(Arc::clone(&mcp))
                .with_sandbox(Arc::clone(&sandbox)),
            );
            let ids: Arc<dyn rsia_core::turn::IdSource> = Arc::new(UlidIdSource);
            let shell_limits = published.deployment.shell_config();
            let shell_ttl_ms = published.deployment.session_ttl_ms();
            let shell_registry = Arc::new(
                rsia_core::tools::shell::session::SessionRegistry::new(
                    shell_limits,
                    crate::turn::session_redaction_policy(),
                    Some(Arc::clone(&host_processes)),
                )
                .with_residency_ttl(shell_ttl_ms)
                .with_persist_dir(config.paths.run.join("sessions"))
                .with_audit(Arc::new(
                    crate::turn::DaemonSessionLifecycleAudit::new(Arc::clone(&log)),
                )),
            );
            let recovery = shell_registry
                .recover_persist(&|owner| index.session_is_active(*owner).unwrap_or(false));
            if let Some(detail) = &recovery.error {
                log.warn(&format!("shell.persist_recover_failed detail={detail}"));
            } else {
                log.info(&format!(
                    "shell.persist.recovered running={} terminal={} removed={} evicted_now={} unconfirmed={}",
                    recovery.recovered_running.len(),
                    recovery.recovered_terminal.len(),
                    recovery.removed.len(),
                    recovery.evicted_now.len(),
                    recovery.unconfirmed.len(),
                ));
                let records = host_processes.persist_records().unwrap_or_default();
                for id in &recovery.unconfirmed {
                    if let Some(record) = records.iter().find(|record| record.session_id == *id) {
                        log.warn(&format!(
                            "shell.persist_unverified session={} pid={} command={} cwd={} started_at_ms={}",
                            record.session_id,
                            record.pid,
                            record.command_summary,
                            record.cwd.display(),
                            record.started_at_ms,
                        ));
                    }
                }
            }
            let shell_notices = Arc::new(crate::turn::DaemonSessionNotices::new(
                Arc::clone(&shell_registry),
                Arc::clone(&writer),
                Arc::clone(&ids),
                Arc::clone(&clock),
                context.gate(),
                Arc::clone(&log),
            ));
            let shell_sessions = Arc::new(crate::turn::DaemonShellSessions::from_registry(
                shell_registry,
                Some(shell_notices),
            ));
            log.line(&format!(
                "shell.sessions ttl_ms={} max_active={} buffer_bytes={}",
                shell_ttl_ms, shell_limits.max_active, shell_limits.buffer_bytes
            ));
            Some({
                let runtime = Arc::new(TurnRuntime {
                    context,
                    events,
                    event_log: Arc::clone(&store),
                    session_models,
                    session_efforts,
                    writer,
                    todo,
                    goal,
                    registry: Arc::clone(registry),
                    index: Arc::clone(&index),
                    meter: Arc::new(TurnMeter::new()),
                    route_cooldowns: Arc::new(crate::turn::RouteCooldowns::new()),
                    session_meter: Arc::new(session_meter),
                    session_warnings: Arc::new(crate::turn::SessionWarningTracker::new()),
                    idempotency: Arc::new(SqliteIdempotencyStore::new(Arc::clone(&index))),
                    config: Arc::clone(&config_service),
                    clock: Arc::clone(&clock),
                    ids,
                    log: Arc::clone(&log),
                    secrets: Arc::clone(&secrets),
                    oauth: Arc::clone(&oauth),
                    active: Arc::new(crate::turn::ActiveTurnRegistry::new()),
                    protocol_version: DAEMON_PROTOCOL_VERSION,
                    approvals,
                    permissions: Arc::clone(&permissions),
                    connections: Arc::clone(&connections),
                    attachment_hub: Arc::clone(&attachment_hub),
                    compaction: Arc::new(CompactionService::new(
                        rsia_core::context::compaction::CompactionPolicy::default(),
                        Arc::new(crate::turn::NoopInvalidator),
                    )),
                    sandbox: Arc::clone(&sandbox),
                    host_processes: Arc::clone(&host_processes),
                    shell_sessions,
                    sandbox_proxy: Arc::clone(&sandbox_proxy),
                    leases: Arc::clone(&workspace_leases),
                    write_locks: Arc::new(rsia_core::tools::fs::WriteLocks::new()),
                    subagent: std::sync::OnceLock::new(),
                    mcp: Arc::clone(&mcp),
                    approval_denied: std::sync::OnceLock::new(),
                    cron: std::sync::OnceLock::new(),
                    attachments,
                    blob_reader,
                    inputs: Arc::new(crate::turn::SessionInputQueue::new()),
                    client_env: Arc::new(crate::client_env::ClientEnvStore::new()),
                    queued_input: std::sync::OnceLock::new(),
                });
                // The goal round driver consults the same queue through its probe
                // (spec 145 §3.5, p144 admission rule).
                let _ = runtime
                    .queued_input
                    .set(
                        Arc::new(crate::goal::QueueProbe(Arc::clone(&runtime.inputs)))
                            as Arc<dyn crate::goal::QueuedInput>,
                    );
                runtime
            })
        }
        None => {
            log.line("turn.start unavailable registry_unavailable=true");
            if !backfill.degraded.is_empty() {
                log.line(&format!(
                    "usage_backfill degraded_unused count={} (no turn runtime)",
                    backfill.degraded.len()
                ));
            }
            None
        }
    };
    // The channel runtime needs the published configuration, the registry the
    // ingress creates peer sessions in, and the turn starter the queues call.
    // Construction is pure, so startup cannot fail here; `run` starts it once
    // the listener exists.
    let channel = match (channels_configured, turn.as_ref(), registry.as_ref()) {
        (true, Some(runtime), Some(registry)) => Some(ChannelService::new(ChannelServiceDeps {
            index: Arc::clone(&index),
            registry: Arc::clone(registry),
            start: Arc::new(TurnStartHandler::new(Arc::clone(runtime))),
            runtime: Arc::clone(runtime),
            clock: Arc::clone(&clock),
            log: Arc::clone(&log),
            config: Arc::clone(&config_service),
            factory: Arc::new(ChannelAdapterFactory::new(Arc::clone(&secrets)))
                as Arc<dyn AdapterFactory>,
            events: Arc::clone(&channel_events),
        })),
        _ => None,
    };
    // The channel runtime owns the outbox the approval delivery writes to, so
    // it can only exist after the runtime; the sender was created earlier for
    // the turn loop and takes the delivery now.
    if let Some(channel) = channel.as_ref() {
        let delivery = Arc::clone(channel.approval()) as Arc<dyn ChannelApprovalDelivery>;
        approval_sender.install_channel_delivery(delivery);
    }
    // The cron service observes turn ends through the announcer above and
    // delivers through the same runtime and turn starter the channel service
    // uses. It is built after the channel service so its sink can attach.
    let cron = match (turn.as_ref(), registry.as_ref(), cron_events) {
        (Some(runtime), Some(registry), Some(events)) => {
            let archive = Arc::new(CronShellArchive::new(&config.paths));
            // The backend is a cold setting: an explicit `process` choice
            // builds the sandbox executor, anything else builds the host
            // executor. A host executor never falls back to the sandbox, and
            // the sandbox path never falls back to the host.
            let execution = config_service
                .snapshot()
                .0
                .deployment
                .cron
                .as_ref()
                .map(|cron| cron.shell.execution)
                .unwrap_or_default();
            let shell_executor: Arc<dyn ShellExecutor> = match execution {
                rsia_core::config::CronExecutionBackend::Process => Arc::new(
                    SandboxShellExecutor::new(Arc::new(SystemSandboxGateway::new(
                        Arc::clone(&sandbox),
                        Arc::clone(&sandbox_proxy),
                        config.paths.clone(),
                    ))),
                ),
                rsia_core::config::CronExecutionBackend::Host => Arc::new(HostShellExecutor::new(
                    config.paths.clone(),
                    Arc::clone(&config_service),
                    Some(Arc::clone(&host_processes)),
                )),
            };
            let shell_delivery = Arc::new(ShellDelivery::new(
                shell_executor,
                Arc::clone(&archive),
                Arc::clone(&config_service),
                Arc::clone(&clock),
                channel.clone(),
                Arc::clone(&log),
            ));
            let delivery = Arc::new(
                DaemonCronDelivery::new(
                    Arc::clone(runtime),
                    Arc::new(TurnStartHandler::new(Arc::clone(runtime))),
                    Arc::clone(&clock),
                    Arc::new(TokioSleeper),
                )
                .with_shell(shell_delivery),
            );
            if let Some(channel) = channel.as_ref() {
                delivery.attach_channels(channel);
            }
            let published_cron = published.deployment.cron.clone().unwrap_or_default();
            let service = CronService::new(CronServiceDeps {
                paths: config.paths.clone(),
                index: Arc::clone(&index),
                registry: Arc::clone(registry),
                clock: Arc::clone(&clock),
                log: Arc::clone(&log),
                config: Arc::clone(&config_service),
                connections: Arc::clone(&connections),
                poll_interval_ms: published_cron.poll_interval_ms,
                delivery,
                archive,
                sleeper: Arc::new(TokioSleeper),
                events: Some(events),
            });
            let _ = runtime.cron.set(Arc::downgrade(&service));
            Some(service)
        }
        _ => None,
    };
    // The inhibitor is assembled once from the startup publication. A change
    // through `config.apply` is a cold path (power_cold_paths), not a live
    // re-read, because the helper must be owned by this process (spec 168 §5.5).
    let setting = published.deployment.power_config();
    let power = match inhibit_switch(&setting, config.power_env.as_deref()) {
        InhibitSwitch::ConfigOff => {
            log.info("power inhibit disabled reason=config-off");
            None
        }
        InhibitSwitch::EnvOff => {
            log.info("power inhibit disabled reason=env-off");
            None
        }
        InhibitSwitch::On => match (turn.as_ref(), platform_backend()) {
            (Some(runtime), Some(backend)) => Some(SleepInhibitor::new(
                Arc::new(DaemonWork::new(Arc::clone(&runtime.active), cron.clone())),
                backend,
                Arc::clone(&log),
            )),
            // Without a turn runtime there is no cron either, so nothing can be
            // active and the inhibitor stays unassembled.
            (None, _) => None,
            (Some(_), None) => {
                log.warn(&format!(
                    "power inhibit unavailable platform={}",
                    std::env::consts::OS
                ));
                None
            }
        },
    };
    let host_probe = probe_host(&config.paths.root).await;
    let shared = Arc::new(DaemonShared {
        paths: config.paths.clone(),
        started_at: Instant::now(),
        protocol_version: DAEMON_PROTOCOL_VERSION,
        index,
        registry,
        shutdown,
        log: Arc::clone(&log),
        config: config_service,
        provider_builder,
        provider_test_cache: Arc::new(crate::provider_test::TestCache::new()),
        workspace_leases,
        turn,
        estop,
        sandbox,
        host_probe,
        sandbox_proxy,
        secrets,
        oauth,
        connections,
        attachment_hub,
        mcp,
        channel,
        cron,
        security_publication: Arc::new(rsia_core::security::SecurityPublication::new()),
    });
    Ok(Prepared {
        paths: config.paths.clone(),
        shared,
        socket: config.paths.socket.clone(),
        log,
        power,
        max_connections: config.max_connections,
        connection_idle_timeout: config.connection_idle_timeout,
        shutdown_grace: config.shutdown_grace,
        listener,
        identity,
        _lock: lock,
    })
}

/// Open the index and run its migrations.
///
/// A database written by a newer binary is reported as its own variant so the
/// user reads both versions; every other failure names the step.
fn open_index(paths: &DataPaths) -> Result<SqliteIndex, StartupError> {
    match SqliteIndex::open(&paths.db) {
        Ok(index) => Ok(index),
        Err(StorageError::SchemaTooNew { found, supported }) => {
            Err(StartupError::SchemaTooNew { found, supported })
        }
        Err(source) => Err(StartupError::Storage {
            step: "open_index",
            source,
        }),
    }
}

/// Truncate every session's incomplete final line.
///
/// The scan and each truncation are separate failures: the scan step is
/// reported as `session_scan`, a truncation as `torn_tail`.
fn recover_sessions(store: &JsonlEventStore) -> Result<(), StartupError> {
    let sessions = store
        .sessions_on_disk()
        .map_err(|source| StartupError::Storage {
            step: "session_scan",
            source,
        })?;
    for session in sessions {
        store
            .truncate_torn_tail(session)
            .map_err(|source| StartupError::Recovery {
                step: "torn_tail",
                source,
            })?;
    }
    Ok(())
}

/// Open the daemon log, created with the data root.
///
/// `value` is the raw `RSIA_LOG_LEVEL` captured when the run configuration was
/// resolved; the two filter strings are the raw per-source and per-category
/// environment values. This stage never reads the process environment itself.
fn open_log(
    paths: &DataPaths,
    cli_level: Option<LogLevel>,
    value: Option<&str>,
    sources: Option<&str>,
    categories: Option<&str>,
) -> Result<DaemonLog, StartupError> {
    let (level, fallback) = resolve_level(cli_level, value);
    let mut filter = LevelFilter::new(level);
    let mut warnings = filter.set_from_sources(sources.unwrap_or(""));
    warnings.extend(filter.set_from_categories(categories.unwrap_or("")));
    let log = DaemonLog::open_with_filter(&paths.logs, level, filter).map_err(|error| {
        StartupError::Storage {
            step: "open_log",
            source: StorageError::Io {
                path: paths.logs.clone(),
                detail: error.to_string(),
            },
        }
    })?;
    if let Some(reason) = fallback {
        log.warn(&reason);
    }
    for warning in warnings {
        log.warn(&warning);
    }
    log.info(&format!(
        "log level={} path={}",
        log.level().as_str(),
        log.path().display()
    ));
    log.record(
        LogRecord::new(
            LogLevel::Info,
            LogSource::Kernel,
            "daemon.startup",
            "log opened",
        )
        .field("version", env!("CARGO_PKG_VERSION")),
    );
    Ok(log)
}

/// Map a socket path check failure to its startup error.
fn socket_path_error(error: LayoutError) -> StartupError {
    match error {
        LayoutError::SocketPathTooLong { len, max } => StartupError::SocketTooLong { len, max },
        other => StartupError::Layout(other),
    }
}

/// Bind the daemon's Unix socket.
#[cfg(unix)]
fn bind_listener(path: &Path) -> Result<UnixListener, StartupError> {
    UnixListener::bind(path).map_err(|error| StartupError::Bind {
        path: path.to_path_buf(),
        detail: error.to_string(),
    })
}

/// A platform without Unix sockets cannot serve the daemon.
#[cfg(not(unix))]
fn bind_listener(path: &Path) -> Result<(), StartupError> {
    Err(StartupError::Bind {
        path: path.to_path_buf(),
        detail: "unix sockets are not available on this platform".to_owned(),
    })
}

/// Map a socket preparation failure to its startup error.
fn socket_state_error(error: LayoutError) -> StartupError {
    match error {
        LayoutError::SocketPathOccupied { path } => StartupError::SocketOccupied { path },
        other => StartupError::Layout(other),
    }
}

/// Whether the deployment omitted `[context] total`.
fn budget_total_defaulted(deployment: &rsia_core::config::DeploymentConfig) -> bool {
    deployment
        .context_budget
        .as_ref()
        .and_then(|table| table.total)
        .is_none()
}

/// The log lines that report the resolved host tools (spec 243): how many PATH
/// entries were searched, then each tool's absolute path or `missing`.
fn host_tool_lines(tools: &HostTools, entries: usize) -> [String; 3] {
    let show = |path: &Option<PathBuf>| {
        path.as_ref()
            .map_or_else(|| "missing".to_owned(), |path| path.display().to_string())
    };
    [
        format!("host.path entries={entries}"),
        format!("host.tool name=gh path={}", show(&tools.gh)),
        format!("host.tool name=git path={}", show(&tools.git)),
    ]
}

/// Runs the host executor's own construction path once at startup.
///
/// The probe uses the same `/bin/sh -c true`, environment model, cwd, and
/// termination options a real host shell uses. A failure is reported, never
/// treated as a daemon startup failure.
async fn probe_host(cwd: &std::path::Path) -> String {
    use rsia_core::tools::shell::{
        CommandExecutor, CommandPolicy, EnvModel, ExecRequest, ExecutionBackend, HostExecutor,
        SIGTERM_GRACE_MS, SandboxCapabilities, ShellOrigin, ShellRequest, evaluate,
    };
    let mut policy =
        CommandPolicy::new(vec![cwd.to_path_buf()], vec![cwd.to_path_buf()], Vec::new());
    policy.capabilities = SandboxCapabilities::host();
    policy.execution = ExecutionBackend::Host;
    policy.origin = ShellOrigin::Agent;
    policy.env_model = EnvModel::Inherit;
    let request = ShellRequest {
        yield_ms: None,
        persist: None,
        pty: None,
        argv: Some(vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "true".to_owned(),
        ]),
        command: None,
        cwd: Some(cwd.to_string_lossy().into_owned()),
        timeout_ms: Some(5_000),
        escalate: None,
        wait_for_previous: false,
    };
    let plan = match evaluate(&request, &policy, cwd, None) {
        Ok(plan) => plan,
        Err(error) => return format!("unavailable: {error:?}"),
    };
    let executor = HostExecutor::new(SIGTERM_GRACE_MS, None);
    match executor
        .execute(
            ExecRequest {
                plan,
                capture_max_bytes: 1024,
                git_author: None,
                client_env: None,
                grace_ms: SIGTERM_GRACE_MS,
                identity_registry: None,
                call_id: None,
                protected_write: None,
            },
            rsia_extension::CancelToken::new(),
        )
        .await
    {
        Ok(capture) if capture.status == 0 => "available".to_owned(),
        Ok(capture) => format!("unavailable: exit {}", capture.status),
        Err(error) => format!("unavailable: {error:?}"),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::path::PathBuf;

    use super::SocketIdentity;
    use super::bridge_socket_root;
    use super::budget_total_defaulted;
    use super::host_tool_lines;

    /// The bridge socket exists only where a bridge does: macOS binds nothing
    /// under the data root and reports no socket.
    #[test]
    fn the_bridge_socket_root_follows_the_platform() {
        let root = Path::new("/data");
        let expected = if cfg!(target_os = "linux") {
            Some(root.join("tmp").join("proxy"))
        } else {
            None
        };
        assert_eq!(bridge_socket_root(root), expected);
    }

    #[test]
    fn a_missing_or_empty_context_table_defaults_the_total() {
        let mut deployment = rsia_core::config::DeploymentConfig {
            shell: None,
            schema: String::new(),
            model: None,
            context_budget: None,
            sandbox: None,
            ssh: None,
            git: None,
            mcp: None,
            permissions: None,
            channels: None,
            providers: Vec::new(),
            agents: std::collections::BTreeMap::new(),
            model_aliases: std::collections::BTreeMap::new(),
            agent: None,
            tui: None,
            cron: None,
            goal: None,
            power: None,
        };
        assert!(budget_total_defaulted(&deployment));

        deployment.context_budget = Some(rsia_core::config::ContextBudgetTable::default());
        assert!(budget_total_defaulted(&deployment));

        deployment.context_budget = Some(rsia_core::config::ContextBudgetTable {
            total: Some(100_000),
            ..Default::default()
        });
        assert!(!budget_total_defaulted(&deployment));
    }

    #[cfg(unix)]
    #[test]
    fn an_identity_matches_only_the_file_it_captured() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        std::fs::write(&first, b"").expect("first file");
        std::fs::write(&second, b"").expect("second file");
        let identity = SocketIdentity::capture(&first).expect("capture");
        assert!(identity.matches(&first));
        assert!(!identity.matches(&second));
        assert!(!identity.matches(Path::new("/nonexistent/rsia.sock")));
    }

    #[cfg(unix)]
    #[test]
    fn removal_is_refused_when_the_path_belongs_to_another_file() {
        let temp = tempfile::tempdir().expect("temporary directory");
        let first = temp.path().join("first");
        let second = temp.path().join("second");
        std::fs::write(&first, b"").expect("first file");
        let identity = SocketIdentity::capture(&first).expect("capture");
        std::fs::rename(&first, &second).expect("move the file");
        std::fs::write(&first, b"replacement").expect("replacement file");
        assert!(!identity.remove_if_ours(&first));
        assert!(first.exists());
    }

    #[test]
    fn the_host_tool_lines_name_the_path_and_both_tools() {
        let tools = rsia_core::sandbox::HostTools {
            gh: Some(PathBuf::from("/opt/gh")),
            git: None,
        };
        assert_eq!(
            host_tool_lines(&tools, 3),
            [
                "host.path entries=3".to_owned(),
                "host.tool name=gh path=/opt/gh".to_owned(),
                "host.tool name=git path=missing".to_owned(),
            ]
        );
    }
}
