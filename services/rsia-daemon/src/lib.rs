//! The rsia daemon: run configuration, startup, connection serving, and the
//! process run loop.
//!
//! The library holds every piece the binary drives, so connection limits, idle
//! semantics, and startup stages can be asserted in process; `main.rs` only
//! parses arguments and sequences [`prepare`](startup::prepare) and
//! [`run`](run::run).

pub mod activity;
pub mod agent;
pub mod agent_create;
pub mod announce;
pub mod approval;
mod approval_history;
pub mod attachment;
pub mod attachment_hub;
pub mod attachment_replay;
pub mod blob;
pub mod channel;
pub mod client_env;
pub mod config;
pub mod config_models;
pub mod connection;
pub mod credential;
pub mod cron;
pub mod error;
pub mod estop;
pub mod file_change;
pub mod frames;
pub mod gc;
pub mod goal;
pub mod handlers;
mod import;
mod keyed_lock;
pub mod log;
pub mod log_record;
pub mod mcp;
pub mod memory;
mod model_display;
pub mod model_limits;
pub mod permissions;
pub mod power;
pub mod provider;
pub mod provider_test;
pub mod publication;
pub mod router;
pub mod run;
pub mod sandbox_proxy;
pub mod security_profile;
pub mod server;
pub mod session;
pub mod session_effort;
pub mod session_events;
pub mod session_model;
pub mod shell_user;
pub mod signals;
pub mod skill_cache;
pub mod skills;
pub mod startup;
pub mod subagent;
mod sync;
pub mod todo;
pub mod turn;
pub mod turn_context;
pub mod ui_facts;
pub mod ui_page;
pub mod workspace;
pub mod workspace_lease;
pub mod workspace_trust;
pub mod workspace_write_authorization;
pub mod write_authorization;

pub use activity::{ConnectionActivity, InFlight};
pub use announce::{
    ConnectionAnnouncer, EventAnnouncer, live_notifications, message_created_payload,
    replay_notification,
};
pub use approval::{
    ApprovalHub, ApprovalRespondHandler, DaemonApprovalSender, RulesAddHandler, RulesListHandler,
    RulesRevokeHandler,
};
pub use attachment_hub::{ATTACHMENT_QUEUE_CAPACITY, Attachment, AttachmentHub, CloseReason};
pub use attachment_replay::{
    REPLAY_PAGE_BYTES, REPLAY_PAGE_EVENTS, ReplayPage, ReplayReport, ReplaySend, ReplayStatus,
    replay,
};
pub use channel::events::ChannelEventHub;
pub use config::{
    ArgError, CliArgs, DAEMON_PROTOCOL_VERSION, DEFAULT_CONNECTION_IDLE_TIMEOUT,
    DEFAULT_MAX_CONNECTIONS, DEFAULT_SHUTDOWN_GRACE, DaemonRunConfig, HELP, Invocation,
    VERSION_LINE, parse_args, run_config, run_config_with,
};
pub use connection::{ConnectionSenders, NotificationQueue, serve_connection};
#[doc(hidden)]
pub use cron::methods::{CronListHandler, CronRunsHandler};
pub use cron::{
    CLAIM_TTL_SECONDS, CronCreate, CronDeliverySink, CronEventAnnouncer, CronPrincipal,
    CronRunObserver, CronService, CronServiceDeps, CronShellArchive, CronSleeper, CronUpdate,
    DaemonCronDelivery, DeliveryOutcome, DeliveryRequest, MAX_CONCURRENT_RUNS_CEILING, Misfire,
    RUN_TIMEOUT_SECONDS, RecoveryReport, ShellDelivery, ShellExecutor, ShellRunOutcome,
    ShellRunRequest, StartupReport, TickReport, TokioSleeper, TurnEndNotice, claim_ttl_seconds,
    classify_misfire,
};
pub use error::StartupError;
pub use estop::handlers::{SecurityEstopHandler, SecurityResumeHandler};
pub use estop::{
    EngageOutcome, EstopService, EstopSnapshot, EstopState, ResumeError, ResumeOutcome,
};
pub use file_change::DaemonFileChangeSink;
pub use goal::{GoalStore, GoalTool, NoQueuedInput, QueuedInput};
pub use handlers::{
    CapabilitiesHandler, ClientCapabilitiesHandler, HealthHandler, SecurityStatusHandler,
};
pub use log::DaemonLog;
pub use log_record::LogRecordHandler;
pub use mcp::{LoginError, LoginOutcome, LoginStart, McpHost, McpToolProvider};
pub use memory::{MemoryLoadError, MemoryStore, MemoryTool};
pub use permissions::{
    PermError, PermissionService, SESSION_GRANT_LIMIT, SessionGrantLimit, TurnPermissionEvaluator,
};
pub use provider::DaemonDiagnostics;
pub use provider_test::{ProviderTestHandler, TestCache};
pub use publication::handlers::{ConfigApplyHandler, ConfigGetHandler, ConfigStatusHandler};
pub use publication::{
    ConfigApplyOutcome, ConfigApplyRequest, ConfigDocument, ConfigService, ConfigServiceDeps,
    ConfigServiceError, ConfigStatus, ProviderFactory, PublicationStore, PublicationWriter,
};
pub use router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta, Router};
pub use run::run;
pub use server::{Running, serve, start};
pub use session::{
    ConnectionAttachments, SessionAttachHandler, SessionCreateHandler, SessionDeleteHandler,
    SessionDetachHandler, SessionListHandler,
};
pub use session_events::SessionEventWriter;
pub use skill_cache::{KnownWorkspace, SkillCache, SkillScan};
pub use startup::{Prepared, RECOVERY_DELEGATED, SocketIdentity, prepare, prepare_with_secrets};
pub use todo::{TodoTool, TodoWriteOutcome, TodoWriteStore};
pub use turn::{
    AppendedEvent, ConnectionNotifier, DeltaNotice, MessageCompletedNotice, PENDING_INPUT_CAPACITY,
    QueueFull, SessionInputQueue, ToolingDeps, ToolingError, TurnError, TurnInputQueue,
    TurnJournal, TurnNotifier, TurnRuntime, TurnStartHandler, TurnTooling, build_turn_tooling,
};
pub use turn_context::{
    SystemClock, TurnContextClock, TurnContextError, TurnContextService, TurnGate, TurnLease,
    TurnStart,
};
pub use ui_page::{
    SessionUiPageHandler, UI_PAGE_DEFAULT_LIMIT, UI_PAGE_MAX_LIMIT, UiPageRequest, build_ui_page,
    derive_title, project_nodes,
};
pub use workspace_lease::{RootLease, SweepReport, WorkspaceLeases};
pub use workspace_write_authorization::{
    WorkspaceWriteAuthorizationAudit, WorkspaceWriteAuthorizationHandler,
};
pub use write_authorization::{
    AuthorizationCheck, WORKSPACE_WRITE_SCOPE, WriteAuthorizationError, WriteAuthorizationService,
};
