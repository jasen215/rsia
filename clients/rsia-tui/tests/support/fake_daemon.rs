//! An in-process fake daemon for the startup and acceptance tests.
//!
//! Every transport the factory hands out is one half of a `tokio::io::duplex`
//! pair; the other half is delivered to a per-connection handler task. Each
//! handler answers the handshake, `session.create`, `session.ui_page`, and
//! `session.attach`, and records what the client asked for.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_client::{ClientError, Transport};
use rsia_protocol::{
    AgentId, ClientId, Cursor, EffortSourceView, ErrorCode, ErrorObject, EventId, MessageId,
    ModelSourceView, NotificationEnvelope, Outgoing, Page, PresetId, Request, Response, SessionId,
    SessionSummary, Timestamp, TurnEndReason, TurnId, UserShellRunId, WorkspaceId, WorkspaceTrust,
    encode_frame,
};
use rsia_tui::session::{OpenedSession, SessionFactory, Startup, StartupEvent, start};
use rsia_ui_model::wire::{UiBlockWire, UiFactsWire, UiNodeKindWire, UiNodeWire, UiPageWire};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader, DuplexStream};
use tokio::sync::{mpsc, watch};

/// The default per-connection buffer for the duplex pipe.
const PIPE_BYTES: usize = 64 * 1024;

/// How the fake daemon behaves at each attach.
#[derive(Clone)]
struct Options {
    /// Whether the handshake advertises `session.ui_page`.
    declare_ui_page: bool,
    /// The workspace identity `session.create` returns and pages carry.
    workspace_id: WorkspaceId,
    /// Highest seq the `session.ui_page` answer covers.
    last_seq: u64,
    /// How many leading `session.ui_page` requests never receive a response.
    page_timeouts: u32,
    /// Serve a synthetic paged transcript of `last_seq` nodes.
    paged: bool,
    /// Fail every `session.ui_page` request after this many answers.
    page_error_after: Option<u32>,
    /// Drop the first `turn.start` connection without answering or echoing.
    drop_after_turn_start: bool,
    /// How many `message.delta` frames to inject on every attach.
    burst: usize,
    /// Whether the first attach drops and every later attach stays pending.
    flaky: bool,
    /// Whether `session.ui_page` reports a running turn.
    active_turn: bool,
    /// Whether the first attach drops and the second succeeds with a message.
    recover: bool,
    /// Whether `session.cancel` is followed by `turn.finished`.
    cancel_finishes_turn: bool,
    /// The approval id a `session.ui_page` fixture carries, if any.
    pending_interaction: Option<String>,
    /// Whether that approval offers the `always_allow` option.
    approval_can_remember: bool,
    /// Whether that approval offers the `allow_session` option.
    approval_can_remember_session: bool,
    /// The `always_allow` label; `None` uses the generic wording.
    approval_summary: Option<String>,
    /// One assistant message the `session.ui_page` answer carries.
    page_text: Option<String>,
    /// After this many `session.ui_page` answers, serve an empty page.
    ///
    /// A later reload then replaces the page with no nodes, which makes a node
    /// a live selection was anchored to vanish.
    empty_page_after: Option<u32>,
    /// How many `session.warning` events to replay from seq 1 on the first
    /// attach.
    replay_events: usize,
    /// Overrides `replayed_through`; a value above the sent count keeps the
    /// replay active until it is cancelled.
    replay_declared_through: Option<u64>,
    /// How many assistant messages the `session.ui_page` answer carries and a
    /// resync replay sends from seq 1.
    resync_messages: usize,
    /// How long the first successful attach stays live before dropping.
    drop_first_after: Option<Duration>,
    /// How many attaches after the first drop without answering.
    fail_attaches: u32,
    /// How long `turn.start` waits before echoing and answering, so the
    /// submit stays in flight.
    turn_delay: Duration,
    /// Whether `turn.start` answers with an error.
    turn_fails: bool,
    /// Whether `approval.respond` answers with an error and no decision.
    approval_fails: bool,
    /// The `config.get` result; `None` answers `NotImplemented`.
    config_get: Option<Value>,
    /// Whether `blob.put` answers with a validation error.
    blob_put_fails: bool,
    /// The security profile the `session.ui_page` answer carries.
    security_profile: Option<String>,
    /// The workspace trust `workspace.get` returns and `workspace.update`
    /// starts from.
    workspace_trust: WorkspaceTrust,
    /// Whether `workspace.get` answers with an error.
    workspace_get_fails: bool,
    /// Whether `workspace.update` answers with an error.
    workspace_update_fails: bool,
    /// Whether `workspace.write_authorization` answers with an error.
    write_authorization_fails: bool,
    /// Whether the `status` action of `workspace.write_authorization` answers
    /// with an error while every write still succeeds.
    write_authorization_status_fails: bool,
    /// The fixed `workspace.write_authorization` result, overriding the
    /// action-derived default.
    write_authorization_view: Option<Value>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            declare_ui_page: true,
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            last_seq: 0,
            page_timeouts: 0,
            paged: false,
            page_error_after: None,
            drop_after_turn_start: false,
            burst: 0,
            flaky: false,
            active_turn: false,
            recover: false,
            cancel_finishes_turn: false,
            pending_interaction: None,
            approval_can_remember: true,
            approval_can_remember_session: false,
            approval_summary: None,
            page_text: None,
            empty_page_after: None,
            replay_events: 0,
            replay_declared_through: None,
            resync_messages: 0,
            drop_first_after: None,
            fail_attaches: 0,
            turn_delay: Duration::ZERO,
            turn_fails: false,
            approval_fails: false,
            config_get: None,
            blob_put_fails: false,
            security_profile: None,
            // Most fixtures do not exercise trust; trusted keeps the startup
            // prompt out of their input. Trust-specific tests opt in with
            // `fake_with_workspace_trust`, including the production default
            // `Untrusted`.
            workspace_trust: WorkspaceTrust::Trusted,
            workspace_get_fails: false,
            workspace_update_fails: false,
            write_authorization_fails: false,
            write_authorization_status_fails: false,
            write_authorization_view: None,
        }
    }
}

/// One `turn.start` the fake daemon received.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TurnRequest {
    /// The text block the client sent.
    pub text: String,
    /// The client-generated user message id.
    pub message_id: Option<String>,
    /// The idempotency key the client attached.
    pub idempotency_key: Option<String>,
}

/// Everything the fake daemon records and serves.
struct State {
    session_id: SessionId,
    agent_id: AgentId,
    workspace_id: WorkspaceId,
    options: Options,
    /// The next session seq this daemon may emit.
    seq: AtomicU64,
    /// Messages the resync fixture persists and replays.
    replay_messages: Vec<(MessageId, String)>,
    /// Whether the one-shot turn.start drop was used.
    turn_drop_used: AtomicBool,
    /// Whether a `shell.user_exec` is followed by a finished notice.
    shell_finishes: AtomicBool,
    /// Whether the first non-empty `add_dirs` turn.start is rejected once.
    reject_add_dirs_once: AtomicBool,
    /// Whether that one-shot rejection was used.
    add_dirs_reject_used: AtomicBool,
    /// The last `turn.finished` reason this daemon sent.
    last_turn_end_reason: Mutex<Option<String>>,
    page_requests: AtomicU32,
    attach_requests: AtomicU32,
    cancel_requests: AtomicU32,
    approval_requests: AtomicU32,
    /// The params of every `approval.respond`, in arrival order.
    approval_params: Mutex<Vec<Value>>,
    attach_from_seq: AtomicU64,
    detach_requests: AtomicU32,
    /// Every parsed request, for commands that must not reach the daemon.
    request_count: AtomicU32,
    turn_requests: Mutex<Vec<TurnRequest>>,
    /// The complete params of every `turn.start`, for attachment assertions.
    turn_params: Mutex<Vec<Value>>,
    /// The `config.models` answer, when a test supplied one.
    models: Mutex<Option<Value>>,
    /// The coded error `config.models` returns instead of an answer.
    models_error: Mutex<Option<ErrorCode>>,
    /// A coded error `config.models` returns once, then forgets.
    models_error_once: Mutex<Option<ErrorCode>>,
    /// The `config.status` answer, when a test supplied one.
    config_status: Mutex<Option<Value>>,
    /// The coded error `config.status` returns instead of an answer.
    config_status_error: Mutex<Option<ErrorCode>>,
    /// The coded error `config.apply` returns instead of an answer.
    apply_error: Mutex<Option<ErrorCode>>,
    /// The params of every `config.apply` with the transport fields removed,
    /// in arrival order. The idempotency key is random per request and
    /// `protocol_version` is connection state, so assertions compare the
    /// command's own fields.
    apply_requests: Mutex<Vec<Value>>,
    /// The coded error `skills.list` returns instead of an answer.
    skills_error: Mutex<Option<ErrorCode>>,
    /// The names `skills.list` answers with; `None` answers `["foo"]`.
    skills: Mutex<Option<Vec<String>>>,
    /// How many `skills.list` requests the daemon received.
    skills_list_requests: AtomicU32,
    /// The `mcp` rows `security.status` answers with; `None` answers `null`.
    security_mcp: Mutex<Option<Value>>,
    /// The coded error `security.status` returns instead of an answer.
    security_error: Mutex<Option<ErrorCode>>,
    /// A coded error `security.status` returns once, then forgets.
    security_error_once: Mutex<Option<ErrorCode>>,
    /// How many `security.status` requests the daemon received.
    security_status_requests: AtomicU32,
    /// The coded error `session.model` returns instead of an answer.
    session_model_error: Mutex<Option<ErrorCode>>,
    /// The source a successful `session.model` response reports.
    session_model_source: Mutex<ModelSourceView>,
    /// The params of every `session.model` with the transport fields removed.
    session_model_requests: Mutex<Vec<Value>>,
    /// The pair a successful `session.model { alias }` response reports.
    session_model_alias_pair: Mutex<Option<(String, String)>>,
    /// The coded error `session.effort` returns instead of an answer.
    session_effort_error: Mutex<Option<ErrorCode>>,
    /// The source a successful `session.effort` response reports.
    session_effort_source: Mutex<EffortSourceView>,
    /// The params of every `session.effort` with the transport fields removed.
    session_effort_requests: Mutex<Vec<Value>>,
    /// The `facts.model` a `session.ui_page` fixture carries, if any.
    page_model: Mutex<Option<(String, String, Option<String>)>>,
    config_models_requests: AtomicU32,
    config_status_requests: AtomicU32,
    /// The params carried by the most recent `config.models` request.
    last_models_params: Mutex<Option<Value>>,
    /// Whether that request carried an idempotency key.
    last_models_key_present: Mutex<Option<bool>>,
    /// The `session.list` fixture, in daemon order.
    sessions: Mutex<Vec<SessionSummary>>,
    /// The `approval.rules.list` answer, when a test supplied one.
    rules: Mutex<Option<Value>>,
    /// The params of every `approval.rules.list`, in arrival order.
    rules_list_params: Mutex<Vec<Value>>,
    /// The params of every `approval.rules.add`, in arrival order.
    rules_add_params: Mutex<Vec<Value>>,
    /// The params of every `approval.rules.revoke`, in arrival order.
    rules_revoke_params: Mutex<Vec<Value>>,
    /// Whether each `approval.rules.add` request carried an idempotency key.
    rules_add_key_present: Mutex<Vec<bool>>,
    /// How many `session.list` requests the daemon received.
    session_list_requests: AtomicU32,
    /// The params carried by the most recent `session.list` request.
    last_session_list_params: Mutex<Option<Value>>,
    /// How many sessions each `session.list` page holds; all when `None`.
    session_page: Mutex<Option<usize>>,
    /// The 1-based `session.list` request that fails instead of answering.
    session_list_failure: Mutex<Option<u32>>,
    /// The fixture id a `/new` create returns, its page serves, and its attach
    /// targets.
    created_session: Mutex<Option<SessionId>>,
    /// The assistant text the `/new`-created session's page carries.
    created_page_text: Mutex<Option<String>>,
    /// Whether an attach to `created_session` drops the socket.
    created_attach_fails: AtomicBool,
    /// Sessions whose attach drops the socket.
    failing_attaches: Mutex<Vec<SessionId>>,
    /// How many attached connections the daemon saw close.
    closed_attachments: AtomicU32,
    /// Every `/new`-shaped `session.create`, in arrival order.
    create_requests: Mutex<Vec<Value>>,
    /// The workspace trust `workspace.get` returns and `workspace.update`
    /// changes.
    workspace_trust: Mutex<WorkspaceTrust>,
    /// The params of every `workspace.update`, in arrival order.
    workspace_update_requests: Mutex<Vec<Value>>,
    /// The params of every `workspace.write_authorization`, in arrival order.
    write_authorization_requests: Mutex<Vec<Value>>,
    /// Whether a grant is currently recorded, so a revoke with none answers
    /// `not_configured` like the daemon's empty store.
    write_authorization_granted: Mutex<bool>,
}

/// A handle on what the fake daemon observed.
pub struct FakeDaemon {
    state: Arc<State>,
    factory: SessionFactory,
    accept: tokio::task::JoinHandle<()>,
}

impl FakeDaemon {
    /// The `from_seq` of the most recent `session.attach`.
    pub fn attach_from_seq(&self) -> u64 {
        self.state.attach_from_seq.load(Ordering::SeqCst)
    }

    /// How many `session.ui_page` requests the daemon received.
    pub fn ui_page_requests(&self) -> u32 {
        self.state.page_requests.load(Ordering::SeqCst)
    }

    /// Make the first non-empty `add_dirs` `turn.start` fail once.
    #[must_use]
    pub fn with_reject_add_dirs_once(self) -> Self {
        self.state
            .reject_add_dirs_once
            .store(true, Ordering::SeqCst);
        self
    }

    /// How many `session.detach` requests the daemon received.
    pub fn detach_requests(&self) -> u32 {
        self.state.detach_requests.load(Ordering::SeqCst)
    }

    /// How many `session.attach` requests the daemon received.
    pub fn attach_requests(&self) -> u32 {
        self.state.attach_requests.load(Ordering::SeqCst)
    }

    /// How many `session.cancel` requests the daemon received.
    pub fn cancel_requests(&self) -> u32 {
        self.state.cancel_requests.load(Ordering::SeqCst)
    }

    /// How many `approval.respond` requests the daemon received.
    pub fn approval_requests(&self) -> u32 {
        self.state.approval_requests.load(Ordering::SeqCst)
    }

    /// Finishes every `shell.user_exec` with one `shell.user_finished`.
    #[must_use]
    pub fn with_shell_finishes(self) -> Self {
        self.state.shell_finishes.store(true, Ordering::SeqCst);
        self
    }

    /// Gives the `/new`-created session a page carrying `text`.
    #[must_use]
    pub fn with_created_page_text(self, text: &str) -> Self {
        *self
            .state
            .created_page_text
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(text.to_string());
        self
    }

    /// The params of every `approval.respond` request, in arrival order.
    pub fn approval_params(&self) -> Vec<Value> {
        self.state
            .approval_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Replaces the `approval.rules.list` answer served by this daemon.
    #[must_use]
    pub fn with_rules(self, rules: Value) -> Self {
        *self
            .state
            .rules
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(rules);
        self
    }

    /// The params of every `approval.rules.list`, in arrival order.
    pub fn rules_list_params(&self) -> Vec<Value> {
        self.state
            .rules_list_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// The params of every `approval.rules.add`, in arrival order.
    pub fn rules_add_params(&self) -> Vec<Value> {
        self.state
            .rules_add_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// The params of every `approval.rules.revoke`, in arrival order.
    pub fn rules_revoke_params(&self) -> Vec<Value> {
        self.state
            .rules_revoke_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Whether each `approval.rules.add` carried an idempotency key.
    pub fn rules_add_keys(&self) -> Vec<bool> {
        self.state
            .rules_add_key_present
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Every request the daemon parsed, in arrival order.
    pub fn requests(&self) -> u32 {
        self.state.request_count.load(Ordering::SeqCst)
    }

    /// The params of every `workspace.update`, in arrival order.
    pub fn workspace_update_requests(&self) -> Vec<Value> {
        self.state
            .workspace_update_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// The params of every `workspace.write_authorization`, in arrival order.
    pub fn write_authorization_requests(&self) -> Vec<Value> {
        self.state
            .write_authorization_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Replaces the `config.models` answer served on this daemon.
    #[must_use]
    pub fn with_models(self, models: Value) -> Self {
        *self
            .state
            .models
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(models);
        self
    }

    /// Makes `config.models` answer with `code` instead of a catalogue.
    #[must_use]
    pub fn with_models_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .models_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Makes the next `config.models` answer with `code`, then serve normally.
    #[must_use]
    pub fn with_models_error_once(self, code: ErrorCode) -> Self {
        *self
            .state
            .models_error_once
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Replaces the `config.status` answer served on this daemon.
    #[must_use]
    pub fn with_config_status(self, status: Value) -> Self {
        *self
            .state
            .config_status
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(status);
        self
    }

    /// Makes `config.status` answer with `code` instead of a status view.
    #[must_use]
    pub fn with_config_status_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .config_status_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Makes `config.apply` answer with `code` instead of a result view.
    #[must_use]
    pub fn with_apply_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .apply_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// The params of every `config.apply` without `idempotency_key` and
    /// `protocol_version`, in arrival order.
    pub fn apply_requests(&self) -> Vec<Value> {
        self.state
            .apply_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Makes `skills.list` answer with `code` instead of the fixture names.
    #[must_use]
    pub fn with_skills_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .skills_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Replaces the names `skills.list` answers with.
    #[must_use]
    pub fn with_skills(self, names: &[&str]) -> Self {
        *self
            .state
            .skills
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            Some(names.iter().map(|name| (*name).to_string()).collect());
        self
    }

    /// Makes `security.status` answer with `rows` as its `mcp` list.
    #[must_use]
    pub fn with_mcp_rows(self, rows: Value) -> Self {
        *self
            .state
            .security_mcp
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(rows);
        self
    }

    /// Replaces the `mcp` rows the next `security.status` answers with.
    pub fn set_mcp_rows(&self, rows: Value) {
        *self
            .state
            .security_mcp
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(rows);
    }

    /// Makes `security.status` answer with `code` instead of a status view.
    #[must_use]
    pub fn with_security_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .security_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Makes the next `security.status` answer with `code`, then succeed again.
    pub fn set_security_error_once(&self, code: ErrorCode) {
        *self
            .state
            .security_error_once
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
    }

    /// Makes both top-bar count queries fail transiently, so they publish no
    /// notice and add no frame.
    #[must_use]
    pub fn with_quiet_counts(self) -> Self {
        self.with_skills_error(ErrorCode::InternalError)
            .with_security_error(ErrorCode::InternalError)
    }

    /// How many `security.status` requests the daemon received.
    pub fn security_status_requests(&self) -> u32 {
        self.state.security_status_requests.load(Ordering::SeqCst)
    }

    /// How many `skills.list` requests the daemon received.
    pub fn skills_list_requests(&self) -> u32 {
        self.state.skills_list_requests.load(Ordering::SeqCst)
    }

    /// Sets the source a successful `session.model` response reports.
    #[must_use]
    pub fn with_session_model(self, source: ModelSourceView) -> Self {
        *self
            .state
            .session_model_source
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = source;
        self
    }

    /// Sets the pair a successful `session.model { alias }` response reports.
    #[must_use]
    pub fn with_session_model_alias(self, provider_id: &str, model: &str) -> Self {
        *self
            .state
            .session_model_alias_pair
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) =
            Some((provider_id.into(), model.into()));
        self
    }

    /// Makes `session.model` answer with `code` from the start.
    #[must_use]
    pub fn with_session_model_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .session_model_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Makes `session.model` answer with `code` from now on.
    pub fn set_session_model_error(&self, code: ErrorCode) {
        *self
            .state
            .session_model_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
    }

    /// The params of every `session.model` without transport fields.
    pub fn session_model_requests(&self) -> Vec<Value> {
        self.state
            .session_model_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Makes the `session.ui_page` facts report this model and effort.
    pub fn with_page_model(self, provider_id: &str, model: &str, effort: Option<&str>) -> Self {
        *self
            .state
            .page_model
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some((
            provider_id.to_string(),
            model.to_string(),
            effort.map(str::to_string),
        ));
        self
    }

    /// Makes `session.effort` answer with `code` from the start.
    pub fn with_session_effort_error(self, code: ErrorCode) -> Self {
        *self
            .state
            .session_effort_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
        self
    }

    /// Makes `session.effort` answer with `code` from now on.
    pub fn set_session_effort_error(&self, code: ErrorCode) {
        *self
            .state
            .session_effort_error
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(code);
    }

    /// Changes the source a successful `session.effort` response reports.
    pub fn set_session_effort_source(&self, source: EffortSourceView) {
        *self
            .state
            .session_effort_source
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = source;
    }

    /// The params of every `session.effort` without transport fields.
    pub fn session_effort_requests(&self) -> Vec<Value> {
        self.state
            .session_effort_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// How many `config.models` requests the daemon received.
    pub fn config_models_requests(&self) -> u32 {
        self.state.config_models_requests.load(Ordering::SeqCst)
    }

    /// How many `config.status` requests the daemon received.
    pub fn config_status_requests(&self) -> u32 {
        self.state.config_status_requests.load(Ordering::SeqCst)
    }

    /// The params carried by the most recent `config.models` request.
    pub fn last_config_models_params(&self) -> Option<Value> {
        self.state
            .last_models_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Whether the most recent `config.models` request carried an
    /// `idempotency_key`.
    pub fn config_models_key_present(&self) -> Option<bool> {
        *self
            .state
            .last_models_key_present
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// The agent identity the fake page and catalogue belong to.
    pub fn agent_id(&self) -> AgentId {
        self.state.agent_id.clone()
    }

    /// The session identity the fake daemon creates and pages.
    pub fn session_id(&self) -> SessionId {
        self.state.session_id
    }

    /// The workspace identity the fake daemon creates and pages.
    pub fn workspace_id(&self) -> WorkspaceId {
        self.state.workspace_id.clone()
    }

    /// Replaces the `session.list` fixture served on this daemon.
    #[must_use]
    pub fn with_sessions(self, sessions: Vec<SessionSummary>) -> Self {
        *self
            .state
            .sessions
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = sessions;
        self
    }

    /// Serves a session a `/new` create can switch to.
    ///
    /// The fixture id is fixed so a status note can name its eight-character
    /// prefix. Startup keeps creating the default session: only a create
    /// without a `cwd` (the `/new` shape) returns this id.
    #[must_use]
    pub fn with_created_session(self) -> Self {
        *self
            .state
            .created_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(created_session_id());
        self
    }

    /// The session id `/new` creates, or `None` when no created session is
    /// configured.
    ///
    /// Tests compare against this instead of a literal so an id mismatch fails
    /// at the assertion instead of timing out in a `wait_until`.
    pub fn created_session_id(&self) -> Option<SessionId> {
        *self
            .state
            .created_session
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Like [`with_created_session`](Self::with_created_session), but the
    /// attach to the created session drops its socket so the switch fails.
    #[must_use]
    pub fn with_created_session_failing_attach(self) -> Self {
        let daemon = self.with_created_session();
        daemon
            .state
            .created_attach_fails
            .store(true, Ordering::SeqCst);
        daemon
    }

    /// Every `session.create` a `/new` sent, in arrival order.
    ///
    /// The startup create carries a `cwd` and is not included: `/new` is the
    /// only create that asks for a session without one.
    pub fn create_requests(&self) -> Vec<Value> {
        self.state
            .create_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Makes the attach to `session_id` drop its socket.
    #[must_use]
    pub fn with_failing_attach(self, session_id: SessionId) -> Self {
        self.state
            .failing_attaches
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push(session_id);
        self
    }

    /// How many attached connections have closed.
    pub fn closed_attachments(&self) -> u32 {
        self.state.closed_attachments.load(Ordering::SeqCst)
    }

    /// A summary of the default session, for `session.list` fixtures.
    pub fn current_summary(&self) -> SessionSummary {
        SessionSummary {
            session_id: self.state.session_id,
            agent_id: self.state.agent_id.clone(),
            workspace_id: self.state.workspace_id.to_string(),
            created_at: Timestamp::from_millis(0),
            last_seq: self.state.options.last_seq,
            turn_count: 0,
            archived: false,
            origin: None,
            security_profile: None,
        }
    }

    /// Serves at most `size` sessions per `session.list` page.
    #[must_use]
    pub fn with_session_page(self, size: usize) -> Self {
        *self
            .state
            .session_page
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(size);
        self
    }

    /// Fails the 1-based `session.list` request `number`.
    #[must_use]
    pub fn with_session_list_failure(self, number: u32) -> Self {
        *self
            .state
            .session_list_failure
            .lock()
            .unwrap_or_else(|poison| poison.into_inner()) = Some(number);
        self
    }

    /// How many `session.list` requests the daemon received.
    pub fn session_list_requests(&self) -> u32 {
        self.state.session_list_requests.load(Ordering::SeqCst)
    }

    /// The params carried by the most recent `session.list` request.
    pub fn last_session_list_params(&self) -> Option<Value> {
        self.state
            .last_session_list_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Every `turn.start` this daemon received, in order.
    pub fn turn_requests(&self) -> Vec<TurnRequest> {
        self.state
            .turn_requests
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Every `turn.start` param object this daemon received, in order.
    pub fn turn_params(&self) -> Vec<Value> {
        self.state
            .turn_params
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// The reason carried by the last `turn.finished` this daemon sent.
    pub fn last_turn_end_reason(&self) -> Option<String> {
        self.state
            .last_turn_end_reason
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Whether the daemon still answers a fresh handshake and attach.
    ///
    /// This is how a test proves the daemon outlived the UI process: it opens a
    /// new transport through the same factory and completes `daemon.capabilities`
    /// plus `session.attach`.
    pub async fn still_serves(&self) -> bool {
        let (mut client, _events) = self.factory.resume(self.state.session_id, 0);
        let connected = client.connect().await.is_ok();
        let _ = tokio::time::timeout(Duration::from_secs(1), client.close()).await;
        connected
    }
}

impl Drop for FakeDaemon {
    fn drop(&mut self) {
        self.accept.abort();
    }
}

/// A fake daemon whose `session.ui_page` returns `last_seq`.
pub fn fake_with_page(last_seq: u64) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq,
        ..Options::default()
    })
}

/// A fake daemon whose page requests `profile`.
pub fn fake_with_security_profile(profile: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        security_profile: Some(profile.to_owned()),
        ..Options::default()
    })
}

/// A fake daemon whose `blob.put` either accepts every chunk or fails.
pub fn fake_with_blob_put(fails: bool) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        blob_put_fails: fails,
        ..Options::default()
    })
}

/// A fake daemon whose `config.get` answers `config_get`.
pub fn fake_with_keybindings(config_get: Value) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        config_get: Some(config_get),
        ..Options::default()
    })
}

/// A fake daemon whose `session.ui_page` answer carries one assistant message.
pub fn fake_with_page_text(text: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq: 1,
        page_text: Some(text.to_string()),
        ..Options::default()
    })
}

/// A fake daemon whose first `session.ui_page` answer carries `text` and whose
/// every later answer is an empty page.
///
/// The second answer is the page reload a replay reset triggers. The loop now
/// clears the selection on that reload (spec 60.13 §3.8, AC-9), so this fixture
/// exercises reload-clearing rather than a selection that outlives its node.
pub fn fake_vanishing_page(text: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq: 1,
        page_text: Some(text.to_string()),
        empty_page_after: Some(1),
        ..Options::default()
    })
}

/// A fake daemon whose page carries text and then drops into `Reconnecting`.
pub fn fake_flaky_with_text(text: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        flaky: true,
        last_seq: 1,
        page_text: Some(text.to_string()),
        ..Options::default()
    })
}

/// A fake daemon that never finishes reconnecting: the first attach succeeds
/// and drops, and every later attach hangs after the handshake.
///
/// Transport behavior is [`fake_flaky_with_text`]; this name states the test's
/// intent. It carries one assistant message so a status-only frame has a
/// transcript to leave untouched.
pub fn fake_reconnecting_forever() -> (SessionFactory, FakeDaemon) {
    fake_flaky_with_text("reconnecting forever")
}

/// A fake daemon with an active turn and one assistant message.
pub fn fake_active_turn_with_text(text: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        active_turn: true,
        last_seq: 1,
        page_text: Some(text.to_string()),
        ..Options::default()
    })
}

/// A fake daemon that does not advertise `session.ui_page`.
pub fn fake_without_ui_page() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        declare_ui_page: false,
        ..Options::default()
    })
}

/// A fake daemon without `session.ui_page` whose created workspace is ephemeral.
///
/// The id hashes the harness cwd, so the fixture matches what a real daemon
/// would derive for that directory.
pub fn fake_ephemeral_without_ui_page() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        declare_ui_page: false,
        workspace_id: WorkspaceId::ephemeral("/tmp/rsia-fake-workspace"),
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.get` reports `trust`.
pub fn fake_with_workspace_trust(trust: WorkspaceTrust) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        workspace_trust: trust,
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.get` answers with an error.
pub fn fake_with_workspace_get_failure() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        workspace_get_fails: true,
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.get` reports `trust` and whose
/// `workspace.update` answers with an error.
pub fn fake_with_workspace_update_failure(trust: WorkspaceTrust) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        workspace_trust: trust,
        workspace_update_fails: true,
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.write_authorization` always returns `view`.
pub fn fake_with_write_authorization(view: Value) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        write_authorization_view: Some(view),
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.write_authorization` answers with an error.
pub fn fake_with_write_authorization_failure() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        write_authorization_fails: true,
        ..Options::default()
    })
}

/// A fake daemon whose `workspace.write_authorization` status read fails while
/// its writes would succeed.
pub fn fake_with_write_authorization_status_failure() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        write_authorization_status_fails: true,
        ..Options::default()
    })
}

/// A fake daemon whose first `timeouts` page requests are never answered.
pub fn fake_page_timeouts(timeouts: u32) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq: 3,
        page_timeouts: timeouts,
        ..Options::default()
    })
}

/// A fake daemon that injects `burst` stream deltas after every attach.
///
/// The deltas arrive before the attach response, so the client has queued the
/// whole burst by the time startup reports `Ready`.
pub fn fake_with_burst(burst: usize) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        burst,
        ..Options::default()
    })
}

/// A fake daemon whose first attach succeeds and then drops, while every later
/// attach stays pending. The resume driver stays in `Reconnecting`.
pub fn fake_flaky() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        flaky: true,
        ..Options::default()
    })
}

/// A fake daemon whose page reports a running turn and covers `last_seq`.
pub fn fake_with_active_turn(last_seq: u64) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq,
        active_turn: true,
        ..Options::default()
    })
}

/// A fake daemon whose page carries one pending approval with `id`.
pub fn fake_with_approval(id: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        pending_interaction: Some(id.to_string()),
        ..Options::default()
    })
}

/// A fake daemon whose approval offers a project rule with `summary` as label.
pub fn fake_with_approval_project(id: &str, summary: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        pending_interaction: Some(id.to_string()),
        approval_summary: Some(summary.to_string()),
        ..Options::default()
    })
}

/// A fake daemon whose `approval.respond` fails, leaving the modal open.
pub fn fake_with_approval_failure(id: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        pending_interaction: Some(id.to_string()),
        approval_fails: true,
        ..Options::default()
    })
}

/// A fake daemon whose approval offers no persistent project rule.
pub fn fake_with_approval_no_remember(id: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        pending_interaction: Some(id.to_string()),
        approval_can_remember: false,
        ..Options::default()
    })
}

/// A fake daemon whose approval offers both a session and a project rule.
pub fn fake_with_approval_session(id: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        pending_interaction: Some(id.to_string()),
        approval_can_remember_session: true,
        ..Options::default()
    })
}

/// A fake daemon whose first attach drops and whose second succeeds.
///
/// The second attachment delivers one assistant message, so a test can prove
/// that reconnecting both restores `Attached` and resumes the transcript.
pub fn fake_recovering() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        recover: true,
        ..Options::default()
    })
}

/// A fake daemon with a running turn that finishes when cancelled.
pub fn fake_with_cancellable_turn() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        active_turn: true,
        cancel_finishes_turn: true,
        ..Options::default()
    })
}

/// A fake daemon with no `session.ui_page` that replays `count` session events
/// from seq 1 on its first attach and then stays attached.
pub fn fake_replay_from_one(count: usize) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        declare_ui_page: false,
        replay_events: count,
        ..Options::default()
    })
}

/// A fake daemon that drops the first `turn.start` after reading it.
pub fn fake_drop_after_turn_start() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        drop_after_turn_start: true,
        ..Options::default()
    })
}

/// A fake daemon with a long transcript served page by page.
pub fn fake_paged(last_seq: u64) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq,
        paged: true,
        ..Options::default()
    })
}

/// A paged fake daemon that fails every page request after the first two.
pub fn fake_paged_then_failing(last_seq: u64) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq,
        paged: true,
        page_error_after: Some(2),
        ..Options::default()
    })
}

/// A fake daemon whose replay declares more events than it sends, so the
/// consumer stays in the replay state until it is cancelled.
pub fn fake_replay_stuck() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        declare_ui_page: false,
        replay_events: 3,
        replay_declared_through: Some(1_000_000),
        ..Options::default()
    })
}

/// A fake daemon whose log was collected: the first attach drops, the second
/// answers `ResyncRequired`, and the third replays `count` assistant messages
/// from seq 1.
pub fn fake_resync_replay(count: usize) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq: u64::try_from(count).unwrap_or(u64::MAX),
        resync_messages: count,
        ..Options::default()
    })
}

/// A fake daemon that drops its first attach after `live` and refuses
/// `fail_attaches` reconnects before accepting a manual reconnect.
pub fn fake_failed_then_recover(
    live: Duration,
    fail_attaches: u32,
) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        drop_first_after: Some(live),
        fail_attaches,
        ..Options::default()
    })
}

/// A fake daemon whose `turn.start` waits before answering.
pub fn fake_slow_turn(delay: Duration) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        turn_delay: delay,
        ..Options::default()
    })
}

/// A fake daemon whose page carries `text` and whose `turn.start` answers only
/// after `delay`.
///
/// The pinned clock turns the delay into a barrier: the submit's own frame is
/// drawn before the daemon records the request, and the echo cannot arrive
/// while the test measures, so the frame count is deterministic (spec 237
/// AC-1, AC-6).
pub fn fake_slow_turn_with_page_text(delay: Duration, text: &str) -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        last_seq: 1,
        page_text: Some(text.to_string()),
        turn_delay: delay,
        ..Options::default()
    })
}

/// A fake daemon whose `turn.start` answers with an error.
pub fn fake_failing_turn() -> (SessionFactory, FakeDaemon) {
    spawn(Options {
        turn_fails: true,
        ..Options::default()
    })
}

/// Run `start` to its terminal event and return what it opened.
pub async fn start_against(daemon: (SessionFactory, FakeDaemon)) -> (OpenedSession, FakeDaemon) {
    let listed = daemon.1.workspace_id();
    start_with_workspace(daemon, Some(listed)).await
}

/// Run `start` for an unlisted directory: startup sends no `workspace_id`.
pub async fn start_unlisted_against(
    daemon: (SessionFactory, FakeDaemon),
) -> (OpenedSession, FakeDaemon) {
    start_with_workspace(daemon, None).await
}

async fn start_with_workspace(
    daemon: (SessionFactory, FakeDaemon),
    workspace_id: Option<WorkspaceId>,
) -> (OpenedSession, FakeDaemon) {
    let (factory, fake) = daemon;
    let startup = Startup {
        factory,
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id,
        cwd: PathBuf::from("/tmp/rsia-fake-workspace"),
        client_id: ClientId::new(),
        session: None,
    };
    let (events, mut rx) = mpsc::channel(16);
    let (_cancel_tx, cancel) = watch::channel(false);
    start(startup, events, cancel).await.expect("startup");
    loop {
        match rx.recv().await.expect("a terminal event") {
            StartupEvent::Ready(opened) => return (opened, fake),
            StartupEvent::Failed(reason) => panic!("startup failed: {reason}"),
            StartupEvent::Loading { .. } | StartupEvent::PageUnavailable => {}
        }
    }
}

fn spawn(options: Options) -> (SessionFactory, FakeDaemon) {
    let last_seq = options.last_seq;
    let workspace_id = options.workspace_id.clone();
    let workspace_trust = options.workspace_trust;
    let replay_messages = (1..=options.resync_messages)
        .map(|index| (MessageId::new(), format!("replay message {index}")))
        .collect();
    let state = Arc::new(State {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id,
        options,
        seq: AtomicU64::new(last_seq),
        replay_messages,
        last_turn_end_reason: Mutex::new(None),
        page_requests: AtomicU32::new(0),
        attach_requests: AtomicU32::new(0),
        cancel_requests: AtomicU32::new(0),
        approval_requests: AtomicU32::new(0),
        approval_params: Mutex::new(Vec::new()),
        attach_from_seq: AtomicU64::new(0),
        detach_requests: AtomicU32::new(0),
        request_count: AtomicU32::new(0),
        turn_requests: Mutex::new(Vec::new()),
        turn_params: Mutex::new(Vec::new()),
        turn_drop_used: AtomicBool::new(false),
        shell_finishes: AtomicBool::new(false),
        reject_add_dirs_once: AtomicBool::new(false),
        add_dirs_reject_used: AtomicBool::new(false),
        models: Mutex::new(None),
        models_error: Mutex::new(None),
        models_error_once: Mutex::new(None),
        config_status: Mutex::new(None),
        config_status_error: Mutex::new(None),
        apply_error: Mutex::new(None),
        apply_requests: Mutex::new(Vec::new()),
        skills_error: Mutex::new(None),
        skills: Mutex::new(None),
        skills_list_requests: AtomicU32::new(0),
        security_mcp: Mutex::new(None),
        security_error: Mutex::new(None),
        security_error_once: Mutex::new(None),
        security_status_requests: AtomicU32::new(0),
        session_model_error: Mutex::new(None),
        session_model_source: Mutex::new(ModelSourceView::SessionOverride),
        session_model_requests: Mutex::new(Vec::new()),
        session_model_alias_pair: Mutex::new(None),
        session_effort_error: Mutex::new(None),
        session_effort_source: Mutex::new(EffortSourceView::SessionOverride),
        session_effort_requests: Mutex::new(Vec::new()),
        page_model: Mutex::new(None),
        config_models_requests: AtomicU32::new(0),
        config_status_requests: AtomicU32::new(0),
        last_models_params: Mutex::new(None),
        last_models_key_present: Mutex::new(None),
        sessions: Mutex::new(Vec::new()),
        rules: Mutex::new(None),
        rules_list_params: Mutex::new(Vec::new()),
        rules_add_params: Mutex::new(Vec::new()),
        rules_revoke_params: Mutex::new(Vec::new()),
        rules_add_key_present: Mutex::new(Vec::new()),
        session_list_requests: AtomicU32::new(0),
        last_session_list_params: Mutex::new(None),
        session_page: Mutex::new(None),
        session_list_failure: Mutex::new(None),
        created_session: Mutex::new(None),
        created_page_text: Mutex::new(None),
        created_attach_fails: AtomicBool::new(false),
        failing_attaches: Mutex::new(Vec::new()),
        closed_attachments: AtomicU32::new(0),
        create_requests: Mutex::new(Vec::new()),
        workspace_trust: Mutex::new(workspace_trust),
        workspace_update_requests: Mutex::new(Vec::new()),
        write_authorization_requests: Mutex::new(Vec::new()),
        write_authorization_granted: Mutex::new(false),
    });

    let (server_tx, mut server_rx) = mpsc::unbounded_channel::<DuplexStream>();
    let shared = Arc::clone(&state);
    let accept = tokio::spawn(async move {
        while let Some(server) = server_rx.recv().await {
            let connection = Arc::clone(&shared);
            tokio::spawn(serve(server, connection));
        }
    });

    let factory = SessionFactory::from_transport(Arc::new(move || {
        let (client, server) = tokio::io::duplex(PIPE_BYTES);
        server_tx.send(server).map_err(|_| ClientError::Closed)?;
        Ok(Transport::Memory(client))
    }));

    (
        factory.clone(),
        FakeDaemon {
            state,
            factory,
            accept,
        },
    )
}

async fn serve(stream: DuplexStream, state: Arc<State>) {
    let (read, write) = tokio::io::split(stream);
    let mut reader = BufReader::new(read);
    let mut write = write;
    let mut attached_here = false;

    loop {
        let mut line = String::new();
        match reader.read_line(&mut line).await {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let Ok(request) = Request::parse(&line) else {
            break;
        };
        state.request_count.fetch_add(1, Ordering::SeqCst);
        let id = request.id.clone();
        let params = request.params.clone();
        match request.method.as_str() {
            "daemon.capabilities" => {
                let mut methods = vec![
                    "session.create".to_string(),
                    "session.list".to_string(),
                    "session.attach".to_string(),
                    "config.models".to_string(),
                    "config.status".to_string(),
                    "config.apply".to_string(),
                    "session.model".to_string(),
                    "session.effort".to_string(),
                    "skills.list".to_string(),
                    "security.status".to_string(),
                    "workspace.get".to_string(),
                    "workspace.update".to_string(),
                ];
                if state.options.declare_ui_page {
                    methods.push("session.ui_page".to_string());
                }
                let result = json!({
                    "protocol_version": "1.0",
                    "methods": methods,
                    "notifications": ["attachment.opened", "session.effort"],
                    "capabilities": [],
                });
                respond(&mut write, id, result).await;
            }
            "client.capabilities" => {
                respond(
                    &mut write,
                    id,
                    json!({"accepted": true, "idempotent_replay": false}),
                )
                .await;
            }
            "config.models" => {
                state.config_models_requests.fetch_add(1, Ordering::SeqCst);
                *state
                    .last_models_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = Some(params.clone());
                *state
                    .last_models_key_present
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) =
                    Some(params.get("idempotency_key").is_some());
                let transient = state
                    .models_error_once
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .take();
                if let Some(code) = locked_code(&state.models_error).or(transient) {
                    let error = ErrorObject::from_code(code, "config.models unavailable");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let result = locked_value(&state.models).unwrap_or_else(
                        || json!({"source": "deployment_default", "current": null, "choices": []}),
                    );
                    respond(&mut write, id, result).await;
                }
            }
            "config.status" => {
                state.config_status_requests.fetch_add(1, Ordering::SeqCst);
                if let Some(code) = locked_code(&state.config_status_error) {
                    let error = ErrorObject::from_code(code, "config.status unavailable");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let result = locked_value(&state.config_status).unwrap_or_else(|| {
                        json!({
                            "applied": "b",
                            "generation": "3",
                            "restart_required": false,
                            "saved": "a"
                        })
                    });
                    respond(&mut write, id, result).await;
                }
            }
            "config.apply" => {
                let mut recorded = params.clone();
                if let Value::Object(map) = &mut recorded {
                    map.remove("idempotency_key");
                    map.remove("protocol_version");
                }
                state
                    .apply_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(recorded);
                if let Some(code) = locked_code(&state.apply_error) {
                    let error = ErrorObject::from_code(code, "config.apply rejected");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    respond(
                        &mut write,
                        id,
                        json!({"generation": "4", "status": "applied"}),
                    )
                    .await;
                }
            }
            "session.model" => {
                let mut recorded = params.clone();
                if let Value::Object(map) = &mut recorded {
                    map.remove("idempotency_key");
                    map.remove("protocol_version");
                }
                state
                    .session_model_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(recorded);
                if let Some(code) = locked_code(&state.session_model_error) {
                    let error = ErrorObject::from_code(code, "session.model rejected");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let source = *state
                        .session_model_source
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    let (provider_id, model) = if params.get("alias").is_some() {
                        state
                            .session_model_alias_pair
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner())
                            .clone()
                            .unwrap_or_else(|| ("p".to_string(), "alias-model".to_string()))
                    } else {
                        (
                            params["provider_id"].as_str().unwrap_or("p").to_string(),
                            params["model"].as_str().unwrap_or("m").to_string(),
                        )
                    };
                    respond(
                        &mut write,
                        id,
                        json!({
                            "provider_id": provider_id,
                            "model": model,
                            "source": source,
                        }),
                    )
                    .await;
                }
            }
            "session.effort" => {
                let mut recorded = params.clone();
                if let Value::Object(map) = &mut recorded {
                    map.remove("idempotency_key");
                    map.remove("protocol_version");
                }
                state
                    .session_effort_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(recorded);
                if let Some(code) = locked_code(&state.session_effort_error) {
                    let error = ErrorObject::from_code(code, "session.effort rejected");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let source = *state
                        .session_effort_source
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    respond(
                        &mut write,
                        id,
                        json!({
                            "effort": params["effort"],
                            "source": source,
                        }),
                    )
                    .await;
                }
            }
            "skills.list" => {
                state.skills_list_requests.fetch_add(1, Ordering::SeqCst);
                if let Some(code) = locked_code(&state.skills_error) {
                    let error = ErrorObject::from_code(code, "skills.list unavailable");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let names = state
                        .skills
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .clone()
                        .unwrap_or_else(|| vec!["foo".to_string()]);
                    respond(&mut write, id, json!({"names": names})).await;
                }
            }
            "security.status" => {
                state
                    .security_status_requests
                    .fetch_add(1, Ordering::SeqCst);
                let once = state
                    .security_error_once
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .take();
                if let Some(code) = locked_code(&state.security_error).or(once) {
                    let error = ErrorObject::from_code(code, "security.status unavailable");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let mcp = state
                        .security_mcp
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .clone();
                    respond(
                        &mut write,
                        id,
                        json!({"engaged": false, "scope": "global", "mcp": mcp}),
                    )
                    .await;
                }
            }
            "workspace.trust_get" => {
                if state.options.workspace_get_fails {
                    let error =
                        ErrorObject::from_code(ErrorCode::InternalError, "workspace read failed");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let trust = *state
                        .workspace_trust
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    respond(&mut write, id, workspace_view(&state, trust)).await;
                }
            }
            "workspace.trust_set" => {
                state
                    .workspace_update_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                if state.options.workspace_update_fails {
                    let error =
                        ErrorObject::from_code(ErrorCode::Forbidden, "workspace update rejected");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let mut trust = *state
                        .workspace_trust
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner());
                    if let Some(next) = params
                        .get("trust")
                        .and_then(Value::as_str)
                        .and_then(WorkspaceTrust::parse)
                    {
                        trust = next;
                        *state
                            .workspace_trust
                            .lock()
                            .unwrap_or_else(|poison| poison.into_inner()) = trust;
                    }
                    respond(&mut write, id, json!({"workspace_id": state.workspace_id, "old_trust": "untrusted", "trust": trust, "effective_from": "next_turn"})).await;
                }
            }
            "workspace.write_authorization" => {
                state
                    .write_authorization_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                let action = params
                    .get("action")
                    .and_then(Value::as_str)
                    .unwrap_or("status");
                let status_read_fails =
                    action == "status" && state.options.write_authorization_status_fails;
                let grant_lifetime_missing =
                    action == "grant" && params.get("lifetime").and_then(Value::as_str).is_none();
                if grant_lifetime_missing {
                    // The daemon requires a lifetime for every grant
                    // (`a_grant_without_a_lifetime_is_invalid_params`), so a
                    // request without one must never succeed here.
                    let error = ErrorObject::from_code(
                        ErrorCode::InvalidParams,
                        ErrorCode::InvalidParams.default_message(),
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else if status_read_fails
                    || (state.options.write_authorization_fails && action != "status")
                {
                    let error = ErrorObject::from_code(
                        ErrorCode::Forbidden,
                        "workspace write authorization rejected",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    let view = state
                        .options
                        .write_authorization_view
                        .clone()
                        .unwrap_or_else(|| {
                            let outcome = match action {
                                "grant" => {
                                    *state
                                        .write_authorization_granted
                                        .lock()
                                        .unwrap_or_else(|poison| poison.into_inner()) = true;
                                    "authorized"
                                }
                                "revoke" => {
                                    let mut granted = state
                                        .write_authorization_granted
                                        .lock()
                                        .unwrap_or_else(|poison| poison.into_inner());
                                    let outcome = if *granted {
                                        "revoked"
                                    } else {
                                        "not_configured"
                                    };
                                    *granted = false;
                                    outcome
                                }
                                _ => "not_configured",
                            };
                            let mut view =
                                json!({"workspace_write": outcome, "scope": "workspace-write"});
                            if let Some(lifetime) = params.get("lifetime") {
                                view["lifetime"] = lifetime.clone();
                            }
                            view
                        });
                    respond(&mut write, id, view).await;
                }
            }
            "session.list" => {
                let count = state.session_list_requests.fetch_add(1, Ordering::SeqCst) + 1;
                *state
                    .last_session_list_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner()) = Some(params.clone());
                let failure = *state
                    .session_list_failure
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner());
                if failure == Some(count) {
                    let error =
                        ErrorObject::from_code(ErrorCode::InternalError, "session list failed");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                    continue;
                }
                let all = state
                    .sessions
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .clone();
                let size = state
                    .session_page
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .unwrap_or_else(|| all.len().max(1));
                let start = params
                    .get("cursor")
                    .and_then(Value::as_str)
                    .and_then(|cursor| cursor.parse::<usize>().ok())
                    .unwrap_or(0);
                let end = start.saturating_add(size).min(all.len());
                let items = all.get(start..end).map(<[_]>::to_vec).unwrap_or_default();
                let has_more = end < all.len();
                let next_cursor = has_more.then(|| Cursor::new(end.to_string()));
                let page = Page {
                    items,
                    next_cursor,
                    has_more,
                };
                respond(
                    &mut write,
                    id,
                    serde_json::to_value(page).expect("serialize session page"),
                )
                .await;
            }
            "session.create" => {
                // A `/new` create has no `cwd`; startup always sends one.
                let from_new = params.get("cwd").is_none();
                if from_new {
                    state
                        .create_requests
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .push(params.clone());
                }
                let session_id = if from_new {
                    locked_created_session(&state).unwrap_or_default()
                } else {
                    state.session_id
                };
                let last_seq = if from_new { 0 } else { state.options.last_seq };
                let result = json!({
                    "session_id": session_id,
                    "workspace_id": state.workspace_id,
                    "preset_id": PresetId::new(),
                    "preset_generation": 0,
                    "preset_prompt_hash": "0".repeat(64),
                    "workspace_generation": 0,
                    "last_seq": last_seq,
                });
                respond(&mut write, id, result).await;
            }
            "session.ui_page" => {
                let count = state.page_requests.fetch_add(1, Ordering::SeqCst) + 1;
                if count <= state.options.page_timeouts {
                    // Simulate a slow daemon: the request is never answered.
                    continue;
                }
                let target = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .and_then(|text| SessionId::parse(text).ok());
                if let Some(after) = state.options.page_error_after
                    && count > after
                {
                    let error = rsia_protocol::ErrorObject::from_code(
                        rsia_protocol::ErrorCode::InternalError,
                        "page read failed",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                    continue;
                }
                let created = locked_created_session(&state);
                let result = match target {
                    Some(target) if Some(target) == created => created_page_value(&state, target),
                    // The default session keeps its fixture facts; every other
                    // listed target gets a page that carries its own id.
                    Some(target) if target == state.session_id => page_value(&state, &params),
                    Some(target) => listed_page_value(&state, target),
                    None => page_value(&state, &params),
                };
                respond(&mut write, id, result).await;
            }
            "session.cancel" => {
                state.cancel_requests.fetch_add(1, Ordering::SeqCst);
                respond(&mut write, id, json!({})).await;
                if state.options.cancel_finishes_turn {
                    let seq = next_seq(&state);
                    let reason = TurnEndReason::Cancelled.as_str();
                    *state
                        .last_turn_end_reason
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner()) = Some(reason.to_string());
                    let finished = NotificationEnvelope::session(
                        "turn.finished",
                        "1.0",
                        EventId::new(),
                        state.session_id,
                        seq,
                        Timestamp::from_millis(0),
                        json!({ "reason": reason }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(finished)).await;
                }
            }
            "session.attach" => {
                let attach_number = state.attach_requests.fetch_add(1, Ordering::SeqCst) + 1;
                let target = params
                    .get("session_id")
                    .and_then(Value::as_str)
                    .and_then(|text| SessionId::parse(text).ok());
                let created = locked_created_session(&state);
                if let (Some(target), Some(created)) = (target, created)
                    && target == created
                {
                    if state.created_attach_fails.load(Ordering::SeqCst) {
                        // Drop the socket during the handshake so the switch
                        // fails while the old session stays connected.
                        return;
                    }
                    let from_seq = params.get("from_seq").and_then(Value::as_u64).unwrap_or(0);
                    state.attach_from_seq.store(from_seq, Ordering::SeqCst);
                    let floor = from_seq.max(1);
                    state.seq.fetch_max(floor, Ordering::SeqCst);
                    let attachment_id = rsia_protocol::AttachmentId::new();
                    let opened = NotificationEnvelope::session(
                        "attachment.opened",
                        "1.0",
                        EventId::new(),
                        target,
                        floor,
                        Timestamp::from_millis(0),
                        json!({
                            "attachment_id": attachment_id,
                            "replayed_through": 0,
                        }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(opened)).await;
                    respond(
                        &mut write,
                        id,
                        json!({
                            "attachment_id": attachment_id,
                            "last_seq": from_seq.saturating_sub(1),
                        }),
                    )
                    .await;
                    attached_here = true;
                    continue;
                }
                if target.is_some_and(|target| {
                    state
                        .failing_attaches
                        .lock()
                        .unwrap_or_else(|poison| poison.into_inner())
                        .contains(&target)
                }) {
                    // Drop the socket during the handshake; the switch then
                    // fails and the previous session stays connected.
                    return;
                }
                let attached = target.unwrap_or(state.session_id);
                if state.options.fail_attaches > 0
                    && attach_number > 1
                    && attach_number <= 1 + state.options.fail_attaches
                {
                    // Drop the socket during the handshake so the resume
                    // driver exhausts its reconnect budget and parks in
                    // `Failed`, leaving a later manual reconnect to succeed.
                    return;
                }
                if state.options.flaky && attach_number > 1 {
                    // Stay connected and silent: the client's next attempt
                    // hangs until its budget expires, so the status stays
                    // `Reconnecting`.
                    std::future::pending::<()>().await;
                }
                if state.options.resync_messages > 0 && attach_number == 2 {
                    // The daemon collected its log: the client must clear its
                    // watermark and attach again from seq 1 on this connection.
                    let error = rsia_protocol::ErrorObject::from_code(
                        rsia_protocol::ErrorCode::ResyncRequired,
                        "log collected",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id.clone()), error)),
                    )
                    .await;
                    continue;
                }
                let from_seq = params.get("from_seq").and_then(Value::as_u64).unwrap_or(0);
                state.attach_from_seq.store(from_seq, Ordering::SeqCst);
                let floor = from_seq.max(1);
                state.seq.fetch_max(floor, Ordering::SeqCst);
                let replays =
                    state.options.replay_events > 0 && (attach_number == 1 || from_seq == 1);
                let replayed_through = if replays {
                    state.options.replay_declared_through.unwrap_or_else(|| {
                        u64::try_from(state.options.replay_events).unwrap_or(u64::MAX)
                    })
                } else if state.options.resync_messages > 0 && from_seq == 1 {
                    u64::try_from(state.options.resync_messages).unwrap_or(u64::MAX)
                } else {
                    0
                };
                let attachment_id = rsia_protocol::AttachmentId::new();
                let opened = NotificationEnvelope::session(
                    "attachment.opened",
                    "1.0",
                    EventId::new(),
                    attached,
                    floor,
                    Timestamp::from_millis(0),
                    json!({
                        "attachment_id": attachment_id,
                        "replayed_through": replayed_through,
                    }),
                )
                .to_notification();
                write_frame(&mut write, &Outgoing::Notification(opened)).await;
                if state.options.burst > 0 {
                    let message_id = MessageId::new();
                    let turn_id = TurnId::new();
                    for index in 0..state.options.burst {
                        let delta = NotificationEnvelope::stream(
                            "message.delta",
                            "1.0",
                            EventId::new(),
                            state.session_id,
                            turn_id,
                            message_id,
                            u32::try_from(index + 1).unwrap_or(u32::MAX),
                            Timestamp::from_millis(0),
                            json!({
                                "message_id": message_id.to_string(),
                                "offset": index * 3,
                                "text": "all",
                            }),
                        )
                        .to_notification();
                        write_frame(&mut write, &Outgoing::Notification(delta)).await;
                    }
                    // End the stream so the view stops asking for animation
                    // frames once the burst is applied.
                    let completed = NotificationEnvelope::session(
                        "message.completed",
                        "1.0",
                        EventId::new(),
                        state.session_id,
                        floor,
                        Timestamp::from_millis(0),
                        json!({ "message_id": message_id.to_string() }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(completed)).await;
                }
                if state.options.recover && attach_number == 2 {
                    let message_id = MessageId::new();
                    let turn_id = TurnId::new();
                    let delta = NotificationEnvelope::stream(
                        "message.delta",
                        "1.0",
                        EventId::new(),
                        state.session_id,
                        turn_id,
                        message_id,
                        1,
                        Timestamp::from_millis(0),
                        json!({
                            "message_id": message_id.to_string(),
                            "offset": 0,
                            "text": "reconnected",
                        }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(delta)).await;
                    let seq = next_seq(&state);
                    let completed = NotificationEnvelope::session(
                        "message.completed",
                        "1.0",
                        EventId::new(),
                        state.session_id,
                        seq,
                        Timestamp::from_millis(0),
                        json!({ "message_id": message_id.to_string() }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(completed)).await;
                }
                respond(
                    &mut write,
                    id,
                    json!({
                        "attachment_id": attachment_id,
                        "last_seq": from_seq.saturating_sub(1),
                    }),
                )
                .await;
                attached_here = true;
                if let Some(live) = state.options.drop_first_after
                    && attach_number == 1
                {
                    // Stay attached long enough to count as a stable
                    // connection, then drop it.
                    tokio::time::sleep(live).await;
                    return;
                }
                // A resync replay runs after the response so the UI is already
                // live and can observe the replayed events arriving.
                if state.options.resync_messages > 0 && attach_number == 3 {
                    for (index, (message_id, text)) in state.replay_messages.iter().enumerate() {
                        let seq = u64::try_from(index).unwrap_or(u64::MAX) + 1;
                        // A replay sends the rebuildable notification, exactly
                        // like the daemon's `project_event`.
                        let created = NotificationEnvelope::session(
                            "message.created",
                            "1.0",
                            EventId::new(),
                            state.session_id,
                            seq,
                            Timestamp::from_millis(0),
                            json!({
                                "message_id": message_id.to_string(),
                                "role": "assistant",
                                "content": [{"type": "text", "text": text}],
                                "producer": "kernel:model",
                            }),
                        )
                        .to_notification();
                        write_frame(&mut write, &Outgoing::Notification(created)).await;
                    }
                }
                // The fallback replay is paced so a test can cancel it after
                // the first event instead of only after it completed. A
                // restart that wrongly asks for seq 1 receives the replay again,
                // which makes the resumed from_seq assertion causal.
                if state.options.replay_events > 0 && (attach_number == 1 || from_seq == 1) {
                    for index in 1..=state.options.replay_events {
                        tokio::time::sleep(Duration::from_millis(5)).await;
                        let warning = NotificationEnvelope::session(
                            "session.warning",
                            "1.0",
                            EventId::new(),
                            state.session_id,
                            u64::try_from(index).unwrap_or(u64::MAX),
                            Timestamp::from_millis(0),
                            json!({ "message": format!("replay {index}") }),
                        )
                        .to_notification();
                        write_frame(&mut write, &Outgoing::Notification(warning)).await;
                    }
                }
                if (state.options.flaky
                    || state.options.recover
                    || state.options.resync_messages > 0)
                    && attach_number == 1
                {
                    // Drop the first connection after a successful attach so
                    // the resume driver starts reconnecting.
                    return;
                }
            }
            "approval.respond" => {
                state.approval_requests.fetch_add(1, Ordering::SeqCst);
                state
                    .approval_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                if state.options.approval_fails {
                    let error = ErrorObject::from_code(
                        ErrorCode::Validation_,
                        "this approval does not offer a rememberable rule",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id.clone()), error)),
                    )
                    .await;
                    continue;
                }
                let approval_id = params.get("approval_id").cloned().unwrap_or(Value::Null);
                respond(&mut write, id, json!({})).await;
                // `session.attach` publishes `attachment.opened` at seq 1, but
                // the client filters that control frame before its seq window.
                // Reuse the floor so this is the first delivered session event.
                let seq = state.seq.load(Ordering::SeqCst);
                let decided = NotificationEnvelope::session(
                    "approval.decided",
                    "1.0",
                    EventId::new(),
                    state.session_id,
                    seq,
                    Timestamp::from_millis(0),
                    json!({ "approval_id": approval_id, "decision": "allow" }),
                )
                .to_notification();
                write_frame(&mut write, &Outgoing::Notification(decided)).await;
            }
            "approval.rules.list" => {
                state
                    .rules_list_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                let result = locked_value(&state.rules)
                    .unwrap_or_else(|| json!({"generation": 0, "rules": [], "errors": []}));
                respond(&mut write, id, result).await;
            }
            "approval.rules.add" => {
                state
                    .rules_add_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                state
                    .rules_add_key_present
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.get("idempotency_key").is_some());
                // `approval.rules.add` answers with the one new rule, not a
                // list result (spec 45.2 §3.8).
                respond(
                    &mut write,
                    id,
                    json!({
                        "id": format!("prm_{}", "0".repeat(26)),
                        "effect": params.get("effect").cloned().unwrap_or(json!("allow")),
                        "scope": params.get("scope").cloned().unwrap_or(json!("project")),
                        "matcher": params.get("matcher").cloned().unwrap_or(Value::Null),
                        "created_at": 0,
                        "active": true,
                        "summary": "added rule"
                    }),
                )
                .await;
            }
            "approval.rules.revoke" => {
                state
                    .rules_revoke_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                respond(&mut write, id, json!({"revoked": 1})).await;
            }
            "blob.put" => {
                if state.options.blob_put_fails {
                    let error =
                        ErrorObject::from_code(ErrorCode::Validation_, "attachment upload failed");
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id.clone()), error)),
                    )
                    .await;
                    continue;
                }
                let hash = params.get("hash").cloned().unwrap_or(Value::Null);
                let total = params.get("total").cloned().unwrap_or(Value::Null);
                respond(
                    &mut write,
                    id,
                    json!({"hash": hash, "bytes_received": total, "complete": true}),
                )
                .await;
            }
            "turn.start" => {
                state
                    .turn_params
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(params.clone());
                let text = params
                    .pointer("/message/content/0/text")
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .to_string();
                let idempotency_key = params
                    .get("idempotency_key")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                let message_id = params
                    .pointer("/message/id")
                    .and_then(Value::as_str)
                    .map(str::to_string);
                state
                    .turn_requests
                    .lock()
                    .unwrap_or_else(|poison| poison.into_inner())
                    .push(TurnRequest {
                        text: text.clone(),
                        message_id: message_id.clone(),
                        idempotency_key,
                    });
                let has_add_dirs = params
                    .get("add_dirs")
                    .and_then(Value::as_array)
                    .is_some_and(|dirs| !dirs.is_empty());
                if has_add_dirs
                    && state.reject_add_dirs_once.load(Ordering::SeqCst)
                    && !state.add_dirs_reject_used.swap(true, Ordering::SeqCst)
                {
                    let error = ErrorObject::from_code(
                        ErrorCode::Forbidden,
                        "the --add-dir path is forbidden",
                    )
                    .with_details(json!({
                        "path": "params.add_dirs[0].path",
                        "detail": "the fixture rejects this read root"
                    }));
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                    continue;
                }
                if state.options.drop_after_turn_start
                    && !state.turn_drop_used.swap(true, Ordering::SeqCst)
                {
                    // The request was written but the connection died before
                    // any answer: the client must report `Disconnected{sent}`.
                    return;
                }
                // A slow turn keeps the submit in flight, so the delay comes
                // before the daemon echoes the user message and answers.
                if !state.options.turn_delay.is_zero() {
                    tokio::time::sleep(state.options.turn_delay).await;
                }
                // Once the simulated delay elapses, append and announce the
                // user message before the receipt returns.
                let receipt_message_id = message_id.clone();
                if let Some(message_id) = message_id.filter(|_| !state.options.turn_fails) {
                    let seq = state.seq.fetch_add(1, Ordering::SeqCst) + 1;
                    let created = NotificationEnvelope::session(
                        "message.created",
                        "1.0",
                        EventId::new(),
                        state.session_id,
                        seq,
                        Timestamp::from_millis(0),
                        json!({
                            "message_id": message_id,
                            "role": "user",
                            "content": [{"type": "text", "text": text}],
                            "producer": "rsia-tui"
                        }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(created)).await;
                }
                if state.options.turn_fails {
                    let error = rsia_protocol::ErrorObject::from_code(
                        rsia_protocol::ErrorCode::InternalError,
                        "turn rejected",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                } else {
                    respond(
                        &mut write,
                        id,
                        json!({
                            "turn_id": TurnId::new(),
                            "disposition": "started",
                            "message_id": receipt_message_id,
                            "queue_depth": 0
                        }),
                    )
                    .await;
                }
            }
            "shell.user_exec" => {
                let run_id = UserShellRunId::new();
                respond(&mut write, id, json!({ "run_id": run_id })).await;
                if state.shell_finishes.load(Ordering::SeqCst) {
                    // The production daemon sends this as a daemon-scoped
                    // envelope with no `seq`, so the fixture must not move the
                    // session watermark (services/rsia-daemon/src/shell_user/exec.rs).
                    let finished = NotificationEnvelope::daemon(
                        "shell.user_finished",
                        "1.0",
                        EventId::new(),
                        Timestamp::from_millis(0),
                        json!({
                            "session_id": state.session_id,
                            "run_id": run_id,
                            "exit_code": 0,
                            "duration_ms": 1,
                            "cwd": "/tmp/rsia-fake-workspace",
                            "sandbox": "workspace_write",
                            "output_tail": "hi",
                        }),
                    )
                    .to_notification();
                    write_frame(&mut write, &Outgoing::Notification(finished)).await;
                }
            }
            "session.detach" => {
                state.detach_requests.fetch_add(1, Ordering::SeqCst);
                respond(&mut write, id, json!({})).await;
            }
            "config.get" => match state.options.config_get.clone() {
                Some(result) => respond(&mut write, id, result).await,
                None => {
                    let error = ErrorObject::from_code(
                        ErrorCode::NotImplemented,
                        "config.get is not implemented",
                    );
                    write_frame(
                        &mut write,
                        &Outgoing::Response(Response::error(Some(id), error)),
                    )
                    .await;
                }
            },
            other => {
                let error = rsia_protocol::ErrorObject::from_code(
                    rsia_protocol::ErrorCode::MethodNotFound,
                    format!("unknown method {other}"),
                );
                let response = Response::error(Some(id), error);
                write_frame(&mut write, &Outgoing::Response(response)).await;
            }
        }
    }
    if attached_here {
        state.closed_attachments.fetch_add(1, Ordering::SeqCst);
    }
}

/// A cloned value from an optional mutex slot.
fn locked_value(slot: &Mutex<Option<Value>>) -> Option<Value> {
    slot.lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
}

/// The fixture id a `/new` create returns.
fn created_session_id() -> SessionId {
    SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F").expect("fixture created session id")
}

/// The configured created-session fixture, if any.
fn locked_created_session(state: &State) -> Option<SessionId> {
    *state
        .created_session
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
}

/// The code stored in an error-injection slot, if any.
fn locked_code(slot: &Mutex<Option<ErrorCode>>) -> Option<ErrorCode> {
    *slot.lock().unwrap_or_else(|poison| poison.into_inner())
}

/// The empty `session.ui_page` answer for a session `/new` created.
fn created_page_value(state: &State, session_id: SessionId) -> Value {
    let text = state
        .created_page_text
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    page_value_for(
        session_id,
        state.agent_id.clone(),
        state.workspace_id.clone(),
        u64::from(text.is_some()),
        state.options.security_profile.clone(),
        fixture_nodes(text.as_deref()),
    )
}

/// A page for a target listed in the `session.list` fixture.
///
/// The summary's workspace is the authority, so a switch can follow a session
/// into a different workspace. An unlisted target keeps the daemon defaults.
fn listed_page_value(state: &State, session_id: SessionId) -> Value {
    let summary = state
        .sessions
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .iter()
        .find(|summary| summary.session_id == session_id)
        .cloned();
    let (agent_id, workspace_id, last_seq) = summary.map_or(
        (
            state.agent_id.clone(),
            state.workspace_id.clone(),
            state.options.last_seq,
        ),
        |summary| {
            (
                summary.agent_id.clone(),
                WorkspaceId::parse(&summary.workspace_id)
                    .unwrap_or_else(|_| state.workspace_id.clone()),
                summary.last_seq,
            )
        },
    );
    page_value_for(
        session_id,
        agent_id,
        workspace_id,
        last_seq,
        state.options.security_profile.clone(),
        Vec::new(),
    )
}

/// One empty page carrying the requested identity.
fn paged_page_value(state: &State, params: &Value) -> Value {
    use rsia_ui_model::wire::NoticeLevelWire;

    let limit = params
        .get("limit")
        .and_then(Value::as_u64)
        .and_then(|limit| usize::try_from(limit).ok())
        .unwrap_or(50);
    let before = params
        .get("before_seq")
        .and_then(Value::as_u64)
        .unwrap_or(u64::MAX);
    let ceiling = before.saturating_sub(1).min(state.options.last_seq);
    let mut seqs: Vec<u64> = (1..=ceiling).rev().take(limit).collect();
    seqs.reverse();
    let start = seqs.first().copied().unwrap_or(1);
    let has_more = start > 1;
    let nodes: Vec<UiNodeWire> = seqs
        .into_iter()
        .map(|seq| UiNodeWire {
            id: format!("message:{seq:020}"),
            seq,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision: 1,
            kind: UiNodeKindWire::Notice {
                level: NoticeLevelWire::Info,
                text: format!("node {seq}"),
            },
        })
        .collect();
    let next_before_seq = nodes.first().map(|node| node.seq);
    serde_json::to_value(UiPageWire {
        session_id: state.session_id,
        agent_id: state.agent_id.clone(),
        workspace_id: state.workspace_id.clone(),
        title: "fake".to_string(),
        security_profile: state.options.security_profile.clone(),
        last_seq: state.options.last_seq,
        nodes,
        facts: UiFactsWire::default(),
        has_more,
        next_before_seq,
    })
    .expect("serialize paged page")
}

/// The `workspace.get`/`workspace.update` answer.
fn workspace_view(state: &State, trust: WorkspaceTrust) -> Value {
    json!({
        "workspace_id": state.workspace_id,
        "trust": trust,
        "source": if state.workspace_id.is_ephemeral() { "fail_closed_default" } else if trust == WorkspaceTrust::Trusted { "explicit" } else { "interactive_default" },
        "has_project_resources": true,
    })
}

fn page_value_for(
    session_id: SessionId,
    agent_id: AgentId,
    workspace_id: WorkspaceId,
    last_seq: u64,
    security_profile: Option<String>,
    nodes: Vec<UiNodeWire>,
) -> Value {
    serde_json::to_value(UiPageWire {
        session_id,
        agent_id,
        workspace_id,
        title: "fake".to_string(),
        security_profile,
        last_seq,
        nodes,
        facts: UiFactsWire::default(),
        has_more: false,
        next_before_seq: None,
    })
    .expect("serialize created page")
}

/// The assistant node a fixture page carries, when the fixture has text.
fn fixture_nodes(text: Option<&str>) -> Vec<UiNodeWire> {
    text.map(|text| {
        vec![UiNodeWire {
            id: "message:page-fixture".into(),
            seq: 1,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision: 1,
            kind: UiNodeKindWire::AssistantMessage {
                blocks: vec![UiBlockWire::Text {
                    text: text.to_string(),
                }],
                streaming: false,
                error: None,
            },
        }]
    })
    .unwrap_or_default()
}

/// The `session.ui_page` answer.
///
/// The resync fixture carries its persisted assistant messages so a page reload
/// triggered by the replay serves the same content.
fn page_value(state: &State, params: &Value) -> Value {
    if state
        .options
        .empty_page_after
        .is_some_and(|after| state.page_requests.load(Ordering::SeqCst) > after)
    {
        return json!({
            "session_id": state.session_id,
            "agent_id": state.agent_id,
            "workspace_id": state.workspace_id,
            "title": "fake",
            "security_profile": state.options.security_profile,
            "last_seq": state.options.last_seq,
            "nodes": [],
            "facts": {},
            "has_more": false,
            "next_before_seq": null,
        });
    }
    if state.options.paged {
        return paged_page_value(state, params);
    }
    if state.options.resync_messages > 0 {
        let nodes: Vec<UiNodeWire> = state
            .replay_messages
            .iter()
            .enumerate()
            .map(|(index, (message_id, text))| UiNodeWire {
                id: format!("message:{message_id}"),
                seq: u64::try_from(index).unwrap_or(u64::MAX) + 1,
                turn_id: None,
                created_at: Timestamp::from_millis(0),
                revision: 1,
                kind: UiNodeKindWire::AssistantMessage {
                    blocks: vec![UiBlockWire::Text { text: text.clone() }],
                    streaming: false,
                    error: None,
                },
            })
            .collect();
        let mut nodes = nodes;
        nodes.push(UiNodeWire {
            id: "event:page-only".into(),
            seq: 1,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision: 1,
            kind: UiNodeKindWire::Notice {
                level: rsia_ui_model::wire::NoticeLevelWire::Info,
                text: "stale page node".into(),
            },
        });
        let page = UiPageWire {
            session_id: state.session_id,
            agent_id: state.agent_id.clone(),
            workspace_id: state.workspace_id.clone(),
            title: "fake".to_string(),
            security_profile: state.options.security_profile.clone(),
            last_seq: state.options.last_seq,
            nodes,
            facts: UiFactsWire::default(),
            has_more: false,
            next_before_seq: None,
        };
        return serde_json::to_value(page).expect("serialize fixture page");
    }
    let mut facts = serde_json::Map::new();
    if let Some((provider, id, effort)) = state
        .page_model
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone()
    {
        let mut model = json!({"provider": provider, "id": id});
        if let Some(effort) = effort {
            model["effort"] = json!(effort);
        }
        facts.insert("model".to_string(), model);
    }
    if state.options.active_turn {
        facts.insert("active_turn".to_string(), json!(TurnId::new()));
    }
    if let Some(id) = &state.options.pending_interaction {
        let mut options = vec![
            json!({"id": "allow_once", "label": "Allow once"}),
            json!({"id": "deny", "label": "Deny", "tone": "danger"}),
        ];
        if state.options.approval_can_remember {
            let label = state
                .options
                .approval_summary
                .as_deref()
                .unwrap_or("always allow");
            options.insert(1, json!({"id": "always_allow", "label": label}));
        }
        if state.options.approval_can_remember_session {
            options.insert(
                1,
                json!({"id": "allow_session", "label": "allow this session"}),
            );
        }
        facts.insert(
            "pending_interaction".to_string(),
            json!({
                "id": id,
                "title": "Approve bash",
                "detail": "rm -rf build",
                "options": options,
            }),
        );
    }
    let nodes = fixture_nodes(state.options.page_text.as_deref());
    json!({
        "session_id": state.session_id,
        "agent_id": state.agent_id,
        "workspace_id": state.workspace_id,
        "title": "fake",
        "security_profile": state.options.security_profile,
        "last_seq": state.options.last_seq,
        "nodes": nodes,
        "facts": Value::Object(facts),
        "has_more": false,
        "next_before_seq": null,
    })
}

/// The next session seq this daemon will emit, never below the attach floor.
fn next_seq(state: &State) -> u64 {
    state.seq.fetch_add(1, Ordering::SeqCst) + 1
}

async fn respond(
    write: &mut (impl AsyncWrite + Unpin),
    id: rsia_protocol::RequestId,
    result: Value,
) {
    write_frame(write, &Outgoing::Response(Response::success(id, result))).await;
}

async fn write_frame(write: &mut (impl AsyncWrite + Unpin), frame: &Outgoing) {
    let Ok(bytes) = encode_frame(frame) else {
        return;
    };
    if write.write_all(&bytes).await.is_ok() {
        let _ = write.flush().await;
    }
}
