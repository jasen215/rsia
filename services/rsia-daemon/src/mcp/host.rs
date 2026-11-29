//! The daemon's MCP host: one state machine per configured server.
//!
//! The host owns the lifecycle of every configured server (starting, ready,
//! failed, unavailable, disabled), the frozen tool specs each ready server
//! advertises, and the route from a registry tool id back to the raw tool name
//! on the server. Nothing here ever surfaces a declared env value or raw
//! stderr: every failure detail is scrubbed before it is stored.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use rsia_core::config::{
    MAX_MCP_INSTRUCTIONS_BYTES, MAX_MCP_STATUS_TOOLS, MAX_MCP_TOKEN_BYTES,
    MCP_OAUTH_LOGIN_TIMEOUT_MS, MCP_OAUTH_MANUAL_REDIRECT, MCP_STARTUP_BUDGET_MS, McpConfig,
    McpServerConfig, McpTransportKind,
};
use rsia_core::turn::{Clock, SystemClock};
use rsia_extension::{
    CallCtx, CancelToken, SecretValue, ToolCall, ToolError, ToolId, ToolResult, ToolSpec,
};
use rsia_protocol::{LogSource, McpServerState, McpServerStatusView, Timestamp};
use rsia_provider::secret::{InMemorySecretStore, SecretScrubber, SecretSource, SecretStore};
use rsia_storage::LogRecord;
use tokio::sync::{Notify, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::log::{DaemonLog, LogLevel};
use crate::mcp::env::{self, ExactValues};
use crate::mcp::http::{HttpAuth, StaticToken};
use crate::mcp::oauth::source::OAuthTokenSource;
use crate::mcp::oauth::store::{TokenStore, TokenStoreError};
use crate::mcp::oauth::{AuthorizeParams, CallbackError, callback, pkce, wire};
use crate::mcp::protocol::{
    CallFailure, DiscoveryFailure, McpProtocol, McpSession, TransportReason,
};
use crate::mcp::stdio::{self, McpObserver};
use crate::sync::lock;

/// The most bytes kept from one server's failure detail.
const MAX_ERROR_BYTES: usize = 256;

/// The most bytes kept from one JSON-RPC error message.
const MAX_RPC_ERROR_BYTES: usize = 1024;

/// Consecutive timeout or transport failures that trip the breaker.
pub(crate) const MCP_BREAKER_THRESHOLD: u32 = 3;

/// The first reconnect delay.
pub(crate) const MCP_RETRY_BASE_MS: i64 = 30_000;

/// The reconnect-delay ceiling.
pub(crate) const MCP_RETRY_MAX_MS: i64 = 300_000;

/// The most doublings the backoff applies before it stays at the ceiling.
const MAX_RETRY_STEPS: u32 = 8;

/// Whether this is the first connection attempt or a reconnect.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Attempt {
    Initial,
    Recovery,
}

impl Attempt {
    const fn is_recovery(self) -> bool {
        matches!(self, Self::Recovery)
    }
}

/// One configured server and everything the daemon knows about it.
pub(crate) struct ServerEntry {
    /// The configuration this entry was seeded from.
    pub(crate) config: McpServerConfig,
    /// Where the server is in its lifecycle.
    pub(crate) state: McpServerState,
    /// The frozen tool specs, retained across a later `Unavailable`.
    pub(crate) specs: Arc<Vec<ToolSpec>>,
    /// The scrubbed, bounded instructions the server advertised.
    pub(crate) instructions: Option<String>,
    /// The scrubbed, bounded failure detail for `Failed`/`Unavailable`.
    pub(crate) error: Option<String>,
    /// Declared values replaced verbatim in untrusted text.
    pub(crate) exact: Arc<ExactValues>,
    /// The shared ruleset registered with this server's declared values.
    pub(crate) scrubber: Arc<SecretScrubber>,
    /// The live connection, once one exists.
    pub(crate) client: Option<Arc<dyn McpSession>>,
    /// Consecutive timeout and transport failures; any response clears it.
    pub(crate) consecutive_call_failures: u32,
    /// The next reconnect instant; `Some` only while `Unavailable`.
    pub(crate) next_retry_at: Option<Timestamp>,
}

impl ServerEntry {
    /// Seeds one entry with no specs, no client, and an empty redaction state.
    fn new(config: McpServerConfig, state: McpServerState) -> Self {
        Self {
            config,
            state,
            specs: Arc::new(Vec::new()),
            instructions: None,
            error: None,
            exact: Arc::new(ExactValues::default()),
            scrubber: Arc::new(SecretScrubber::new()),
            client: None,
            consecutive_call_failures: 0,
            next_retry_at: None,
        }
    }
}

/// One registry tool id mapped back to the raw tool name on its server.
#[derive(Clone)]
pub(crate) struct Route {
    /// The configured server name.
    pub(crate) server: String,
    /// The raw `tools/list` name to send in `tools/call`.
    pub(crate) raw_tool: String,
}

/// The result of starting one server's OAuth login.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginStart {
    /// The opaque handle a later wait or completion names.
    pub login_id: String,
    /// The URL the user opens to authorize this client.
    pub authorization_url: String,
    /// Whether the user must paste the callback URL back.
    pub manual: bool,
    /// The server's state when the login started.
    pub state: McpServerState,
    /// The number of tools the server had installed when the login started.
    pub tool_count: usize,
}

/// The result of one login wait or completion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoginOutcome {
    /// The configured server name.
    pub server: String,
    /// The server's state after the outcome.
    pub state: McpServerState,
    /// The number of tools the server currently has installed.
    pub tool_count: usize,
    /// The fixed short summary when the login failed.
    pub error: Option<String>,
}

/// Why one OAuth login step failed.
///
/// Every variant names a category; [`LoginError::message`] is the only text a
/// caller renders, and it never carries a code, verifier, state, or token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LoginError {
    /// The named server is not configured.
    UnknownServer,
    /// The server is configured but disabled.
    Disabled,
    /// The server does not authenticate with OAuth (stdio or a static token).
    NotOAuth,
    /// No pending login matches the server and login id.
    UnknownLogin,
    /// Protected-resource or authorization-server metadata was unusable.
    Discovery,
    /// Dynamic client registration failed.
    Registration,
    /// No client id is configured and the server offers no registration.
    NoClient,
    /// The authorization code exchange failed.
    Exchange,
    /// The token set could not be written to the credential store.
    Persist,
    /// The callback URL was malformed, denied, or carried a foreign state.
    Callback,
    /// A local prerequisite was unavailable: the shared HTTP client, a random
    /// source, or the authorization URL builder.
    Internal,
}

impl LoginError {
    /// The fixed, user-facing summary for this failure.
    ///
    /// The discovery, registration, exchange, and persist summaries match the
    /// short details written into the server's entry so status and the login
    /// result never disagree.
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::UnknownServer => "unknown MCP server",
            Self::Disabled => "MCP server is disabled",
            Self::NotOAuth => "MCP server does not use OAuth login",
            Self::UnknownLogin => "unknown login; start a new login",
            Self::Discovery => "discovery failed",
            Self::Registration => "registration failed",
            Self::NoClient => "no OAuth client id; set client_id or enable registration",
            Self::Exchange => "token exchange failed",
            Self::Persist => "credentials write failed",
            Self::Callback => "callback URL is invalid or does not match this login",
            Self::Internal => "internal error",
        }
    }
}

/// Why one post-login replay of an HTTP server failed.
///
/// Each variant maps to the fixed token a log line may carry; [`ReplayError::as_str`]
/// is the same token, so no discovery response body, code, or token leaks into
/// the record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayError {
    /// The named server is not configured.
    Unknown,
    /// The credential source could not be rebuilt from the stored record.
    Credentials,
    /// The host has no shared HTTP client to replay through.
    Unsupported,
    /// The handshake still needs a login.
    AuthRequired,
    /// Discovery failed for a reason other than authentication.
    Handshake,
}

impl ReplayError {
    /// The fixed token this failure renders.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::Credentials => "credentials",
            Self::Unsupported => "unsupported",
            Self::AuthRequired => "auth_required",
            Self::Handshake => "handshake",
        }
    }
}

impl std::fmt::Display for ReplayError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// One login in flight, keyed by server name.
///
/// Deliberately no `Debug`: the verifier, state, and code must never reach a
/// log line or a panic message.
struct PendingLogin {
    /// The configured server name.
    server: String,
    /// The opaque handle callers name on wait and completion.
    login_id: String,
    /// The PKCE verifier sent only on the token request.
    verifier: String,
    /// The `state` this login issued.
    state: String,
    /// The redirect URI sent on the authorization request.
    redirect_uri: String,
    /// Where the code is exchanged.
    token_endpoint: String,
    /// The public client id used for the exchange.
    client_id: String,
    /// The protected resource the token is scoped to.
    resource: String,
    /// The scopes the resource advertised at start.
    scopes: Vec<String>,
    /// When this login started, for the wait budget.
    issued_at: Instant,
    /// Publishes the final outcome once.
    tx: watch::Sender<Option<LoginOutcome>>,
    /// What a waiter subscribes to.
    rx: watch::Receiver<Option<LoginOutcome>>,
}

/// Why one server's HTTP credential source could not be built.
struct AuthBuildFailure {
    /// The log reason: `credentials`, `secret`, or `unsupported` when the
    /// shared client is missing.
    reason: &'static str,
    /// The scrubbed, bounded detail.
    detail: String,
}

/// Entries and routes share one lock so a call can never observe a spec
/// without its route or a route without its entry.
struct HostState {
    entries: BTreeMap<String, ServerEntry>,
    routes: BTreeMap<ToolId, Route>,
}

/// The daemon's MCP lifecycle owner.
///
/// One instance lives for the whole daemon run. It starts every enabled
/// server once, freezes each ready server's tools, reports status without
/// lifecycle session events, and routes invocations back to the owning child
/// process.
pub struct McpHost {
    config: Option<McpConfig>,
    root: PathBuf,
    log: Arc<DaemonLog>,
    secrets: Arc<dyn SecretStore>,
    http: Option<reqwest::Client>,
    http_error: Option<String>,
    state: Mutex<HostState>,
    start_task: Mutex<Option<JoinHandle<()>>>,
    retry_task: Mutex<Option<JoinHandle<()>>>,
    retry_wake: Arc<Notify>,
    retry_base_ms: AtomicI64,
    retry_max_ms: AtomicI64,
    shutting_down: AtomicBool,
    logins: Mutex<BTreeMap<String, PendingLogin>>,
    /// Handles for the browser-callback waits, so `shutdown` and `Drop` can
    /// cancel a login that would otherwise keep the host alive for its budget.
    login_tasks: Mutex<Vec<JoinHandle<()>>>,
    started: AtomicBool,
}

impl McpHost {
    /// Builds the host and seeds every configured server.
    ///
    /// A configuration with no servers is treated as absent, so status views
    /// and startup both take the inactive path.
    #[must_use]
    pub fn new(
        config: Option<McpConfig>,
        root: PathBuf,
        log: Arc<DaemonLog>,
        secrets: Arc<dyn SecretStore>,
    ) -> Arc<Self> {
        let config = config.filter(|config| !config.servers.is_empty());
        let http_needed = config.as_ref().is_some_and(|config| {
            config.servers.iter().any(|server| {
                server.enabled && server.resolved_transport() == McpTransportKind::Http
            })
        });
        let (http, http_error) = if http_needed {
            match crate::mcp::http::build_client() {
                Ok(client) => (Some(client), None),
                Err(error) => (None, Some(error)),
            }
        } else {
            (None, None)
        };
        let mut entries = BTreeMap::new();
        if let Some(config) = &config {
            for server in &config.servers {
                let state = if server.enabled {
                    McpServerState::Starting
                } else {
                    McpServerState::Disabled
                };
                entries.insert(server.name.clone(), ServerEntry::new(server.clone(), state));
            }
        }
        Arc::new(Self {
            config,
            root,
            log,
            secrets,
            http,
            http_error,
            state: Mutex::new(HostState {
                entries,
                routes: BTreeMap::new(),
            }),
            start_task: Mutex::new(None),
            retry_task: Mutex::new(None),
            retry_wake: Arc::new(Notify::new()),
            retry_base_ms: AtomicI64::new(MCP_RETRY_BASE_MS),
            retry_max_ms: AtomicI64::new(MCP_RETRY_MAX_MS),
            shutting_down: AtomicBool::new(false),
            logins: Mutex::new(BTreeMap::new()),
            login_tasks: Mutex::new(Vec::new()),
            started: AtomicBool::new(false),
        })
    }

    /// Builds a host that owns no configuration.
    #[must_use]
    pub fn inactive(log: Arc<DaemonLog>) -> Arc<Self> {
        Self::new(
            None,
            PathBuf::new(),
            log,
            Arc::new(InMemorySecretStore::new()),
        )
    }

    /// Test hook: shorten the reconnect schedule without touching the
    /// three-failure threshold.
    #[doc(hidden)]
    pub fn set_retry_policy(&self, base: Duration, max: Duration) {
        let base = i64::try_from(base.as_millis())
            .unwrap_or(MCP_RETRY_BASE_MS)
            .max(1);
        let max = i64::try_from(max.as_millis())
            .unwrap_or(MCP_RETRY_MAX_MS)
            .max(base);
        self.retry_base_ms.store(base, Ordering::Relaxed);
        self.retry_max_ms.store(max, Ordering::Relaxed);
    }

    /// Test hook: the scheduled reconnect instant for one server.
    #[doc(hidden)]
    #[must_use]
    pub fn next_retry_at(&self, server: &str) -> Option<Timestamp> {
        lock(&self.state)
            .entries
            .get(server)
            .and_then(|entry| entry.next_retry_at)
    }

    /// The delay before the attempt following `consecutive` failures.
    fn retry_delay_ms(&self, consecutive: u32) -> i64 {
        let base = self.retry_base_ms.load(Ordering::Relaxed);
        let max = self.retry_max_ms.load(Ordering::Relaxed);
        let steps = consecutive
            .saturating_sub(MCP_BREAKER_THRESHOLD)
            .min(MAX_RETRY_STEPS);
        base.saturating_mul(1_i64 << steps).min(max)
    }

    /// Sets `next_retry_at` for an entry that is already `Unavailable`.
    fn schedule_locked(&self, entry: &mut ServerEntry) -> i64 {
        let delay_ms = self.retry_delay_ms(entry.consecutive_call_failures);
        let now = now_timestamp();
        entry.next_retry_at = Some(now.checked_add_millis(delay_ms).unwrap_or(now));
        delay_ms
    }

    /// Clears the counter after any response from the server, including a
    /// JSON-RPC error or an HTTP status response.
    fn note_call_response(&self, server: &str) {
        let mut state = lock(&self.state);
        if let Some(entry) = state.entries.get_mut(server)
            && entry.state == McpServerState::Ready
        {
            entry.consecutive_call_failures = 0;
        }
    }

    /// Counts one timeout or transport-class failure and trips at the
    /// threshold.
    fn note_call_failure(&self, server: &str, transport: &str, reason: &str) {
        let (failures, delay_ms) = {
            let mut state = lock(&self.state);
            let Some(entry) = state.entries.get_mut(server) else {
                return;
            };
            if entry.state != McpServerState::Ready {
                return;
            }
            entry.consecutive_call_failures = entry.consecutive_call_failures.saturating_add(1);
            let failures = entry.consecutive_call_failures;
            if failures < MCP_BREAKER_THRESHOLD {
                (failures, None)
            } else {
                (failures, Some(self.enter_unavailable_locked(entry, reason)))
            }
        };
        match delay_ms {
            Some(delay_ms) => {
                self.log.warn(&format!(
                    "mcp.unavailable server={server} transport={transport} reason={reason} failures={failures} next_retry_ms={delay_ms}"
                ));
                self.retry_wake.notify_one();
            }
            None => self.log.debug(&format!(
                "mcp.call_failed server={server} transport={transport} reason={reason} failures={failures}"
            )),
        }
        let mut record = LogRecord::new(
            LogLevel::Warn,
            LogSource::Mcp,
            "mcp.call_failed",
            format!(
                "mcp.call_failed server={server} transport={transport} reason={reason} failures={failures}"
            ),
        )
        .field("server", server)
        .field("transport", transport)
        .field("reason", reason)
        .field("failures", failures);
        if let Some(delay_ms) = delay_ms {
            record = record.field("next_retry_ms", delay_ms);
        }
        self.log.record(record);
    }

    /// Moves a `Ready` entry to `Unavailable` and schedules the first retry.
    fn trip_unavailable(&self, server: &str, transport: &str, reason: &str) {
        let scheduled = {
            let mut state = lock(&self.state);
            match state.entries.get_mut(server) {
                Some(entry) if entry.state == McpServerState::Ready => {
                    let delay_ms = self.enter_unavailable_locked(entry, reason);
                    Some((entry.consecutive_call_failures, delay_ms))
                }
                _ => None,
            }
        };
        if let Some((failures, delay_ms)) = scheduled {
            self.log.warn(&format!(
                "mcp.unavailable server={server} transport={transport} reason={reason} failures={failures} next_retry_ms={delay_ms}"
            ));
            self.retry_wake.notify_one();
        }
    }

    /// Marks a ready entry unavailable, raises the failure count to the
    /// threshold, and schedules the first retry.
    fn enter_unavailable_locked(&self, entry: &mut ServerEntry, reason: &str) -> i64 {
        entry.state = McpServerState::Unavailable;
        entry.error = Some(reason.to_owned());
        entry.consecutive_call_failures =
            entry.consecutive_call_failures.max(MCP_BREAKER_THRESHOLD);
        self.schedule_locked(entry)
    }

    /// Starts [`McpHost::start`] on the current runtime, at most once.
    pub fn spawn_start(self: &Arc<McpHost>) {
        if self.config.is_none() {
            return;
        }
        let mut slot = lock(&self.start_task);
        if slot.is_some() {
            return;
        }
        let host = Arc::clone(self);
        *slot = Some(tokio::spawn(async move {
            host.start().await;
        }));
    }

    /// Starts every enabled server under one shared startup deadline.
    ///
    /// This never returns a phase-level error: a server that cannot start is
    /// left `Failed` in its entry so status and invocation both stay total.
    pub async fn start(self: Arc<McpHost>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }

        let parent: Arc<BTreeMap<String, String>> = Arc::new(
            std::env::vars_os()
                .filter_map(|(name, value)| {
                    Some((name.into_string().ok()?, value.into_string().ok()?))
                })
                .collect(),
        );
        let deadline = Instant::now() + Duration::from_millis(MCP_STARTUP_BUDGET_MS);

        let mut tasks = JoinSet::new();
        for server in config.servers {
            if !server.enabled {
                continue;
            }
            let host = Arc::clone(&self);
            let parent = Arc::clone(&parent);
            tasks.spawn(async move {
                host.start_one(server, parent, deadline, Attempt::Initial)
                    .await;
            });
        }
        while tasks.join_next().await.is_some() {}
        self.spawn_retry_loop(parent);
    }

    /// Starts one server and freezes its tools on success.
    async fn start_one(
        self: &Arc<Self>,
        server: McpServerConfig,
        parent: Arc<BTreeMap<String, String>>,
        deadline: Instant,
        attempt: Attempt,
    ) {
        let name = server.name.clone();
        let started = Instant::now();
        let transport_kind = server.resolved_transport();
        let transport = transport_kind.as_str();

        let session: Arc<dyn McpSession> = match transport_kind {
            McpTransportKind::Stdio => {
                let resolved = match env::resolve_env(&server.env, &parent, &name, &self.log) {
                    Ok(resolved) => resolved,
                    Err(missing) => {
                        for variable in &missing {
                            self.log.info(&format!(
                                "mcp.env_missing server={name} transport=stdio name={variable}"
                            ));
                        }
                        let detail = format!("missing env: {}", missing.join(", "));
                        self.connect_failed(attempt, &name, "stdio", "env", None, detail);
                        return;
                    }
                };
                let exact = Arc::clone(&resolved.exact);
                let scrubber = Arc::clone(&resolved.scrubber);
                {
                    let mut state = lock(&self.state);
                    if let Some(entry) = state.entries.get_mut(&name) {
                        entry.exact = exact;
                        entry.scrubber = Arc::clone(&scrubber);
                    }
                }

                // A weak observer keeps the host -> entry -> client graph
                // acyclic, so dropping the last host handle really drops the
                // host and its Drop impl can kill every child.
                let observer: Arc<dyn McpObserver> = Arc::new(HostObserver {
                    host: Arc::downgrade(self),
                });
                let client = match stdio::spawn(
                    &server,
                    &self.root,
                    resolved,
                    Arc::clone(&self.log),
                    Some(observer),
                ) {
                    Ok(client) => client,
                    Err(failure) => {
                        let reason = if failure.unsupported {
                            "unsupported"
                        } else {
                            "spawn"
                        };
                        let detail = if failure.unsupported {
                            "unsupported".to_owned()
                        } else {
                            format!("{}: {}", failure.argv0, failure.error)
                        };
                        self.connect_failed(attempt, &name, "stdio", reason, None, detail);
                        return;
                    }
                };
                Arc::new(McpProtocol::new(client))
            }
            McpTransportKind::Http => {
                let Some(client) = self.http_client_or_fail(&name, attempt) else {
                    return;
                };
                let auth = match self.http_auth(&server).await {
                    Ok(auth) => auth,
                    Err(failure) => {
                        self.connect_failed(
                            attempt,
                            &name,
                            "http",
                            failure.reason,
                            None,
                            failure.detail,
                        );
                        return;
                    }
                };
                let http = match crate::mcp::http::HttpTransport::new(
                    &server,
                    client,
                    auth,
                    Arc::clone(&self.log),
                ) {
                    Ok(http) => http,
                    Err(failure) => {
                        self.connect_failed(
                            attempt,
                            &name,
                            "http",
                            failure.reason,
                            None,
                            failure.detail,
                        );
                        return;
                    }
                };
                Arc::new(McpProtocol::new(http))
            }
        };

        let scrubber = {
            let mut state = lock(&self.state);
            let scrubber = state.entries.get(&name).map_or_else(
                || Arc::new(SecretScrubber::new()),
                |entry| Arc::clone(&entry.scrubber),
            );
            if let Some(entry) = state.entries.get_mut(&name) {
                entry.client = Some(Arc::clone(&session));
            }
            scrubber
        };

        let outcome = crate::mcp::protocol::discover(session.as_ref(), deadline).await;
        let discovery = match outcome {
            Ok(discovery) => discovery,
            Err(failure) => {
                if failure == DiscoveryFailure::AuthRequired {
                    self.mark_auth_required(&name, "handshake");
                    self.abandon_failed(transport_kind, &session).await;
                    return;
                }
                let failure = discovery_failure(&failure, deadline);
                let mut detail = failure.detail;
                if let Some(stderr) = session.stderr_summary() {
                    detail = format!("{detail}: {stderr}");
                }
                self.connect_failed(
                    attempt,
                    &name,
                    transport,
                    failure.reason,
                    failure.status,
                    detail,
                );
                self.abandon_failed(transport_kind, &session).await;
                return;
            }
        };
        if self.fail_if_lost_before_ready(&name, transport, session.as_ref(), attempt) {
            self.abandon_failed(transport_kind, &session).await;
            return;
        }

        let prepared = crate::mcp::tool::prepare_tools(&server, discovery.tools, &self.log);
        let instructions = discovery
            .instructions
            .map(|text| bounded_instructions(&scrubber, text));

        if self.try_install_ready(&name, &prepared, instructions.clone()) {
            self.connect_failed(
                attempt,
                &name,
                transport,
                "handshake",
                None,
                "transport lost before ready".to_owned(),
            );
            self.abandon_failed(transport_kind, &session).await;
            return;
        }

        let version = discovery.server_version.as_deref().unwrap_or("unknown");
        let event = if attempt.is_recovery() {
            "mcp.recovered"
        } else {
            "mcp.ready"
        };
        let session_field = if attempt.is_recovery() {
            String::new()
        } else if session.has_session() {
            " session=set".to_owned()
        } else {
            " session=none".to_owned()
        };
        self.log.info(&format!(
            "{event} server={name} transport={transport} version={version}{session_field} tools={} duration_ms={}",
            prepared.len(),
            started.elapsed().as_millis()
        ));
        if let Some(instructions) = &instructions {
            self.log.info(&format!(
                "mcp.instructions server={name} transport={transport} bytes={}",
                instructions.len()
            ));
        }
    }

    /// Installs one discovered server's specs, routes, and instructions and
    /// moves it to `Ready`.
    ///
    /// Returns `true` when the entry's client died before the transition; the
    /// caller reports that as a handshake failure. The name says the truth: a
    /// `true` return means the install was refused, not that it happened. The
    /// loss check and the installation share one state lock so the observer can
    /// never miss the transition in between. Old routes for the server are
    /// pruned first: a rediscovered tool list is authoritative, so a tool the
    /// server no longer exposes must not keep a route that outlives its spec.
    fn try_install_ready(
        &self,
        name: &str,
        prepared: &[crate::mcp::tool::PreparedTool],
        instructions: Option<String>,
    ) -> bool {
        let specs: Vec<ToolSpec> = prepared.iter().map(|tool| tool.spec.clone()).collect();
        let mut state = lock(&self.state);
        let lost = state
            .entries
            .get(name)
            .and_then(|entry| entry.client.as_ref())
            .is_some_and(|client| client.is_lost());
        if lost {
            return true;
        }
        state.routes.retain(|_, route| route.server != name);
        for prepared_tool in prepared {
            state.routes.insert(
                prepared_tool.spec.id.clone(),
                Route {
                    server: name.to_owned(),
                    raw_tool: prepared_tool.raw_name.clone(),
                },
            );
        }
        if let Some(entry) = state.entries.get_mut(name) {
            entry.state = McpServerState::Ready;
            entry.error = None;
            entry.specs = Arc::new(specs);
            entry.instructions = instructions;
            entry.consecutive_call_failures = 0;
            entry.next_retry_at = None;
        }
        false
    }

    /// Replays one HTTP server after an OAuth login completed.
    ///
    /// The completed login wrote a token to the credential store, so this
    /// rebuilds the credential source from disk, runs discovery again, and
    /// replaces the server's whole installation on success. A failed replay
    /// leaves the server `AuthRequired` or `Failed` with no routes for it.
    ///
    /// # Errors
    ///
    /// Returns [`ReplayError::Unknown`] for an unconfigured server,
    /// [`ReplayError::Credentials`] or [`ReplayError::Unsupported`] when the
    /// credential source cannot be built, [`ReplayError::AuthRequired`] when
    /// the handshake still needs a login, and [`ReplayError::Handshake`] for
    /// any other discovery failure.
    ///
    /// Test seam for the login replay path: integration tests drive a completed
    /// login through it; production reaches it through `finish_login`.
    #[doc(hidden)]
    pub async fn replay_oauth_server(&self, server: &str) -> Result<usize, ReplayError> {
        let started = Instant::now();
        let config = {
            let mut state = lock(&self.state);
            let Some(config) = state.entries.get(server).map(|entry| entry.config.clone()) else {
                return Err(ReplayError::Unknown);
            };
            state
                .routes
                .retain(|_, route| route.server.as_str() != server);
            if let Some(entry) = state.entries.get_mut(server) {
                entry.specs = Arc::new(Vec::new());
                entry.instructions = None;
                entry.state = McpServerState::Starting;
                entry.error = None;
                entry.client = None;
            }
            config
        };

        let Some(client) = self.http.clone() else {
            self.set_auth_required(server);
            return Err(ReplayError::Unsupported);
        };
        let auth = match self.http_auth(&config).await {
            Ok(auth) => auth,
            Err(_) => {
                self.set_auth_required(server);
                return Err(ReplayError::Credentials);
            }
        };
        let http = match crate::mcp::http::HttpTransport::new(
            &config,
            client,
            auth,
            Arc::clone(&self.log),
        ) {
            Ok(http) => http,
            Err(_) => {
                self.set_auth_required(server);
                return Err(ReplayError::Credentials);
            }
        };
        let session: Arc<dyn McpSession> = Arc::new(McpProtocol::new(http));
        let scrubber = {
            let mut state = lock(&self.state);
            let scrubber = state.entries.get(server).map_or_else(
                || Arc::new(SecretScrubber::new()),
                |entry| Arc::clone(&entry.scrubber),
            );
            if let Some(entry) = state.entries.get_mut(server) {
                entry.client = Some(Arc::clone(&session));
            }
            scrubber
        };

        let deadline = Instant::now() + Duration::from_millis(MCP_STARTUP_BUDGET_MS);
        let discovery = match crate::mcp::protocol::discover(session.as_ref(), deadline).await {
            Ok(discovery) => discovery,
            Err(DiscoveryFailure::AuthRequired) => {
                self.mark_auth_required(server, "handshake");
                self.abandon_failed(McpTransportKind::Http, &session).await;
                return Err(ReplayError::AuthRequired);
            }
            Err(_) => {
                let error = self.fail(server, "handshake failed".to_owned());
                self.log.warn(&format!(
                    "mcp.failed server={server} transport=http reason=handshake error={error}"
                ));
                self.abandon_failed(McpTransportKind::Http, &session).await;
                return Err(ReplayError::Handshake);
            }
        };

        let prepared = crate::mcp::tool::prepare_tools(&config, discovery.tools, &self.log);
        let instructions = discovery
            .instructions
            .map(|text| bounded_instructions(&scrubber, text));
        if self.try_install_ready(server, &prepared, instructions.clone()) {
            let error = self.fail(server, "handshake failed".to_owned());
            self.log.warn(&format!(
                "mcp.failed server={server} transport=http reason=handshake error={error}"
            ));
            self.abandon_failed(McpTransportKind::Http, &session).await;
            return Err(ReplayError::Handshake);
        }

        let version = discovery.server_version.as_deref().unwrap_or("unknown");
        let session_field = if session.has_session() { "set" } else { "none" };
        self.log.info(&format!(
            "mcp.ready server={server} transport=http version={version} session={session_field} tools={} duration_ms={} replay=true",
            prepared.len(),
            started.elapsed().as_millis()
        ));
        if let Some(instructions) = &instructions {
            self.log.info(&format!(
                "mcp.instructions server={server} transport=http bytes={}",
                instructions.len()
            ));
        }
        Ok(prepared.len())
    }

    /// Marks one entry failed and returns the scrubbed, bounded detail.
    fn fail(&self, server: &str, detail: String) -> String {
        let mut state = lock(&self.state);
        mark_failed(&mut state, server, detail)
    }

    /// Reports one connection failure on either the initial or retry path.
    fn connect_failed(
        &self,
        attempt: Attempt,
        server: &str,
        transport: &str,
        reason: &str,
        status: Option<u16>,
        detail: String,
    ) {
        let status = status.map_or_else(String::new, |status| format!(" status={status}"));
        if attempt.is_recovery() {
            self.retry_failed(server, transport, reason, &status, detail);
        } else {
            let error = self.fail(server, detail);
            self.log.warn(&format!(
                "mcp.failed server={server} transport={transport} reason={reason}{status} error={error}"
            ));
        }
    }

    /// Keeps a server `Unavailable`, doubles its backoff, and schedules the
    /// next attempt.
    fn retry_failed(
        &self,
        server: &str,
        transport: &str,
        reason: &str,
        status: &str,
        detail: String,
    ) {
        let (error, delay_ms, attempt) = {
            let mut state = lock(&self.state);
            let error = scrub_detail(&mut state, server, detail);
            let Some(entry) = state.entries.get_mut(server) else {
                return;
            };
            if entry.state != McpServerState::Unavailable {
                return;
            }
            entry.consecutive_call_failures = entry.consecutive_call_failures.saturating_add(1);
            entry.error = Some(error.clone());
            let attempt = entry
                .consecutive_call_failures
                .saturating_sub(MCP_BREAKER_THRESHOLD);
            let delay_ms = self.schedule_locked(entry);
            (error, delay_ms, attempt)
        };
        self.log.warn(&format!(
            "mcp.retry_failed server={server} transport={transport} reason={reason}{status} attempt={attempt} delay_ms={delay_ms} error={error}"
        ));
        self.retry_wake.notify_one();
    }

    /// Fails the server when its transport died after the last discovery
    /// response but before the `Ready` transition.
    ///
    /// The observer ignores a `Starting` entry, so without this check the
    /// client's one-shot lost flag would leave a permanently `Ready` server
    /// whose transport is already gone.
    fn fail_if_lost_before_ready(
        &self,
        server: &str,
        transport: &str,
        session: &dyn McpSession,
        attempt: Attempt,
    ) -> bool {
        if !session.is_lost() {
            return false;
        }
        self.connect_failed(
            attempt,
            server,
            transport,
            "handshake",
            None,
            "transport lost before ready".to_owned(),
        );
        true
    }

    /// Returns the shared HTTP client, or fails the server when building it
    /// did not work.
    fn http_client_or_fail(&self, server: &str, attempt: Attempt) -> Option<reqwest::Client> {
        if let Some(client) = &self.http {
            return Some(client.clone());
        }
        let detail = self
            .http_error
            .clone()
            .unwrap_or_else(|| "unsupported".to_owned());
        self.connect_failed(attempt, server, "http", "unsupported", None, detail);
        None
    }

    /// Releases a server that failed discovery without contacting it again.
    ///
    /// A `Failed` server sends no closing request: stdio still reaps its
    /// child, while HTTP only forgets the session it captured.
    async fn abandon_failed(&self, transport: McpTransportKind, session: &Arc<dyn McpSession>) {
        if transport == McpTransportKind::Stdio {
            session.shutdown().await;
        }
        session.clear_session();
    }

    /// Reads one HTTP server's bearer token and registers it for redaction.
    ///
    /// The value never appears in the returned detail; only the reference
    /// shape is named.
    fn resolve_token(&self, server: &McpServerConfig) -> Result<Option<Arc<SecretValue>>, String> {
        let Some(raw) = server.bearer_token.as_deref() else {
            return Ok(None);
        };
        let invalid = || "bearer_token must be keychain:<account> or store:<entry>".to_owned();
        let source = SecretSource::parse(raw, &server.name).map_err(|_| invalid())?;
        let value = self
            .secrets
            .get(&source)
            .map_err(|error| format!("cannot read {}: {error}", source.ref_string()))?;
        let text = value.expose();
        if text.is_empty()
            || text.len() > MAX_MCP_TOKEN_BYTES
            || !text.bytes().all(|byte| byte.is_ascii_graphic())
        {
            return Err("bearer token must be non-empty visible ASCII".to_owned());
        }
        let value = Arc::new(value);
        let mut state = lock(&self.state);
        if let Some(entry) = state.entries.get_mut(&server.name) {
            entry.scrubber.register(&value);
            entry.exact = Arc::new(ExactValues::from_bearer_token(value.expose().to_owned()));
        }
        Ok(Some(value))
    }

    /// Builds the credential source for one HTTP server.
    ///
    /// A configured `bearer_token` keeps the static-token path unchanged. An
    /// unauthenticated configuration uses the OAuth source seeded with the
    /// stored record, or with no record at all when nothing is stored: the
    /// transport then sends no `Authorization` header.
    async fn http_auth(
        &self,
        server: &McpServerConfig,
    ) -> Result<Arc<dyn HttpAuth>, AuthBuildFailure> {
        if server.bearer_token.is_some() {
            let token = self
                .resolve_token(server)
                .map_err(|detail| AuthBuildFailure {
                    reason: "secret",
                    detail,
                })?;
            return Ok(Arc::new(StaticToken(token)));
        }

        let name = server.name.clone();
        // Clone the scrubber under the lock and release it before touching the
        // disk or the network.
        let scrubber = {
            let state = lock(&self.state);
            state.entries.get(&name).map_or_else(
                || Arc::new(SecretScrubber::new()),
                |entry| Arc::clone(&entry.scrubber),
            )
        };
        let store = TokenStore::new(Arc::clone(&self.secrets));
        let record = match store.load(&name).await {
            Ok(Some(record)) => Some(record),
            Ok(None) => {
                self.log.debug(&format!(
                    "mcp.oauth.credentials server={name} outcome=absent"
                ));
                None
            }
            Err(TokenStoreError::Corrupt) => {
                self.log.warn(&format!(
                    "mcp.oauth.credentials server={name} outcome=corrupt"
                ));
                None
            }
            // `load` never returns `TooLarge`; naming it keeps the match total
            // and makes a new `TokenStoreError` variant a compile error here
            // rather than a silent `outcome=io`.
            Err(TokenStoreError::Io | TokenStoreError::TooLarge) => {
                self.log
                    .warn(&format!("mcp.oauth.credentials server={name} outcome=io"));
                return Err(AuthBuildFailure {
                    reason: "credentials",
                    detail: "cannot read credentials: io".to_owned(),
                });
            }
        };
        let Some(client) = self.http.clone() else {
            return Err(AuthBuildFailure {
                reason: "unsupported",
                detail: self
                    .http_error
                    .clone()
                    .unwrap_or_else(|| "unsupported".to_owned()),
            });
        };
        Ok(Arc::new(OAuthTokenSource::new(
            name,
            store,
            client,
            Arc::clone(&self.log),
            scrubber,
            record,
        )))
    }

    /// Moves one ready or starting server to `AuthRequired`.
    ///
    /// The frozen specs and routes are kept so the tool ids stay known; the
    /// next turn's [`McpHost::ready_specs`] hides them because it only reads
    /// `Ready` entries. A server already past `Ready` or `Starting` is left
    /// alone, and only an actual transition is logged. Returns whether the
    /// state actually changed.
    fn mark_auth_required(&self, server: &str, reason: &str) -> bool {
        let gate_open = {
            let state = lock(&self.state);
            state.entries.get(server).is_some_and(|entry| {
                matches!(
                    entry.state,
                    McpServerState::Ready | McpServerState::Starting
                )
            })
        };
        if !gate_open {
            return false;
        }
        let transitioned = self.apply_auth_required(server, &login_required_detail(server));
        if transitioned {
            self.log.warn(&format!(
                "mcp.auth_required server={server} transport=http reason={reason}"
            ));
        }
        transitioned
    }

    /// Moves one entry to `AuthRequired` with the fixed login detail.
    ///
    /// A failed replay uses this even when the previous state was already
    /// `AuthRequired`, so the detail always names the login command. Returns
    /// whether the entry existed.
    fn apply_auth_required(&self, server: &str, detail: &str) -> bool {
        let mut state = lock(&self.state);
        let Some(entry) = state.entries.get_mut(server) else {
            return false;
        };
        entry.state = McpServerState::AuthRequired;
        entry.error = Some(truncate_at_char_boundary(detail, MAX_ERROR_BYTES));
        true
    }

    /// Moves one entry to `AuthRequired`, forcing the state even when it is
    /// already `AuthRequired`, so a failed replay always rewrites the detail.
    fn set_auth_required(&self, server: &str) {
        self.apply_auth_required(server, &login_required_detail(server));
    }

    /// Starts an OAuth login for one configured HTTP server.
    ///
    /// Manual mode never binds a loopback listener and reports the fixed
    /// manual redirect. Browser mode binds an ephemeral loopback port and
    /// spawns a task that waits for the callback; that task owns an
    /// `Arc<McpHost>` clone and looks the pending login up by id before
    /// finishing, so a newer login for the same server always wins. The host
    /// keeps the task's handle so `shutdown` can cancel a wait that would
    /// otherwise outlive it for the whole login budget.
    ///
    /// # Errors
    ///
    /// Returns [`LoginError::UnknownServer`] or [`LoginError::Disabled`] for an
    /// unconfigured or disabled server, [`LoginError::NotOAuth`] for stdio or a
    /// static bearer token, [`LoginError::Internal`] when a local prerequisite
    /// fails, and a discovery, registration, or client-id failure as its own
    /// variant. Every such failure leaves the entry `AuthRequired` with the
    /// matching fixed short summary.
    pub async fn login_start(
        self: &Arc<Self>,
        server: &str,
        manual: bool,
    ) -> Result<LoginStart, LoginError> {
        let (config, state, tool_count) = {
            let state_lock = lock(&self.state);
            let Some(entry) = state_lock.entries.get(server) else {
                return Err(LoginError::UnknownServer);
            };
            (entry.config.clone(), entry.state, entry.specs.len())
        };
        if !config.enabled {
            return Err(LoginError::Disabled);
        }
        if config.resolved_transport() != McpTransportKind::Http || config.bearer_token.is_some() {
            return Err(LoginError::NotOAuth);
        }
        let Some(client) = self.http.clone() else {
            return Err(LoginError::Internal);
        };
        let mcp_url = match config.url.as_deref().map(reqwest::Url::parse) {
            Some(Ok(url)) => url,
            _ => {
                self.fail_login(server, LoginError::Discovery.message());
                return Err(LoginError::Discovery);
            }
        };

        let (redirect_uri, manual, listener) = if manual {
            (MCP_OAUTH_MANUAL_REDIRECT.to_owned(), true, None)
        } else {
            match callback::bind_loopback().await {
                Ok(listener) => (listener.redirect_uri().to_owned(), false, Some(listener)),
                Err(_) => (MCP_OAUTH_MANUAL_REDIRECT.to_owned(), true, None),
            }
        };

        let endpoints = match wire::discover(&client, &mcp_url).await {
            Ok(endpoints) => endpoints,
            Err(error) => {
                self.log.warn(&format!(
                    "mcp.oauth.login server={server} step=discovery outcome=failed reason={}",
                    error.as_str()
                ));
                self.fail_login(server, LoginError::Discovery.message());
                return Err(LoginError::Discovery);
            }
        };

        let client_id = match config.client_id.as_deref().filter(|id| !id.is_empty()) {
            Some(client_id) => client_id.to_owned(),
            None if endpoints.registration_endpoint.is_none() => {
                self.fail_login(server, LoginError::NoClient.message());
                return Err(LoginError::NoClient);
            }
            None => match wire::register(&client, &endpoints, &redirect_uri).await {
                Ok(client_id) => client_id,
                Err(error) => {
                    self.log.warn(&format!(
                        "mcp.oauth.login server={server} step=registration outcome=failed reason={}",
                        error.as_str()
                    ));
                    self.fail_login(server, LoginError::Registration.message());
                    return Err(LoginError::Registration);
                }
            },
        };

        let (verifier, challenge, expected_state, login_id) = match (
            pkce::pkce_pair(),
            pkce::random_state(),
            pkce::random_login_id(),
        ) {
            (Ok(pair), Ok(expected_state), Ok(login_id)) => {
                (pair.verifier, pair.challenge, expected_state, login_id)
            }
            _ => {
                self.log.warn(&format!(
                    "mcp.oauth.login server={server} step=random outcome=failed"
                ));
                self.fail_login(server, LoginError::Internal.message());
                return Err(LoginError::Internal);
            }
        };
        let scope = if endpoints.scopes.is_empty() {
            None
        } else {
            Some(endpoints.scopes.join(" "))
        };
        let authorization_url = match pkce::authorize_url(
            &endpoints.authorization_endpoint,
            &AuthorizeParams {
                client_id: &client_id,
                redirect_uri: &redirect_uri,
                state: &expected_state,
                code_challenge: &challenge,
                resource: Some(&endpoints.resource),
                scope: scope.as_deref(),
            },
        ) {
            Ok(url) => url,
            Err(_) => {
                self.fail_login(server, LoginError::Internal.message());
                return Err(LoginError::Internal);
            }
        };

        let (tx, rx) = watch::channel(None);
        let pending = PendingLogin {
            server: server.to_owned(),
            login_id: login_id.clone(),
            verifier,
            state: expected_state.clone(),
            redirect_uri,
            token_endpoint: endpoints.token_endpoint,
            client_id,
            resource: endpoints.resource,
            scopes: endpoints.scopes,
            issued_at: Instant::now(),
            tx,
            rx,
        };
        // Replacing the entry drops the previous sender, so an older waiter
        // sees a closed channel and reports an expired login, never success.
        let previous = { lock(&self.logins).insert(server.to_owned(), pending) };
        drop(previous);

        if let Some(listener) = listener {
            let host = Arc::clone(self);
            let server_name = server.to_owned();
            let login = login_id.clone();
            let task = tokio::spawn(async move {
                let waited = callback::wait_for_code(
                    listener,
                    &expected_state,
                    Duration::from_millis(MCP_OAUTH_LOGIN_TIMEOUT_MS),
                )
                .await;
                match waited {
                    Ok(code) => {
                        if let Some(pending) = host.take_pending(&server_name, &login) {
                            host.finish_login(pending, code).await;
                        }
                    }
                    Err(error) => {
                        if let Some(pending) = host.take_pending(&server_name, &login) {
                            let tx = pending.tx.clone();
                            drop(pending);
                            let reason = callback_failure(error, &server_name);
                            let outcome = host.fail_login(&server_name, &reason);
                            let _ = tx.send(Some(outcome));
                        }
                    }
                }
            });
            let mut tasks = lock(&self.login_tasks);
            tasks.retain(|handle| !handle.is_finished());
            tasks.push(task);
        }

        Ok(LoginStart {
            login_id,
            authorization_url,
            manual,
            state,
            tool_count,
        })
    }

    /// Waits for one pending login's outcome.
    ///
    /// The entry is removed only when it still matches `login_id`, so a waiter
    /// that lost a race with a newer login cannot delete the newer one. A
    /// timeout or a closed channel answers an expired outcome and leaves the
    /// pending login removed; a channel closed by replacement leaves the newer
    /// login untouched and does not change the server's entry.
    pub async fn login_wait(&self, server: &str, login_id: &str) -> LoginOutcome {
        let (mut rx, issued_at) = {
            let logins = lock(&self.logins);
            match logins.get(server) {
                Some(pending) if pending.login_id == login_id => {
                    (pending.rx.clone(), pending.issued_at)
                }
                Some(_) => {
                    return self.current_outcome(
                        server,
                        &format!("login expired; retry rsia mcp login {server}"),
                    );
                }
                None => {
                    return self.current_outcome(server, LoginError::UnknownLogin.message());
                }
            }
        };
        if let Some(outcome) = rx.borrow().clone() {
            return outcome;
        }

        let remaining =
            Duration::from_millis(MCP_OAUTH_LOGIN_TIMEOUT_MS).saturating_sub(issued_at.elapsed());
        let reason = if remaining.is_zero() {
            format!("login timed out; retry rsia mcp login {server}")
        } else {
            match tokio::time::timeout(remaining, rx.changed()).await {
                Ok(Ok(())) => {
                    if let Some(outcome) = rx.borrow_and_update().clone() {
                        return outcome;
                    }
                    format!("login expired; retry rsia mcp login {server}")
                }
                Ok(Err(_)) => format!("login expired; retry rsia mcp login {server}"),
                Err(_) => format!("login timed out; retry rsia mcp login {server}"),
            }
        };

        let removed = {
            let mut logins = lock(&self.logins);
            if logins
                .get(server)
                .is_some_and(|pending| pending.login_id == login_id)
            {
                logins.remove(server);
                true
            } else {
                false
            }
        };
        if removed {
            self.fail_login(server, &reason)
        } else {
            // A newer login replaced this one; do not downgrade its entry.
            self.current_outcome(server, &reason)
        }
    }

    /// Completes one pending login from a pasted callback URL.
    ///
    /// # Errors
    ///
    /// Returns [`LoginError::UnknownLogin`] when no pending login matches and
    /// [`LoginError::Callback`] when the URL is malformed, denied, or carries a
    /// state other than the one this login issued. A rejected callback leaves
    /// the entry `AuthRequired`.
    pub async fn login_complete(
        &self,
        server: &str,
        login_id: &str,
        callback_url: &str,
    ) -> Result<LoginOutcome, LoginError> {
        let Some(pending) = self.take_pending(server, login_id) else {
            return Err(LoginError::UnknownLogin);
        };
        let code = match callback::parse_callback_url(callback_url, &pending.state) {
            Ok(code) => code,
            Err(_) => {
                let tx = pending.tx.clone();
                drop(pending);
                let outcome = self.fail_login(server, LoginError::Callback.message());
                let _ = tx.send(Some(outcome));
                return Err(LoginError::Callback);
            }
        };
        Ok(self.finish_login(pending, code).await)
    }

    /// Exchanges one authorization code, persists the token set, and replays
    /// the server.
    ///
    /// No lock is held across an await. Every failure leaves the entry
    /// `AuthRequired` with the fixed short summary and publishes exactly one
    /// outcome; only the successful replay publishes a `Ready` outcome. The
    /// outcome is published through the pending login's own sender, so the
    /// waiter and the caller observe the same single value.
    async fn finish_login(&self, pending: PendingLogin, code: String) -> LoginOutcome {
        let server = pending.server.clone();
        let tx = pending.tx.clone();
        let Some(client) = self.http.clone() else {
            let outcome = self.fail_login(&server, LoginError::Internal.message());
            let _ = tx.send(Some(outcome.clone()));
            return outcome;
        };
        // `exchange_code` reads only the token endpoint, resource, and scopes.
        let target = wire::TokenTarget {
            token_endpoint: &pending.token_endpoint,
            resource: &pending.resource,
            scopes: &pending.scopes,
        };
        let record = match wire::exchange_code(
            &client,
            target,
            &pending.client_id,
            &pending.redirect_uri,
            &code,
            &pending.verifier,
        )
        .await
        {
            Ok(record) => record,
            Err(error) => {
                self.log.warn(&format!(
                    "mcp.oauth.login server={server} step=exchange outcome=failed reason={}",
                    error.as_str()
                ));
                let outcome = self.fail_login(&server, LoginError::Exchange.message());
                let _ = tx.send(Some(outcome.clone()));
                return outcome;
            }
        };

        let store = TokenStore::new(Arc::clone(&self.secrets));
        if let Err(error) = store.save(&server, &record).await {
            let reason = match error {
                TokenStoreError::TooLarge => "too_large",
                TokenStoreError::Corrupt => "corrupt",
                TokenStoreError::Io => "io",
            };
            self.log.warn(&format!(
                "mcp.oauth.login server={server} step=persist outcome=failed reason={reason}"
            ));
            let outcome = self.fail_login(&server, LoginError::Persist.message());
            let _ = tx.send(Some(outcome.clone()));
            return outcome;
        }

        // Only the fingerprint of the saved access token may be logged.
        let fingerprint = record.fingerprint();
        let outcome = match self.replay_oauth_server(&server).await {
            Ok(tool_count) => {
                self.log.info(&format!(
                    "mcp.oauth.login server={server} outcome=ok fingerprint={fingerprint} tools={tool_count}"
                ));
                LoginOutcome {
                    server: server.clone(),
                    state: McpServerState::Ready,
                    tool_count,
                    error: None,
                }
            }
            Err(reason) => {
                self.log.warn(&format!(
                    "mcp.oauth.login server={server} step=replay outcome=failed reason={} fingerprint={fingerprint}",
                    reason.as_str()
                ));
                // The replay leaves `Failed` for some discovery failures. The
                // login contract is `AuthRequired`, so force that and name the
                // login command again.
                let summary = login_required_detail(&server);
                self.fail_login(&server, &summary)
            }
        };
        let _ = tx.send(Some(outcome.clone()));
        outcome
    }

    /// Removes one pending login only when it still matches `login_id`.
    fn take_pending(&self, server: &str, login_id: &str) -> Option<PendingLogin> {
        let mut logins = lock(&self.logins);
        if logins
            .get(server)
            .is_some_and(|pending| pending.login_id == login_id)
        {
            logins.remove(server)
        } else {
            None
        }
    }

    /// Marks one server `AuthRequired` with a fixed short summary and answers
    /// the matching outcome.
    ///
    /// A `Ready` server keeps its state: a login that never reached the token
    /// endpoint cannot invalidate a token that is already working, and
    /// downgrading it would hide tools that still answer.
    fn fail_login(&self, server: &str, reason: &str) -> LoginOutcome {
        let (state, tool_count) = {
            let mut guard = lock(&self.state);
            match guard.entries.get_mut(server) {
                Some(entry) if entry.state != McpServerState::Ready => {
                    entry.state = McpServerState::AuthRequired;
                    entry.error = Some(truncate_at_char_boundary(reason, MAX_ERROR_BYTES));
                    (entry.state, entry.specs.len())
                }
                Some(entry) => (entry.state, entry.specs.len()),
                None => (McpServerState::AuthRequired, 0),
            }
        };
        LoginOutcome {
            server: server.to_owned(),
            state,
            tool_count,
            error: Some(reason.to_owned()),
        }
    }

    /// Answers the entry's current state and tool count with an error summary.
    fn current_outcome(&self, server: &str, error: &str) -> LoginOutcome {
        let (state, tool_count) = lock(&self.state)
            .entries
            .get(server)
            .map_or((McpServerState::AuthRequired, 0), |entry| {
                (entry.state, entry.specs.len())
            });
        LoginOutcome {
            server: server.to_owned(),
            state,
            tool_count,
            error: Some(error.to_owned()),
        }
    }

    /// Returns every ready server's frozen specs, ordered by tool id.
    #[must_use]
    pub fn ready_specs(&self) -> Vec<ToolSpec> {
        let state = lock(&self.state);
        let mut specs: Vec<ToolSpec> = state
            .entries
            .values()
            .filter(|entry| entry.state == McpServerState::Ready)
            .flat_map(|entry| entry.specs.iter().cloned())
            .collect();
        specs.sort_by(|left, right| left.id.cmp(&right.id));
        specs
    }

    /// Returns the status rows, or `None` when no configuration is loaded.
    ///
    /// Every configured server appears, in name order, including `Starting`
    /// and `Disabled`. Tool names are sorted and capped at
    /// [`MAX_MCP_STATUS_TOOLS`], while `tool_count` stays authoritative.
    #[must_use]
    pub fn status_view(&self) -> Option<Vec<McpServerStatusView>> {
        let config = self.config.as_ref()?;
        let state = lock(&self.state);
        let mut view = Vec::with_capacity(config.servers.len());
        for server in &config.servers {
            let Some(entry) = state.entries.get(&server.name) else {
                continue;
            };
            let mut tools: Vec<String> = entry.specs.iter().map(|spec| spec.name.clone()).collect();
            tools.sort();
            let tool_count = tools.len();
            tools.truncate(MAX_MCP_STATUS_TOOLS);
            let tools_truncated = tool_count > tools.len();
            // An `Unavailable` server keeps its frozen specs and routes, so its
            // rows still list the registered tool names; `tool_count` is the
            // registered count, not a liveness count.
            view.push(McpServerStatusView {
                name: server.name.clone(),
                state: entry.state,
                tool_count,
                tools,
                tools_truncated,
                instructions: if entry.state == McpServerState::Ready {
                    entry.instructions.clone()
                } else {
                    None
                },
                error: match entry.state {
                    McpServerState::Failed
                    | McpServerState::Unavailable
                    | McpServerState::AuthRequired => entry.error.clone(),
                    _ => None,
                },
            });
        }
        view.sort_by(|left, right| left.name.cmp(&right.name));
        Some(view)
    }

    /// Invokes one tool through its owning server.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::ToolNotFound`] when no route owns the id,
    /// [`ToolError::Degraded`] when the server is not ready or the transport
    /// is gone, and forwards [`ToolError::InternalError`] from result
    /// conversion.
    pub async fn invoke(&self, call: ToolCall, ctx: &CallCtx<'_>) -> Result<ToolResult, ToolError> {
        let (route, config, exact, scrubber, client) = {
            let state = lock(&self.state);
            let route = state
                .routes
                .get(&call.tool_id)
                .ok_or(ToolError::ToolNotFound)?
                .clone();
            let entry = state
                .entries
                .get(&route.server)
                .ok_or(ToolError::Degraded)?;
            if entry.state != McpServerState::Ready {
                return Err(ToolError::Degraded);
            }
            let client = entry.client.as_ref().ok_or(ToolError::Degraded)?;
            (
                route,
                entry.config.clone(),
                Arc::clone(&entry.exact),
                Arc::clone(&entry.scrubber),
                Arc::clone(client),
            )
        };

        let effective = if ctx.limits.max_output_bytes == 0 {
            config.max_output_bytes
        } else {
            config.max_output_bytes.min(ctx.limits.max_output_bytes)
        };

        let transport = config.resolved_transport().as_str();
        let mut completion = CallCompletion {
            host: self,
            server: route.server.as_str(),
            transport,
            cancel: ctx.cancel,
            armed: true,
        };
        match client.call(&route.raw_tool, call.args.clone()).await {
            Ok(value) => {
                completion.settle_response(&route.raw_tool, "ok");
                crate::mcp::convert_result(call.id, &value, &config, effective, &exact, &scrubber)
            }
            Err(CallFailure::Rpc { code, message }) => {
                completion.settle_response(&route.raw_tool, "rpc_error");
                // Bound the whole rendered line, including the prefix, so the
                // result never exceeds the documented 1 KiB ceiling.
                let output = truncate_at_char_boundary(
                    &format!("MCP error {code}: {}", scrubber.scrub(&message)),
                    MAX_RPC_ERROR_BYTES,
                );
                Ok(ToolResult::new(call.id, output, true))
            }
            Err(CallFailure::Unauthorized { status }) => {
                completion.settle_response(&route.raw_tool, "http_error");
                Ok(ToolResult::new(
                    call.id,
                    format!("MCP HTTP unauthorized (status {status})"),
                    true,
                ))
            }
            Err(CallFailure::AuthRequired) => {
                // The server answered, so the breaker counter is cleared; the
                // entry leaves `Ready` because a login is now required.
                completion.settle_response(&route.raw_tool, "auth_required");
                self.mark_auth_required(&route.server, "call");
                Err(ToolError::Degraded)
            }
            Err(CallFailure::HttpStatus { status }) => {
                completion.settle_response(&route.raw_tool, "http_error");
                Ok(ToolResult::new(
                    call.id,
                    format!("MCP HTTP error (status {status})"),
                    true,
                ))
            }
            Err(CallFailure::Lost(reason)) => {
                completion.settle(&route.raw_tool, "transport_error");
                self.trip_unavailable(&route.server, transport, reason.as_str());
                Err(ToolError::Degraded)
            }
            Err(CallFailure::Busy) => {
                completion.settle(&route.raw_tool, "transport_error");
                Err(ToolError::Degraded)
            }
            Err(CallFailure::Transport) => {
                completion.settle(&route.raw_tool, "transport_error");
                self.note_call_failure(&route.server, transport, "transport");
                Err(ToolError::Degraded)
            }
        }
    }

    /// Stops every server and the startup task. Repeated calls are no-ops.
    pub async fn shutdown(&self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        let retry = { lock(&self.retry_task).take() };
        if let Some(handle) = retry {
            handle.abort();
            let _ = handle.await;
        }
        let handle = { lock(&self.start_task).take() };
        if let Some(handle) = handle {
            handle.abort();
            // An aborted or panicked start task carries nothing to report.
            let _ = handle.await;
        }
        // A browser callback can wait for the whole login budget; abort it so
        // shutdown is not held hostage and the task's `Arc<McpHost>` clone dies.
        let logins = { std::mem::take(&mut *lock(&self.login_tasks)) };
        for handle in logins {
            handle.abort();
            let _ = handle.await;
        }
        let clients: Vec<Arc<dyn McpSession>> = {
            let state = lock(&self.state);
            state
                .entries
                .values()
                .filter_map(|entry| entry.client.clone())
                .collect()
        };
        let mut tasks = tokio::task::JoinSet::new();
        for client in clients {
            tasks.spawn(async move {
                client.shutdown().await;
            });
        }
        while tasks.join_next().await.is_some() {
            // Every shutdown logs its own failure; none escapes to the caller.
        }
    }

    /// Starts the single reconnect loop after the initial startup pass.
    fn spawn_retry_loop(self: &Arc<McpHost>, parent: Arc<BTreeMap<String, String>>) {
        if self.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let mut slot = lock(&self.retry_task);
        if slot.is_some() {
            return;
        }
        let host = Arc::downgrade(self);
        let wake = Arc::clone(&self.retry_wake);
        *slot = Some(tokio::spawn(async move {
            retry_loop(host, wake, parent).await;
        }));
    }

    /// Claims every `Unavailable` entry whose retry is due.
    ///
    /// Clearing `next_retry_at` here is what keeps a second retry from
    /// starting while one is in flight.
    fn claim_due_retries(&self, now: Timestamp) -> Vec<McpServerConfig> {
        let mut state = lock(&self.state);
        let mut due = Vec::new();
        for entry in state.entries.values_mut() {
            if entry.state == McpServerState::Unavailable
                && entry.next_retry_at.is_some_and(|at| at <= now)
            {
                entry.next_retry_at = None;
                due.push(entry.config.clone());
            }
        }
        due
    }
}

/// Waits for the earliest scheduled reconnect and runs it.
///
/// The loop holds only a weak host reference while sleeping: a strong handle
/// would keep the host alive forever, so `Drop` could never abort the task or
/// kill its children.
async fn retry_loop(host: Weak<McpHost>, wake: Arc<Notify>, parent: Arc<BTreeMap<String, String>>) {
    loop {
        let Some(strong) = host.upgrade() else { return };
        if strong.shutting_down.load(Ordering::SeqCst) {
            return;
        }
        let next = {
            let state = lock(&strong.state);
            state
                .entries
                .values()
                .filter(|entry| entry.state == McpServerState::Unavailable)
                .filter_map(|entry| entry.next_retry_at)
                .min()
        };
        drop(strong);

        match next {
            None => wake.notified().await,
            Some(at) => {
                let now = now_timestamp();
                let delay_ms =
                    u64::try_from(at.as_millis().saturating_sub(now.as_millis())).unwrap_or(0);
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(delay_ms)) => {}
                    () = wake.notified() => continue,
                }
                let Some(strong) = host.upgrade() else { return };
                if strong.shutting_down.load(Ordering::SeqCst) {
                    return;
                }
                let due = strong.claim_due_retries(now_timestamp());
                for server in due {
                    strong
                        .start_one(
                            server,
                            Arc::clone(&parent),
                            Instant::now() + Duration::from_millis(MCP_STARTUP_BUDGET_MS),
                            Attempt::Recovery,
                        )
                        .await;
                }
            }
        }
    }
}

/// Counts a dropped in-flight call as one timeout unless the call was
/// cancelled or the daemon is shutting down.
struct CallCompletion<'a> {
    host: &'a McpHost,
    server: &'a str,
    transport: &'static str,
    cancel: &'a CancelToken,
    armed: bool,
}

impl CallCompletion<'_> {
    /// Disarms the timeout guard and records the outcome.
    fn settle(&mut self, tool: &str, outcome: &str) {
        self.armed = false;
        self.host.log.debug(&format!(
            "mcp.call server={} transport={} tool={tool} outcome={outcome}",
            self.server, self.transport
        ));
    }

    /// Records a response and clears the server's failure counter.
    fn settle_response(&mut self, tool: &str, outcome: &str) {
        self.settle(tool, outcome);
        self.host.note_call_response(self.server);
    }
}

impl Drop for CallCompletion<'_> {
    fn drop(&mut self) {
        if !self.armed
            || self.cancel.is_cancelled()
            || self.host.shutting_down.load(Ordering::SeqCst)
        {
            return;
        }
        self.host
            .note_call_failure(self.server, self.transport, "timeout");
    }
}

impl McpHost {
    /// Records a child process becoming reachable.
    fn observe_spawned(&self, server: &str, pid: i32) {
        self.log.info(&format!(
            "mcp.spawn server={server} pid={pid} transport=stdio"
        ));
    }

    /// Moves a `Ready` server to `Unavailable` after its transport died.
    fn observe_transport_lost(&self, server: &str, reason: TransportReason) {
        self.trip_unavailable(server, "stdio", reason.as_str());
    }
}

/// The observer handed to one [`crate::mcp::stdio::StdioTransport`].
///
/// It holds only a weak host reference: the host owns the client, so a strong
/// observer would make the two an unreachable cycle and `Drop` would never
/// run.
struct HostObserver {
    host: Weak<McpHost>,
}

impl McpObserver for HostObserver {
    fn spawned(&self, server: &str, pid: i32) {
        if let Some(host) = self.host.upgrade() {
            host.observe_spawned(server, pid);
        }
    }

    fn transport_lost(&self, server: &str, reason: TransportReason) {
        if let Some(host) = self.host.upgrade() {
            host.observe_transport_lost(server, reason);
        }
    }
}

impl Drop for McpHost {
    fn drop(&mut self) {
        self.shutting_down.store(true, Ordering::SeqCst);
        if let Some(handle) = lock(&self.start_task).take() {
            handle.abort();
        }
        if let Some(handle) = lock(&self.retry_task).take() {
            handle.abort();
        }
        // Nothing awaits a `Drop`, so abort only: the callback tasks release
        // their `Arc<McpHost>` when the runtime observes the cancellation.
        for handle in std::mem::take(&mut *lock(&self.login_tasks)) {
            handle.abort();
        }
        let clients: Vec<Arc<dyn McpSession>> = {
            let state = lock(&self.state);
            state
                .entries
                .values()
                .filter_map(|entry| entry.client.clone())
                .collect()
        };
        for client in clients {
            client.kill_now();
        }
    }
}

/// One discovery failure's log reason, optional status, and scrubbed detail.
struct DiscoveryDetail {
    reason: &'static str,
    status: Option<u16>,
    detail: String,
}

/// Maps a discovery failure to its log reason and scrubbed detail.
fn discovery_failure(failure: &DiscoveryFailure, deadline: Instant) -> DiscoveryDetail {
    let handshake = || {
        if Instant::now() >= deadline {
            "timeout"
        } else {
            "handshake"
        }
    };
    match failure {
        DiscoveryFailure::Version(version) => DiscoveryDetail {
            reason: "version",
            status: None,
            detail: format!("unaccepted protocol version: {version}"),
        },
        DiscoveryFailure::Protocol(detail) => DiscoveryDetail {
            reason: "protocol",
            status: None,
            detail: detail.clone(),
        },
        DiscoveryFailure::Rpc(message) => DiscoveryDetail {
            reason: handshake(),
            status: None,
            detail: message.clone(),
        },
        DiscoveryFailure::Transport => DiscoveryDetail {
            reason: handshake(),
            status: None,
            detail: "transport lost".to_owned(),
        },
        DiscoveryFailure::Timeout => DiscoveryDetail {
            reason: "timeout",
            status: None,
            detail: "startup budget exhausted".to_owned(),
        },
        DiscoveryFailure::Status(status) => DiscoveryDetail {
            reason: "status",
            status: Some(*status),
            detail: format!("http status {status}"),
        },
        DiscoveryFailure::Unauthorized(status) => DiscoveryDetail {
            reason: "unauthorized",
            status: Some(*status),
            detail: format!("http status {status}"),
        },
        DiscoveryFailure::AuthRequired => DiscoveryDetail {
            reason: "auth_required",
            status: None,
            detail: "login required".to_owned(),
        },
        DiscoveryFailure::Lost(reason) => DiscoveryDetail {
            // A stream that ends before the initialize response is an
            // init-contract violation, so startup reports `protocol` even
            // though runtime reports `eof`.
            reason: if *reason == TransportReason::Eof {
                "protocol"
            } else {
                reason.as_str()
            },
            status: None,
            detail: reason.as_str().to_owned(),
        },
    }
}

/// Collapses, scrubs, and bounds one server's instructions.
fn bounded_instructions(scrubber: &SecretScrubber, text: String) -> String {
    let collapsed: String = text
        .chars()
        .map(|character| {
            if character.is_control() {
                ' '
            } else {
                character
            }
        })
        .collect();
    let scrubbed = scrubber.scrub(collapsed.trim());
    truncate_at_char_boundary(&scrubbed, MAX_MCP_INSTRUCTIONS_BYTES)
}

/// The user-facing detail that tells a caller which login command to run.
///
/// One spelling here keeps status rows, login failures, and replays naming the
/// same command, so a user never has to guess between two phrasings.
fn login_required_detail(server: &str) -> String {
    format!("login required; run rsia mcp login {server}")
}

/// Cuts `text` to at most `limit` bytes without splitting a character.
fn truncate_at_char_boundary(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let mut cut = limit;
    while cut > 0 && !text.is_char_boundary(cut) {
        cut -= 1;
    }
    text[..cut].to_owned()
}

/// The wall clock the retry schedule shares with the rest of the daemon.
fn now_timestamp() -> Timestamp {
    SystemClock.now()
}

/// Scrubs and bounds one detail with the server's own redaction state.
fn scrub_detail(state: &mut HostState, server: &str, detail: String) -> String {
    let scrubbed = match state.entries.get(server) {
        Some(entry) => entry.scrubber.scrub(&detail),
        None => detail,
    };
    truncate_at_char_boundary(&scrubbed, MAX_ERROR_BYTES)
}

/// Marks one entry failed under an already-held state lock.
fn mark_failed(state: &mut HostState, server: &str, detail: String) -> String {
    let error = scrub_detail(state, server, detail);
    if let Some(entry) = state.entries.get_mut(server) {
        entry.state = McpServerState::Failed;
        entry.error = Some(error.clone());
    }
    error
}

/// The fixed short detail for one browser callback failure.
fn callback_failure(error: CallbackError, server: &str) -> String {
    match error {
        CallbackError::Timeout => format!("login timed out; retry rsia mcp login {server}"),
        CallbackError::Denied => format!("login was denied; retry rsia mcp login {server}"),
        CallbackError::StateMismatch | CallbackError::Malformed => {
            LoginError::Callback.message().to_owned()
        }
        CallbackError::Bind | CallbackError::Io => {
            format!("login callback failed; retry rsia mcp login {server}")
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use rsia_core::config::{McpConfig, McpServerConfig, McpTransportKind};
    use rsia_extension::{ToolCall, ToolError, ToolId, ToolResult, ToolSource, ToolSpec};
    use rsia_protocol::{McpServerState, Timestamp, ToolCallId};
    use serde_json::json;

    use super::{HostObserver, LoginError, McpHost, McpSession, ReplayError, Route, ServerEntry};

    fn assert_send_sync<T: Send + Sync>() {}

    fn daemon_log() -> (tempfile::TempDir, Arc<crate::log::DaemonLog>) {
        let dir = tempfile::tempdir().unwrap();
        let log = crate::log::DaemonLog::open_with_level(dir.path(), crate::log::LogLevel::Debug)
            .unwrap();
        (dir, Arc::new(log))
    }

    fn server(name: &str, enabled: bool) -> McpServerConfig {
        McpServerConfig {
            name: name.to_owned(),
            command: vec!["true".to_owned()],
            transport: None,
            url: None,
            bearer_token: None,
            client_id: None,
            env: Vec::new(),
            cwd: None,
            enabled,
            enabled_tools: Vec::new(),
            disabled_tools: Vec::new(),
            capabilities: Vec::new(),
            trust_read_only_hints: false,
            timeout_ms: 30_000,
            max_output_bytes: 65_536,
        }
    }

    fn host_with(servers: Vec<McpServerConfig>) -> (tempfile::TempDir, Arc<McpHost>) {
        let (dir, log) = daemon_log();
        let host = McpHost::new(
            Some(McpConfig { servers }),
            dir.path().to_path_buf(),
            log,
            Arc::new(rsia_provider::secret::InMemorySecretStore::new()),
        );
        (dir, host)
    }

    fn http_server(name: &str, url: &str) -> McpServerConfig {
        McpServerConfig {
            transport: Some(McpTransportKind::Http),
            url: Some(url.to_owned()),
            ..server(name, true)
        }
    }

    /// A loopback URL that refused the last connection, for failure paths.
    async fn refused_url() -> String {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);
        format!("http://{address}/mcp")
    }

    /// A loopback server that answers every request with a bare 401.
    async fn unauthorized_url() -> String {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                tokio::spawn(async move {
                    use tokio::io::{AsyncReadExt, AsyncWriteExt};

                    let mut buffer = [0_u8; 4096];
                    let _ = stream.read(&mut buffer).await;
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 401 Unauthorized\r\ncontent-length: 0\r\nconnection: close\r\n\r\n",
                        )
                        .await;
                });
            }
        });
        format!("http://{address}/mcp")
    }

    /// A loopback server that serves just enough OAuth metadata for discovery.
    ///
    /// It answers the protected-resource and authorization-server documents
    /// with one issuer (itself) and no registration endpoint, so a configured
    /// `client_id` keeps `login_start` to two GETs.
    async fn oauth_metadata_url() -> String {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
            .await
            .unwrap();
        let address = listener.local_addr().unwrap();
        let origin = format!("http://{address}");
        let protected = json!({
            "authorization_servers": [origin.clone()],
            "resource": format!("{origin}/mcp"),
            "scopes_supported": ["read"],
        })
        .to_string();
        let metadata = json!({
            "authorization_endpoint": format!("{origin}/authorize"),
            "token_endpoint": format!("{origin}/token"),
        })
        .to_string();
        tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    return;
                };
                let protected = protected.clone();
                let metadata = metadata.clone();
                tokio::spawn(async move {
                    let mut buffer = [0_u8; 4096];
                    let read = stream.read(&mut buffer).await.unwrap_or(0);
                    let request = String::from_utf8_lossy(&buffer[..read]);
                    let path = request
                        .lines()
                        .next()
                        .and_then(|line| line.split(' ').nth(1))
                        .unwrap_or("");
                    let body = if path.starts_with("/.well-known/oauth-protected-resource") {
                        Some(&protected)
                    } else if path == "/.well-known/oauth-authorization-server" {
                        Some(&metadata)
                    } else {
                        None
                    };
                    let response = match body {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                        None => "HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\nconnection: close\r\n\r\n"
                            .to_owned(),
                    };
                    let _ = stream.write_all(response.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        format!("{origin}/mcp")
    }

    /// An HTTP server configured for OAuth with a preset client id.
    fn oauth_server(name: &str, url: &str) -> McpServerConfig {
        McpServerConfig {
            client_id: Some("preset".to_owned()),
            ..http_server(name, url)
        }
    }

    fn spec(server_name: &str, tool: &str) -> ToolSpec {
        ToolSpec::new(
            ToolId::new(format!("mcp.{server_name}.{tool}")).unwrap(),
            format!("mcp__{server_name}__{tool}"),
            format!("{tool} on {server_name}"),
            json!({}),
            ToolSource::Mcp {
                server: server_name.to_owned(),
            },
        )
    }

    fn entry(
        name: &str,
        state: McpServerState,
        specs: Vec<ToolSpec>,
        instructions: Option<&str>,
        error: Option<&str>,
    ) -> ServerEntry {
        ServerEntry {
            config: server(name, true),
            state,
            specs: Arc::new(specs),
            instructions: instructions.map(str::to_owned),
            error: error.map(str::to_owned),
            exact: Arc::new(crate::mcp::env::ExactValues::default()),
            scrubber: Arc::new(rsia_provider::secret::SecretScrubber::new()),
            client: None,
            consecutive_call_failures: 0,
            next_retry_at: None,
        }
    }

    fn install(host: &Arc<McpHost>, entry: ServerEntry) {
        let name = entry.config.name.clone();
        crate::sync::lock(&host.state).entries.insert(name, entry);
    }

    fn install_route(host: &Arc<McpHost>, id: &str, server_name: &str, raw: &str) {
        crate::sync::lock(&host.state).routes.insert(
            ToolId::new(id).unwrap(),
            Route {
                server: server_name.to_owned(),
                raw_tool: raw.to_owned(),
            },
        );
    }

    fn ctx<'a>(
        limits: &'a rsia_extension::Limits,
        cancel: &'a rsia_extension::CancelToken,
    ) -> rsia_extension::CallCtx<'a> {
        rsia_extension::CallCtx::new(None, None, limits, cancel)
    }

    #[test]
    fn status_view_is_none_without_configuration() {
        let (_dir, log) = daemon_log();
        let host = McpHost::inactive(log);
        assert!(host.status_view().is_none());
        assert_send_sync::<McpHost>();
    }

    #[test]
    fn transport_loss_marks_ready_unavailable_and_keeps_specs_and_routes() {
        use crate::mcp::protocol::TransportReason;

        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(
            &host,
            entry(
                "srv",
                McpServerState::Ready,
                vec![spec("srv", "one")],
                None,
                None,
            ),
        );
        install_route(&host, "mcp.srv.one", "srv", "one");

        host.observe_transport_lost("srv", TransportReason::Eof);

        let state = crate::sync::lock(&host.state);
        let row = state.entries.get("srv").unwrap();
        assert_eq!(row.state, McpServerState::Unavailable);
        assert_eq!(row.error.as_deref(), Some("eof"));
        assert_eq!(row.specs.len(), 1);
        assert_eq!(state.routes.len(), 1);
        drop(state);

        let view = host.status_view().expect("configured");
        assert_eq!(view[0].state, McpServerState::Unavailable);
        assert_eq!(view[0].error.as_deref(), Some("eof"));
        assert_eq!(host.ready_specs().len(), 0);
    }

    #[test]
    fn transport_loss_while_starting_is_left_for_start_one_to_fail() {
        use crate::mcp::protocol::TransportReason;

        let (_dir, host) = host_with(vec![server("srv", true)]);
        host.observe_transport_lost("srv", TransportReason::Exit);
        let state = crate::sync::lock(&host.state);
        assert_eq!(
            state.entries.get("srv").unwrap().state,
            McpServerState::Starting
        );
    }

    #[tokio::test]
    async fn a_client_that_lost_its_transport_before_ready_is_failed_not_ready() {
        use crate::mcp::stdio::{McpObserver, from_io};

        let (_dir, host) = host_with(vec![server("srv", true)]);
        let (reader, writer) = tokio::io::duplex(64);
        let observer: Arc<dyn McpObserver> = Arc::new(HostObserver {
            host: Arc::downgrade(&host),
        });
        let client = from_io("srv", reader, writer, Arc::clone(&host.log), Some(observer));
        let session = super::McpProtocol::new(client);
        assert!(!host.fail_if_lost_before_ready("srv", "stdio", &session, super::Attempt::Initial));

        session.kill_now();
        assert!(session.is_lost());
        assert!(host.fail_if_lost_before_ready("srv", "stdio", &session, super::Attempt::Initial));

        let state = crate::sync::lock(&host.state);
        let row = state.entries.get("srv").unwrap();
        assert_eq!(row.state, McpServerState::Failed);
        assert_eq!(row.error.as_deref(), Some("transport lost before ready"));
    }

    #[tokio::test]
    async fn dropping_the_last_host_handle_breaks_the_observer_cycle() {
        use crate::mcp::stdio::{McpObserver, from_io};

        let (_dir, host) = host_with(vec![server("srv", true)]);
        let (reader, writer) = tokio::io::duplex(64);
        let observer: Arc<dyn McpObserver> = Arc::new(HostObserver {
            host: Arc::downgrade(&host),
        });
        let client = from_io("srv", reader, writer, Arc::clone(&host.log), Some(observer));
        crate::sync::lock(&host.state)
            .entries
            .get_mut("srv")
            .unwrap()
            .client = Some(Arc::new(super::McpProtocol::new(client)));

        let weak = Arc::downgrade(&host);
        drop(host);
        assert!(weak.upgrade().is_none(), "the host cycle kept it alive");
    }

    #[test]
    fn status_view_lists_every_server_sorted_including_starting_and_disabled() {
        let (_dir, host) = host_with(vec![
            server("zeta", true),
            server("alpha", true),
            server("beta", false),
        ]);
        let view = host.status_view().expect("configured");
        let names: Vec<&str> = view.iter().map(|entry| entry.name.as_str()).collect();
        assert_eq!(names, vec!["alpha", "beta", "zeta"]);
        assert_eq!(view[0].state, McpServerState::Starting);
        assert_eq!(view[1].state, McpServerState::Disabled);
        assert_eq!(view[2].state, McpServerState::Starting);
    }

    #[test]
    fn status_view_limits_tools_to_32_and_keeps_tool_count_authoritative() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        let specs: Vec<ToolSpec> = (0..40)
            .map(|index| spec("srv", &format!("tool{index:02}")))
            .collect();
        install(
            &host,
            entry("srv", McpServerState::Ready, specs, None, None),
        );

        let view = host.status_view().expect("configured");
        let row = &view[0];
        assert_eq!(row.tool_count, 40);
        assert_eq!(row.tools.len(), 32);
        assert!(row.tools_truncated);
        let mut sorted = row.tools.clone();
        sorted.sort();
        assert_eq!(sorted, row.tools);
    }

    #[test]
    fn instructions_appear_only_for_ready_and_error_only_for_failed_or_unavailable() {
        let (_dir, host) = host_with(vec![
            server("ready", true),
            server("failed", true),
            server("gone", true),
            server("off", false),
        ]);
        install(
            &host,
            entry(
                "ready",
                McpServerState::Ready,
                Vec::new(),
                Some("ready text"),
                Some("should not show"),
            ),
        );
        install(
            &host,
            entry(
                "failed",
                McpServerState::Failed,
                Vec::new(),
                Some("should not show"),
                Some("boom"),
            ),
        );
        install(
            &host,
            entry(
                "gone",
                McpServerState::Unavailable,
                Vec::new(),
                Some("should not show"),
                Some("eof"),
            ),
        );

        let view = host.status_view().expect("configured");
        let by_name = |name: &str| {
            view.iter()
                .find(|entry| entry.name == name)
                .unwrap()
                .clone()
        };
        assert_eq!(by_name("ready").instructions.as_deref(), Some("ready text"));
        assert_eq!(by_name("ready").error, None);
        assert_eq!(by_name("failed").instructions, None);
        assert_eq!(by_name("failed").error.as_deref(), Some("boom"));
        assert_eq!(by_name("gone").instructions, None);
        assert_eq!(by_name("gone").error.as_deref(), Some("eof"));
        assert_eq!(by_name("off").instructions, None);
        assert_eq!(by_name("off").error, None);
    }

    #[test]
    fn ready_specs_returns_only_ready_servers_in_name_order() {
        let (_dir, host) = host_with(vec![
            server("b", true),
            server("a", true),
            server("c", true),
        ]);
        install(
            &host,
            entry(
                "b",
                McpServerState::Ready,
                vec![spec("b", "one")],
                None,
                None,
            ),
        );
        install(
            &host,
            entry(
                "a",
                McpServerState::Ready,
                vec![spec("a", "one")],
                None,
                None,
            ),
        );
        install(
            &host,
            entry(
                "c",
                McpServerState::Starting,
                vec![spec("c", "one")],
                None,
                None,
            ),
        );

        let ids: Vec<String> = host
            .ready_specs()
            .into_iter()
            .map(|spec| spec.id.as_str().to_owned())
            .collect();
        assert_eq!(ids, vec!["mcp.a.one", "mcp.b.one"]);
    }

    #[test]
    fn auth_required_keeps_specs_and_routes_and_only_transitions_ready_or_starting() {
        let (_dir, host) = host_with(vec![
            server("ready", true),
            server("starting", true),
            server("failed", true),
        ]);
        install(
            &host,
            entry(
                "ready",
                McpServerState::Ready,
                vec![spec("ready", "one")],
                Some("guidance"),
                None,
            ),
        );
        install_route(&host, "mcp.ready.one", "ready", "one");
        install(
            &host,
            entry("starting", McpServerState::Starting, Vec::new(), None, None),
        );
        install(
            &host,
            entry(
                "failed",
                McpServerState::Failed,
                Vec::new(),
                None,
                Some("boom"),
            ),
        );

        assert!(host.mark_auth_required("ready", "call"));
        assert!(host.mark_auth_required("starting", "handshake"));
        assert!(!host.mark_auth_required("failed", "call"));
        assert!(
            !host.mark_auth_required("ready", "call"),
            "a second transition is a no-op"
        );

        {
            let state = crate::sync::lock(&host.state);
            let ready = state.entries.get("ready").unwrap();
            assert_eq!(ready.state, McpServerState::AuthRequired);
            assert_eq!(
                ready.error.as_deref(),
                Some("login required; run rsia mcp login ready")
            );
            assert_eq!(ready.specs.len(), 1, "frozen specs stay");
            assert_eq!(state.routes.len(), 1, "routes stay");
            assert_eq!(
                state.entries.get("starting").unwrap().state,
                McpServerState::AuthRequired
            );
            assert_eq!(
                state.entries.get("failed").unwrap().error.as_deref(),
                Some("boom"),
                "a failed server is untouched"
            );
        }

        let view = host.status_view().expect("configured");
        let ready = view.iter().find(|row| row.name == "ready").unwrap();
        assert_eq!(ready.state, McpServerState::AuthRequired);
        assert_eq!(
            ready.error.as_deref(),
            Some("login required; run rsia mcp login ready")
        );
        assert!(ready.instructions.is_none());
        assert!(host.ready_specs().is_empty());
    }

    #[tokio::test]
    async fn invoke_on_an_unready_server_is_degraded_and_writes_nothing() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(
            &host,
            entry("srv", McpServerState::Starting, Vec::new(), None, None),
        );
        install_route(&host, "mcp.srv.t", "srv", "t");

        let limits = rsia_extension::Limits::new(1_000, 1_024);
        let cancel = rsia_extension::CancelToken::new();
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("mcp.srv.t").unwrap(),
            json!({}),
        );
        let outcome = host.invoke(call, &ctx(&limits, &cancel)).await;
        assert!(matches!(outcome, Err(ToolError::Degraded)));
        assert_eq!(crate::sync::lock(&host.state).routes.len(), 1);
    }

    #[tokio::test]
    async fn invoke_on_an_unknown_id_is_tool_not_found() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        let limits = rsia_extension::Limits::new(1_000, 1_024);
        let cancel = rsia_extension::CancelToken::new();
        let call = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("mcp.srv.missing").unwrap(),
            json!({}),
        );
        let outcome = host.invoke(call, &ctx(&limits, &cancel)).await;
        assert!(matches!(outcome, Err(ToolError::ToolNotFound)));
    }

    #[tokio::test]
    async fn replaying_keeps_other_servers_routes_intact() {
        let url = refused_url().await;
        let (_dir, host) = host_with(vec![http_server("replayed", &url), server("other", true)]);
        let mut replayed = entry(
            "replayed",
            McpServerState::Ready,
            vec![spec("replayed", "old")],
            Some("old guidance"),
            None,
        );
        replayed.config = http_server("replayed", &url);
        install(&host, replayed);
        install_route(&host, "mcp.replayed.old", "replayed", "old");
        install(
            &host,
            entry(
                "other",
                McpServerState::Ready,
                vec![spec("other", "keep")],
                None,
                None,
            ),
        );
        install_route(&host, "mcp.other.keep", "other", "keep");

        let outcome = host.replay_oauth_server("replayed").await;
        assert_eq!(
            outcome,
            Err(ReplayError::Handshake),
            "the URL refuses connections"
        );

        let state = crate::sync::lock(&host.state);
        let replayed = state.entries.get("replayed").unwrap();
        assert_eq!(replayed.state, McpServerState::Failed);
        assert!(replayed.specs.is_empty());
        assert!(replayed.instructions.is_none());
        assert!(
            state
                .routes
                .values()
                .all(|route| route.server != "replayed"),
            "the replayed server's routes are gone"
        );
        let other = state.entries.get("other").unwrap();
        assert_eq!(other.state, McpServerState::Ready);
        assert_eq!(other.specs.len(), 1);
        assert_eq!(state.routes.len(), 1);
        assert_eq!(state.routes.values().next().unwrap().server, "other");
        assert_eq!(state.routes.values().next().unwrap().raw_tool, "keep");
    }

    #[tokio::test]
    async fn replaying_without_a_stored_token_fails_auth_required() {
        let url = unauthorized_url().await;
        let (_dir, host) = host_with(vec![http_server("remote", &url)]);
        let mut replayed = entry(
            "remote",
            McpServerState::Ready,
            vec![spec("remote", "old")],
            Some("old guidance"),
            None,
        );
        replayed.config = http_server("remote", &url);
        install(&host, replayed);
        install_route(&host, "mcp.remote.old", "remote", "old");

        let outcome = host.replay_oauth_server("remote").await;
        assert_eq!(outcome, Err(ReplayError::AuthRequired));

        let state = crate::sync::lock(&host.state);
        let row = state.entries.get("remote").unwrap();
        assert_eq!(row.state, McpServerState::AuthRequired);
        assert_eq!(
            row.error.as_deref(),
            Some("login required; run rsia mcp login remote")
        );
        assert!(row.specs.is_empty());
        assert!(
            state.routes.values().all(|route| route.server != "remote"),
            "a failed replay leaves no routes"
        );
    }

    #[tokio::test]
    async fn replaying_an_unknown_server_is_unknown() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        assert_eq!(
            host.replay_oauth_server("missing").await,
            Err(ReplayError::Unknown)
        );
    }

    #[tokio::test]
    async fn a_server_with_a_static_bearer_token_cannot_start_oauth_login() {
        let url = oauth_metadata_url().await;
        let mut config = oauth_server("static", &url);
        config.bearer_token = Some("keychain:static".to_owned());
        let (_dir, host) = host_with(vec![config]);

        let error = host.login_start("static", true).await.unwrap_err();
        assert_eq!(error, LoginError::NotOAuth);
        assert_eq!(
            host.status_view().expect("configured")[0].state,
            McpServerState::Starting,
            "a rejected precondition does not change the entry"
        );
    }

    #[tokio::test]
    async fn an_unknown_server_or_login_id_is_an_error() {
        let url = oauth_metadata_url().await;
        let mut off = oauth_server("off", &url);
        off.enabled = false;
        let (_dir, host) = host_with(vec![oauth_server("known", &url), off]);

        assert_eq!(
            host.login_start("missing", true).await.unwrap_err(),
            LoginError::UnknownServer
        );
        assert_eq!(
            host.login_start("off", true).await.unwrap_err(),
            LoginError::Disabled
        );
        assert_eq!(
            host.login_complete(
                "known",
                "missing",
                "http://127.0.0.1:1455/callback?code=abc&state=expected"
            )
            .await
            .unwrap_err(),
            LoginError::UnknownLogin
        );
    }

    #[tokio::test]
    async fn a_second_login_for_the_same_server_invalidates_the_first() {
        let url = oauth_metadata_url().await;
        let (_dir, host) = host_with(vec![oauth_server("remote", &url)]);

        let first = host.login_start("remote", true).await.unwrap();
        let second = host.login_start("remote", true).await.unwrap();
        assert_ne!(first.login_id, second.login_id);
        assert!(!first.authorization_url.is_empty());
        assert!(first.manual);

        let outcome = host.login_wait("remote", &first.login_id).await;
        assert_eq!(
            outcome.state,
            McpServerState::Starting,
            "an expired login reports the entry it found and changes nothing"
        );
        assert!(
            outcome
                .error
                .as_deref()
                .is_some_and(|error| error.contains("expired")),
            "the old waiter sees an expired outcome: {:?}",
            outcome.error
        );

        let logins = crate::sync::lock(&host.logins);
        let stored = logins.get("remote").expect("the new login stays pending");
        assert_eq!(stored.login_id, second.login_id);
    }

    #[tokio::test]
    async fn completing_with_a_foreign_callback_url_is_rejected() {
        let url = oauth_metadata_url().await;
        let (_dir, host) = host_with(vec![oauth_server("remote", &url)]);
        let start = host.login_start("remote", true).await.unwrap();

        let error = host
            .login_complete(
                "remote",
                &start.login_id,
                "http://127.0.0.1:1455/callback?code=abc&state=foreign",
            )
            .await
            .unwrap_err();
        assert_eq!(error, LoginError::Callback);

        let row = host.status_view().expect("configured")[0].clone();
        assert_eq!(row.state, McpServerState::AuthRequired);
        assert_eq!(row.error.as_deref(), Some(LoginError::Callback.message()));
        assert!(crate::sync::lock(&host.logins).is_empty());
    }

    #[tokio::test]
    async fn a_login_keeps_the_current_state_until_the_outcome() {
        let url = oauth_metadata_url().await;
        let (_dir, host) = host_with(vec![oauth_server("remote", &url)]);
        let mut ready = entry(
            "remote",
            McpServerState::Ready,
            vec![spec("remote", "one"), spec("remote", "two")],
            Some("guidance"),
            None,
        );
        ready.config = oauth_server("remote", &url);
        install(&host, ready);

        let start = host.login_start("remote", true).await.unwrap();
        assert_eq!(start.state, McpServerState::Ready);
        assert_eq!(start.tool_count, 2);
        assert_eq!(
            host.status_view().expect("configured")[0].state,
            McpServerState::Ready,
            "the entry stays as it was until the login finishes"
        );

        let error = host
            .login_complete(
                "remote",
                &start.login_id,
                "http://127.0.0.1:1455/callback?code=abc&state=wrong",
            )
            .await
            .unwrap_err();
        assert_eq!(error, LoginError::Callback);

        let row = host.status_view().expect("configured")[0].clone();
        assert_eq!(
            row.state,
            McpServerState::Ready,
            "a login that never exchanged a code cannot invalidate a working token"
        );
        assert_eq!(row.tool_count, 2, "frozen specs are retained");
    }

    #[tokio::test]
    async fn a_failed_login_leaves_an_auth_required_server_auth_required() {
        let url = oauth_metadata_url().await;
        let (_dir, host) = host_with(vec![oauth_server("remote", &url)]);
        let mut auth_required = entry(
            "remote",
            McpServerState::AuthRequired,
            Vec::new(),
            None,
            None,
        );
        auth_required.config = oauth_server("remote", &url);
        install(&host, auth_required);

        let start = host.login_start("remote", true).await.unwrap();
        let error = host
            .login_complete(
                "remote",
                &start.login_id,
                "http://127.0.0.1:1455/callback?code=abc&state=wrong",
            )
            .await
            .unwrap_err();
        assert_eq!(error, LoginError::Callback);

        let row = host.status_view().expect("configured")[0].clone();
        assert_eq!(row.state, McpServerState::AuthRequired);
        assert_eq!(row.error.as_deref(), Some(LoginError::Callback.message()));
    }

    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::Duration;

    use crate::mcp::protocol::{CallFailure, DiscoveryFailure, InitOutcome};
    use crate::mcp::tool::RawTool;
    use rsia_extension::SeamFuture;

    /// A session whose calls answer from a fixed script.
    struct ScriptedSession {
        script: Mutex<VecDeque<Result<serde_json::Value, CallFailure>>>,
    }

    impl McpSession for ScriptedSession {
        fn initialize<'a>(
            &'a self,
            _deadline: std::time::Instant,
        ) -> SeamFuture<'a, Result<InitOutcome, DiscoveryFailure>> {
            Box::pin(async { Err(DiscoveryFailure::Transport) })
        }

        fn list_tools<'a>(
            &'a self,
            _deadline: std::time::Instant,
        ) -> SeamFuture<'a, Result<Vec<RawTool>, DiscoveryFailure>> {
            Box::pin(async { Err(DiscoveryFailure::Transport) })
        }

        fn call<'a>(
            &'a self,
            _raw_tool: &'a str,
            _arguments: serde_json::Value,
        ) -> SeamFuture<'a, Result<serde_json::Value, CallFailure>> {
            Box::pin(async move {
                self.script
                    .lock()
                    .expect("script lock")
                    .pop_front()
                    .unwrap_or(Err(CallFailure::Transport))
            })
        }

        fn shutdown<'a>(&'a self) -> SeamFuture<'a, ()> {
            Box::pin(async {})
        }

        fn is_lost(&self) -> bool {
            false
        }

        fn stderr_summary(&self) -> Option<String> {
            None
        }

        fn kill_now(&self) {}

        fn has_session(&self) -> bool {
            false
        }

        fn clear_session(&self) {}
    }

    /// A session whose calls never resolve.
    struct PendingSession;

    impl McpSession for PendingSession {
        fn initialize<'a>(
            &'a self,
            _deadline: std::time::Instant,
        ) -> SeamFuture<'a, Result<InitOutcome, DiscoveryFailure>> {
            Box::pin(async { Err(DiscoveryFailure::Transport) })
        }

        fn list_tools<'a>(
            &'a self,
            _deadline: std::time::Instant,
        ) -> SeamFuture<'a, Result<Vec<RawTool>, DiscoveryFailure>> {
            Box::pin(async { Err(DiscoveryFailure::Transport) })
        }

        fn call<'a>(
            &'a self,
            _raw_tool: &'a str,
            _arguments: serde_json::Value,
        ) -> SeamFuture<'a, Result<serde_json::Value, CallFailure>> {
            Box::pin(std::future::pending())
        }

        fn shutdown<'a>(&'a self) -> SeamFuture<'a, ()> {
            Box::pin(async {})
        }

        fn is_lost(&self) -> bool {
            false
        }

        fn stderr_summary(&self) -> Option<String> {
            None
        }

        fn kill_now(&self) {}

        fn has_session(&self) -> bool {
            false
        }

        fn clear_session(&self) {}
    }

    fn session(script: Vec<Result<serde_json::Value, CallFailure>>) -> Arc<dyn McpSession> {
        Arc::new(ScriptedSession {
            script: Mutex::new(script.into()),
        })
    }

    fn ready_entry(name: &str, client: Arc<dyn McpSession>) -> ServerEntry {
        let mut entry = entry(
            name,
            McpServerState::Ready,
            vec![spec(name, "one")],
            None,
            None,
        );
        entry.client = Some(client);
        entry
    }

    fn tool_call(id: &str) -> ToolCall {
        ToolCall::new(ToolCallId::new(), ToolId::new(id).unwrap(), json!({}))
    }

    async fn invoke_once(host: &McpHost) -> Result<ToolResult, ToolError> {
        let limits = rsia_extension::Limits::new(1_000, 0);
        let cancel = rsia_extension::CancelToken::new();
        host.invoke(tool_call("mcp.srv.one"), &ctx(&limits, &cancel))
            .await
    }

    #[tokio::test]
    async fn three_transport_failures_trip_the_breaker_and_schedule_the_first_retry() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(&host, ready_entry("srv", session(Vec::new())));
        install_route(&host, "mcp.srv.one", "srv", "one");

        for _ in 0..3 {
            assert!(matches!(invoke_once(&host).await, Err(ToolError::Degraded)));
        }

        let view = host.status_view().expect("configured");
        assert_eq!(view[0].state, McpServerState::Unavailable);
        let at = host
            .next_retry_at("srv")
            .expect("the first retry is scheduled");
        let remaining = at.as_millis() - super::now_timestamp().as_millis();
        assert!(
            (29_000..=30_000).contains(&remaining),
            "first backoff is 30s, got {remaining}"
        );
    }

    #[test]
    fn a_due_retry_is_claimed_at_most_once_while_it_runs() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        let now = super::now_timestamp();
        {
            let mut state = crate::sync::lock(&host.state);
            let entry = state.entries.get_mut("srv").expect("seeded server");
            entry.state = McpServerState::Unavailable;
            entry.next_retry_at = Some(Timestamp::from_millis(now.as_millis() - 1));
        }

        let due = host.claim_due_retries(now);
        assert_eq!(due.len(), 1, "the due server is claimed once");
        assert_eq!(due[0].name, "srv");
        assert!(
            host.claim_due_retries(now).is_empty(),
            "a claimed retry cannot start a second attempt while it runs"
        );
    }

    #[tokio::test]
    async fn a_response_between_failures_clears_the_counter() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(
            &host,
            ready_entry(
                "srv",
                session(vec![
                    Err(CallFailure::Transport),
                    Ok(json!({"content": [{"type": "text", "text": "ok"}]})),
                    Err(CallFailure::Transport),
                    Err(CallFailure::Transport),
                ]),
            ),
        );
        install_route(&host, "mcp.srv.one", "srv", "one");

        for _ in 0..4 {
            let _ = invoke_once(&host).await;
        }
        let state = crate::sync::lock(&host.state);
        let row = state.entries.get("srv").unwrap();
        assert_eq!(row.state, McpServerState::Ready);
        assert_eq!(row.consecutive_call_failures, 2);
    }

    #[test]
    fn retry_delay_doubles_from_thirty_seconds_to_five_minutes() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        let delays: Vec<i64> = (3..=8).map(|count| host.retry_delay_ms(count)).collect();
        assert_eq!(
            delays,
            vec![30_000, 60_000, 120_000, 240_000, 300_000, 300_000]
        );
    }

    #[tokio::test]
    async fn a_dropped_call_counts_as_a_timeout() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(&host, ready_entry("srv", Arc::new(PendingSession)));
        install_route(&host, "mcp.srv.one", "srv", "one");
        let limits = rsia_extension::Limits::new(1_000, 0);
        let cancel = rsia_extension::CancelToken::new();
        let outcome = tokio::time::timeout(
            Duration::from_millis(20),
            host.invoke(tool_call("mcp.srv.one"), &ctx(&limits, &cancel)),
        )
        .await;
        assert!(outcome.is_err(), "the gate-style timeout drops the future");
        let state = crate::sync::lock(&host.state);
        assert_eq!(state.entries["srv"].consecutive_call_failures, 1);
    }

    #[tokio::test]
    async fn a_cancelled_call_does_not_count() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(&host, ready_entry("srv", Arc::new(PendingSession)));
        install_route(&host, "mcp.srv.one", "srv", "one");
        let limits = rsia_extension::Limits::new(1_000, 0);
        let cancel = rsia_extension::CancelToken::new();
        cancel.cancel();
        let outcome = tokio::time::timeout(
            Duration::from_millis(20),
            host.invoke(tool_call("mcp.srv.one"), &ctx(&limits, &cancel)),
        )
        .await;
        assert!(outcome.is_err());
        let state = crate::sync::lock(&host.state);
        assert_eq!(state.entries["srv"].consecutive_call_failures, 0);
    }

    #[tokio::test]
    async fn rpc_busy_and_http_status_outcomes_do_not_trip() {
        let (_dir, host) = host_with(vec![server("srv", true)]);
        install(
            &host,
            ready_entry(
                "srv",
                session(vec![
                    Err(CallFailure::Transport),
                    Err(CallFailure::Rpc {
                        code: -1,
                        message: "boom".to_owned(),
                    }),
                    Err(CallFailure::Busy),
                    Err(CallFailure::Unauthorized { status: 401 }),
                    Err(CallFailure::HttpStatus { status: 500 }),
                ]),
            ),
        );
        install_route(&host, "mcp.srv.one", "srv", "one");
        for _ in 0..5 {
            let _ = invoke_once(&host).await;
        }
        let state = crate::sync::lock(&host.state);
        let row = state.entries.get("srv").unwrap();
        assert_eq!(row.state, McpServerState::Ready);
        assert_eq!(row.consecutive_call_failures, 0);
    }

    #[tokio::test]
    async fn a_failed_retry_doubles_the_next_delay_and_stays_unavailable() {
        let (dir, host) = host_with(vec![server("srv", true)]);
        host.set_retry_policy(Duration::from_millis(10), Duration::from_millis(40));
        // The `true` command fails discovery, so the initial pass leaves the
        // entry `Failed` and starts the retry loop. Flip it to `Unavailable`
        // to exercise one failed reconnect without a live server.
        host.clone().start().await;
        {
            let mut state = crate::sync::lock(&host.state);
            let entry = state.entries.get_mut("srv").expect("seeded");
            entry.state = McpServerState::Unavailable;
            entry.consecutive_call_failures = super::MCP_BREAKER_THRESHOLD;
            entry.next_retry_at = Some(super::now_timestamp());
        }
        host.retry_wake.notify_one();

        let log = dir.path().join("daemon.log");
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            let text = std::fs::read_to_string(&log).unwrap_or_default();
            if text.contains("mcp.retry_failed server=srv") {
                assert!(text.contains("delay_ms=20"), "second delay doubles: {text}");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "no retry failure was logged: {text}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        {
            let state = crate::sync::lock(&host.state);
            assert_eq!(state.entries["srv"].state, McpServerState::Unavailable);
        }
        host.shutdown().await;
    }
}
