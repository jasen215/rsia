//! The loopback proxy that decides one egress target at a time (spec 139.1).
//!
//! The proxy is the only network peer a `proxy` egress sandbox may reach. It
//! parses exactly one request line, decides the target with the shared
//! [`ProxyMatcher`], resolves a host name once, and dials only the address the
//! decision named. It never follows a redirect and never speaks TLS on the
//! sandbox's behalf: `CONNECT` is tunnelled, plain HTTP is rewritten to origin
//! form.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use rsia_core::sandbox::proxy::{
    NetworkTarget, ProxyDecision, ProxyDenial, ProxyDenialReason, ProxyEntry, ProxyMatcher,
    SessionProxy, format_authority, is_askable_private_target,
};
use rsia_core::sandbox::{Clock, NetworkOnDenied, NetworkPolicy, SystemClock};
use rsia_extension::ProxyEndpoint;
use rsia_protocol::{CronJobId, SessionId, Timestamp};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixListener;
use tokio::net::{TcpListener, TcpStream, lookup_host};
use tokio::sync::{Notify, watch};
use tokio::task::JoinHandle;

use crate::permissions::PermissionService;
use crate::sync::lock;

use super::approval::{NetworkApproval, NetworkApprover};
use super::upstream::{
    self, ProxyEnv, SystemProxyEnv, TargetScheme, UpstreamChoice, UpstreamProxy,
};

/// The request line may not exceed this many bytes.
const MAX_REQUEST_LINE: usize = 8 * 1024;
/// The header block may not exceed this many bytes.
const MAX_HEADERS: usize = 64 * 1024;
/// How many denials one session keeps for the executor to read.
const DENIAL_RING: usize = 256;
/// A forward read buffer; one connection never buffers more than this.
const READ_CHUNK: usize = 8 * 1024;
/// How many distinct targets one session may have waiting for an approval.
pub const MAX_PENDING_NETWORK_APPROVALS: usize = 8;
/// The longest socket path this proxy binds. `sockaddr_un` allows 104 bytes on
/// macOS and 108 on Linux; the smaller bound keeps one value honest on both.
#[cfg(unix)]
const MAX_SOCKET_PATH: usize = 100;
/// The socket file name inside the session's own directory.
const SOCKET_FILE: &str = "proxy.sock";
/// The whole upstream `CONNECT` handshake may not take longer than this.
const UPSTREAM_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// What one pending host resolved to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HostOutcome {
    Allowed,
    Denied,
}

/// Whether the caller created the pending entry or joined an existing one.
enum Begin {
    Leader(watch::Receiver<Option<HostOutcome>>),
    Join(watch::Receiver<Option<HostOutcome>>),
    Full,
}

#[derive(Default)]
struct HostState {
    denied: HashMap<NetworkTarget, ProxyDenialReason>,
    pending: HashMap<NetworkTarget, watch::Sender<Option<HostOutcome>>>,
}

/// The session grant ledger one session proxy reads and writes (spec 342 C3).
///
/// The handle lives as long as the proxy, never for one turn: a proxy serves
/// background processes that outlive their turn, and an approval that leaked a
/// turn's lifetime would turn those connections from allowed into 403. A cron
/// proxy has no session and no approval root, so it carries no handle and
/// never allows a target by grant.
#[derive(Clone)]
pub struct NetworkGrantLedger {
    service: Arc<PermissionService>,
    root: SessionId,
}

impl NetworkGrantLedger {
    /// Bind the network session grants of `root` to `service`.
    #[must_use]
    pub fn new(service: Arc<PermissionService>, root: SessionId) -> Self {
        Self { service, root }
    }

    fn is_allowed(&self, target: &NetworkTarget) -> bool {
        self.service.has_network_session_grant(self.root, target)
    }

    fn remember(&self, target: &NetworkTarget) {
        self.service.add_network_session_grant(self.root, target);
    }
}

/// The per-session decision state every connection shares.
///
/// Every table is keyed by `(host, port)` (spec 309.3 §3.2): a target in
/// `denied` is refused without asking, and concurrent requests for one target
/// share one ask. Both die with the proxy, which is the denial's whole
/// lifecycle (spec 45.5 §3.3). An approved target is not kept here at all:
/// the session grant lives in the ledger the gate holds (spec 342 C3).
struct EgressGate {
    matcher: ProxyMatcher,
    on_denied: NetworkOnDenied,
    state: Mutex<HostState>,
    approver: RwLock<Option<Arc<dyn NetworkApprover>>>,
    env: Arc<dyn ProxyEnv>,
    ledger: Option<NetworkGrantLedger>,
}

impl fmt::Debug for EgressGate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EgressGate")
            .field("on_denied", &self.on_denied)
            .field("has_approver", &self.has_approver())
            .finish_non_exhaustive()
    }
}

impl EgressGate {
    fn new(
        matcher: ProxyMatcher,
        on_denied: NetworkOnDenied,
        env: Arc<dyn ProxyEnv>,
        ledger: Option<NetworkGrantLedger>,
    ) -> Self {
        Self {
            matcher,
            on_denied,
            state: Mutex::new(HostState::default()),
            approver: RwLock::new(None),
            env,
            ledger,
        }
    }

    fn env(&self) -> &dyn ProxyEnv {
        self.env.as_ref()
    }

    fn denial(&self, target: &NetworkTarget) -> Option<ProxyDenialReason> {
        lock(&self.state).denied.get(target).copied()
    }

    fn is_allowed(&self, target: &NetworkTarget) -> bool {
        self.ledger
            .as_ref()
            .is_some_and(|ledger| ledger.is_allowed(target))
    }

    fn set_approver(&self, approver: Arc<dyn NetworkApprover>) {
        *self
            .approver
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(approver);
    }

    fn clear_approver(&self, approver: &Arc<dyn NetworkApprover>) {
        let mut current = self
            .approver
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if current
            .as_ref()
            .is_some_and(|held| Arc::ptr_eq(held, approver))
        {
            *current = None;
        }
    }

    fn has_approver(&self) -> bool {
        self.approver
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .is_some()
    }

    fn approver(&self) -> Option<Arc<dyn NetworkApprover>> {
        self.approver
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn begin(&self, target: &NetworkTarget) -> Begin {
        let mut state = lock(&self.state);
        if let Some(sender) = state.pending.get(target) {
            return Begin::Join(sender.subscribe());
        }
        if state.pending.len() >= MAX_PENDING_NETWORK_APPROVALS {
            return Begin::Full;
        }
        let (sender, receiver) = watch::channel(None);
        state.pending.insert(target.clone(), sender);
        Begin::Leader(receiver)
    }

    fn finish(&self, target: &NetworkTarget, decision: NetworkApproval, reason: ProxyDenialReason) {
        let outcome = match decision {
            NetworkApproval::Once | NetworkApproval::Session => HostOutcome::Allowed,
            NetworkApproval::Denied | NetworkApproval::Unavailable => HostOutcome::Denied,
        };
        let mut state = lock(&self.state);
        match decision {
            NetworkApproval::Session => {
                if let Some(ledger) = self.ledger.as_ref() {
                    ledger.remember(target);
                }
            }
            NetworkApproval::Denied => {
                state.denied.insert(target.clone(), reason);
            }
            NetworkApproval::Once | NetworkApproval::Unavailable => {}
        }
        if let Some(sender) = state.pending.remove(target) {
            let _ = sender.send(Some(outcome));
        }
    }

    async fn ask(&self, target: &NetworkTarget, reason: ProxyDenialReason) -> HostOutcome {
        let (leader, mut receiver) = match self.begin(target) {
            Begin::Full => return HostOutcome::Denied,
            Begin::Leader(receiver) => (true, receiver),
            Begin::Join(receiver) => (false, receiver),
        };
        if leader {
            let decision = match self.approver() {
                Some(approver) => approver.approve(target).await,
                None => NetworkApproval::Unavailable,
            };
            self.finish(target, decision, reason);
        }
        loop {
            if let Some(outcome) = *receiver.borrow_and_update() {
                return outcome;
            }
            if receiver.changed().await.is_err() {
                return HostOutcome::Denied;
            }
        }
    }
}

/// Whether a denied decision should be put to an approver (spec 45.6 §3.1).
///
/// A public allowlist miss asks as before; a private denial asks only when the
/// target is loopback, RFC1918, or the exact name `localhost` resolving into
/// that set. Deny-list hits never ask, and a granted target is not asked again.
fn should_ask(
    decision: ProxyDecision,
    host: &str,
    addrs: &[IpAddr],
    on_denied: NetworkOnDenied,
    granted: bool,
) -> Option<ProxyDenialReason> {
    if granted || on_denied != NetworkOnDenied::Ask {
        return None;
    }
    match decision {
        ProxyDecision::Denied(ProxyDenialReason::Allowlist) => Some(ProxyDenialReason::Allowlist),
        ProxyDecision::Denied(ProxyDenialReason::PrivateTarget)
            if is_askable_private_target(host, addrs) =>
        {
            Some(ProxyDenialReason::PrivateTarget)
        }
        _ => None,
    }
}

/// The proxy could not bind, resolve its policy, or start its loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyStartError {
    /// A readable reason for the audit and the status view.
    pub detail: String,
}

impl fmt::Display for ProxyStartError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.detail)
    }
}

impl std::error::Error for ProxyStartError {}

/// One session-scoped proxy: its endpoint, its task, and its denials.
#[derive(Debug)]
pub struct ProxyServer {
    endpoint: ProxyEndpoint,
    shutdown: Arc<Notify>,
    listening: Arc<AtomicBool>,
    denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
    gate: Arc<EgressGate>,
    task: Mutex<Option<JoinHandle<()>>>,
    socket_path: Option<PathBuf>,
    socket_task: Mutex<Option<JoinHandle<()>>>,
}

impl ProxyServer {
    /// Bind loopback, build the matcher, and spawn the accept loop.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyStartError`] when the policy has an unparsable entry or
    /// the loopback socket cannot be bound. Both mean the proxy cannot serve,
    /// and the caller must fail the tool call closed.
    pub fn start(policy: &NetworkPolicy) -> Result<Self, ProxyStartError> {
        Self::start_with_socket(policy, None, None)
    }

    /// Bind loopback, and optionally a unix socket, then spawn both accept
    /// loops.
    ///
    /// The unix socket is the transport a bridged bubblewrap execution reaches
    /// from its own network namespace (spec 139.2 §3.2). It carries the same
    /// policy and the same denial ring as the TCP listener, so a sandbox gains
    /// no capability by arriving over it.
    ///
    /// # Errors
    ///
    /// Returns [`ProxyStartError`] when the policy has an unparsable entry or
    /// the loopback socket cannot be bound. A unix socket that cannot be bound
    /// is not an error: the TCP proxy still serves Seatbelt, so the failure is
    /// recorded as an absent socket and the caller skips the bridge.
    pub fn start_with_socket(
        policy: &NetworkPolicy,
        socket_path: Option<&Path>,
        ledger: Option<NetworkGrantLedger>,
    ) -> Result<Self, ProxyStartError> {
        Self::start_with_ledger(policy, socket_path, Arc::new(SystemProxyEnv), ledger)
    }

    /// Bind loopback (and optionally a unix socket) with an injected
    /// environment.
    ///
    /// The environment is consulted at dial time for every connection, never
    /// snapshotted at startup, to decide whether the target is dialed directly
    /// or through an upstream proxy (spec 139.3).
    ///
    /// # Errors
    ///
    /// Same as [`Self::start_with_socket`].
    pub fn start_with_env(
        policy: &NetworkPolicy,
        socket_path: Option<&Path>,
        env: Arc<dyn ProxyEnv>,
    ) -> Result<Self, ProxyStartError> {
        Self::start_with_ledger(policy, socket_path, env, None)
    }

    /// Bind loopback (and optionally a unix socket) with an injected
    /// environment and the session grant ledger the proxy reads and writes.
    ///
    /// A proxy started without a ledger never remembers an `s` answer and never
    /// allows a target by grant (spec 342 C3): that is the cron proxy, which
    /// has no approval root, and the standalone proxy a test drives.
    ///
    /// # Errors
    ///
    /// Same as [`Self::start_with_socket`].
    pub fn start_with_ledger(
        policy: &NetworkPolicy,
        socket_path: Option<&Path>,
        env: Arc<dyn ProxyEnv>,
        ledger: Option<NetworkGrantLedger>,
    ) -> Result<Self, ProxyStartError> {
        let matcher = ProxyMatcher::new(policy).map_err(|detail| ProxyStartError { detail })?;
        let listener =
            std::net::TcpListener::bind(("127.0.0.1", 0)).map_err(|error| ProxyStartError {
                detail: format!("proxy bind failed: {error}"),
            })?;
        listener
            .set_nonblocking(true)
            .map_err(|error| ProxyStartError {
                detail: format!("proxy socket setup failed: {error}"),
            })?;
        let addr = listener.local_addr().map_err(|error| ProxyStartError {
            detail: format!("proxy address unavailable: {error}"),
        })?;
        let listener = TcpListener::from_std(listener).map_err(|error| ProxyStartError {
            detail: format!("proxy listener setup failed: {error}"),
        })?;
        let endpoint = ProxyEndpoint::new(addr.ip(), addr.port());
        let shutdown = Arc::new(Notify::new());
        let listening = Arc::new(AtomicBool::new(true));
        let denials = Arc::new(Mutex::new(VecDeque::new()));
        let gate = Arc::new(EgressGate::new(matcher, policy.on_denied, env, ledger));
        let task = tokio::spawn(accept_loop(
            listener,
            Arc::clone(&gate),
            Arc::clone(&shutdown),
            Arc::clone(&listening),
            Arc::clone(&denials),
        ));
        let (socket_path, socket_task) = match socket_path.and_then(|path| {
            bind_unix(
                path,
                Arc::clone(&gate),
                Arc::clone(&shutdown),
                Arc::clone(&denials),
            )
        }) {
            Some((path, task)) => (Some(path), Some(task)),
            None => (None, None),
        };
        let server = Self {
            endpoint,
            shutdown,
            listening,
            denials,
            gate,
            task: Mutex::new(Some(task)),
            socket_path,
            socket_task: Mutex::new(socket_task),
        };
        if let Some(warning) = upstream::unsupported_warning(server.gate.env()) {
            tracing::warn!("{warning}");
        }
        Ok(server)
    }

    /// The endpoint the sandbox profile and the environment must name.
    #[must_use]
    pub fn endpoint(&self) -> ProxyEndpoint {
        self.endpoint
    }

    /// The unix socket the bridge supervisor connects to, when one was bound.
    ///
    /// Absent means this host cannot offer a bridged bubblewrap execution: the
    /// path was too long, or binding it failed.
    #[must_use]
    pub fn socket_path(&self) -> Option<&Path> {
        self.socket_path.as_deref()
    }

    /// Whether the accept loop is still running.
    #[must_use]
    pub fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }

    /// Every denial recorded at or after `since`.
    #[must_use]
    pub fn denials_since(&self, since: Timestamp) -> Vec<ProxyDenial> {
        lock(&self.denials)
            .iter()
            .filter(|denial| denial.at >= since)
            .cloned()
            .collect()
    }

    /// Install the approver a later allowlist miss asks (spec 45.5 §4).
    pub fn install_approver(&self, approver: Arc<dyn NetworkApprover>) {
        self.gate.set_approver(approver);
    }

    /// Clear `approver` if it is still the installed one.
    pub fn clear_approver(&self, approver: &Arc<dyn NetworkApprover>) {
        self.gate.clear_approver(approver);
    }

    /// Whether any approver is installed.
    #[must_use]
    pub fn has_approver(&self) -> bool {
        self.gate.has_approver()
    }

    /// Stop accepting connections. Safe to call more than once.
    pub fn shutdown(&self) {
        self.listening.store(false, Ordering::Release);
        self.shutdown.notify_waiters();
        if let Some(task) = lock(&self.task).take() {
            task.abort();
        }
        if let Some(task) = lock(&self.socket_task).take() {
            task.abort();
        }
        if let Some(path) = &self.socket_path {
            // The file outlives the listener otherwise, and the next session
            // would have to clean up a path it never bound.
            let _ = std::fs::remove_file(path);
            if let Some(dir) = path.parent() {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
}

impl Drop for ProxyServer {
    fn drop(&mut self) {
        self.shutdown();
    }
}

impl SessionProxy for ProxyServer {
    fn endpoint(&self) -> ProxyEndpoint {
        self.endpoint
    }

    fn is_listening(&self) -> bool {
        self.is_listening()
    }

    fn denials_since(&self, since: Timestamp) -> Vec<ProxyDenial> {
        self.denials_since(since)
    }

    fn bridge_socket(&self) -> Option<PathBuf> {
        self.socket_path.as_ref().map(PathBuf::from)
    }
}

async fn accept_loop(
    listener: TcpListener,
    gate: Arc<EgressGate>,
    shutdown: Arc<Notify>,
    listening: Arc<AtomicBool>,
    denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
) {
    loop {
        tokio::select! {
            () = shutdown.notified() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    tokio::spawn(handle_connection(
                        stream,
                        Arc::clone(&gate),
                        Arc::clone(&denials),
                    ));
                }
                Err(_) => continue,
            },
        }
    }
    listening.store(false, Ordering::Release);
}

/// Bind `path` and spawn its accept loop, or report why it could not.
///
/// A failure here is not fatal: Seatbelt reaches the proxy over TCP, so a host
/// that cannot bind a unix socket simply has no bridged bubblewrap execution.
#[cfg(unix)]
fn bind_unix(
    path: &Path,
    gate: Arc<EgressGate>,
    shutdown: Arc<Notify>,
    denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
) -> Option<(PathBuf, JoinHandle<()>)> {
    if path.as_os_str().len() > MAX_SOCKET_PATH {
        tracing::warn!(
            path = %path.display(),
            "the proxy socket path is longer than the transport allows; skipping it"
        );
        return None;
    }
    if let Some(dir) = path.parent()
        && let Err(error) = create_private_dir(dir)
    {
        tracing::warn!(
            dir = %dir.display(),
            %error,
            "the proxy socket directory could not be created; skipping the unix listener"
        );
        return None;
    }
    // A socket file left by a crashed predecessor would make `bind` fail with
    // `EADDRINUSE`.
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            tracing::warn!(
                path = %path.display(),
                %error,
                "a stale proxy socket could not be removed; skipping the unix listener"
            );
            return None;
        }
    }
    let bound = std::os::unix::net::UnixListener::bind(path)
        .and_then(|listener| listener.set_nonblocking(true).map(|()| listener));
    let listener = match bound.and_then(UnixListener::from_std) {
        Ok(listener) => listener,
        Err(error) => {
            // A bind that failed after creating the file, or a listener that
            // could not enter the runtime, leaves a path nothing will serve.
            let _ = std::fs::remove_file(path);
            tracing::warn!(
                path = %path.display(),
                %error,
                "the proxy socket could not be bound; skipping the unix listener"
            );
            return None;
        }
    };
    let task = tokio::spawn(unix_accept_loop(listener, gate, shutdown, denials));
    Some((path.to_path_buf(), task))
}

/// A platform without Unix sockets has no bridged execution to offer.
#[cfg(not(unix))]
fn bind_unix(
    _path: &Path,
    _gate: Arc<EgressGate>,
    _shutdown: Arc<Notify>,
    _denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
) -> Option<(PathBuf, JoinHandle<()>)> {
    None
}

/// Create `dir` with owner-only permissions.
///
/// The socket is the sandbox's egress path, so another host user must not be
/// able to reach or replace it.
#[cfg(unix)]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;

    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder.create(dir)
}

/// A platform without Unix permissions still creates the directory.
#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> io::Result<()> {
    std::fs::create_dir_all(dir)
}

/// The socket path a session's proxy binds under `root`.
///
/// On unix the session's own directory is created first with owner-only
/// permissions, so two sessions never share a socket and no other host user can
/// reach one.
///
/// # Errors
///
/// Returns the underlying I/O error when the directory cannot be created.
pub(crate) fn session_socket_path(root: &Path, session: SessionId) -> io::Result<PathBuf> {
    let dir = root.join(session.to_string());
    create_private_dir(&dir)?;
    Ok(dir.join(SOCKET_FILE))
}

/// The socket path a cron job's proxy binds under `root`.
///
/// # Errors
///
/// Returns the underlying I/O error when the directory cannot be created.
pub(crate) fn cron_socket_path(root: &Path, job: CronJobId) -> io::Result<PathBuf> {
    let dir = root.join(format!("cron-{job}"));
    create_private_dir(&dir)?;
    Ok(dir.join(SOCKET_FILE))
}

#[cfg(unix)]
async fn unix_accept_loop(
    listener: UnixListener,
    gate: Arc<EgressGate>,
    shutdown: Arc<Notify>,
    denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
) {
    loop {
        tokio::select! {
            () = shutdown.notified() => break,
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    tokio::spawn(handle_connection(
                        stream,
                        Arc::clone(&gate),
                        Arc::clone(&denials),
                    ));
                }
                Err(_) => continue,
            },
        }
    }
}

async fn handle_connection<S>(
    stream: S,
    gate: Arc<EgressGate>,
    denials: Arc<Mutex<VecDeque<ProxyDenial>>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let _ = serve(stream, &gate, &denials).await;
}

async fn serve<S>(
    stream: S,
    gate: &EgressGate,
    denials: &Mutex<VecDeque<ProxyDenial>>,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut client = Conn::new(stream);
    let line = match client.read_line(MAX_REQUEST_LINE).await {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(_) => return bad_request(client.stream_mut()).await,
    };
    let Ok(line) = String::from_utf8(line) else {
        return bad_request(client.stream_mut()).await;
    };
    let line = line.trim_end_matches(['\r', '\n']);
    let request = match parse_request_line(line) {
        Ok(request) => request,
        Err(()) => return bad_request(client.stream_mut()).await,
    };
    let (authority, forward) = match request {
        Request::Connect(authority) => (authority, Forward::Tunnel),
        Request::Http {
            method,
            authority,
            path,
            version,
        } => (
            authority,
            Forward::Rewrite {
                method,
                path,
                version,
            },
        ),
    };
    let port = authority.port.unwrap_or(80);
    let host = authority.host.as_str();
    // One target per connection: every gate table, the approver seam, the
    // denial record, and the audit lines key on `(host, port)` (spec 309.3
    // §3.2). The matcher keeps deciding on the host alone (D1).
    let authority_target = NetworkTarget {
        host: host.to_owned(),
        port,
    };

    if let Some(reason) = gate.denial(&authority_target) {
        return deny(client.stream_mut(), denials, &authority_target, reason).await;
    }
    let approved = gate.is_allowed(&authority_target);

    if !approved {
        match gate.matcher.decide_host_pattern(host) {
            Some(ProxyDenialReason::Denylist) => {
                return deny(
                    client.stream_mut(),
                    denials,
                    &authority_target,
                    ProxyDenialReason::Denylist,
                )
                .await;
            }
            Some(ProxyDenialReason::Allowlist) if gate.on_denied == NetworkOnDenied::Deny => {
                // A deny-mode proxy keeps 139.1's no-resolve refusal for a name
                // outside the allowlist.
                return deny_allowlist(&mut client, denials, &authority_target).await;
            }
            _ => {}
        }
    }

    let addrs = lookup_addrs(host, port).await;
    let mut decision = if approved {
        gate.matcher.decide_granted(host, &addrs)
    } else {
        gate.matcher.decide_resolved(host, &addrs)
    };
    if let Some(reason) = should_ask(decision, host, &addrs, gate.on_denied, approved) {
        if gate.ask(&authority_target, reason).await == HostOutcome::Denied {
            return deny(client.stream_mut(), denials, &authority_target, reason).await;
        }
        decision = gate.matcher.decide_granted(host, &addrs);
    }
    let target = match decision {
        ProxyDecision::Allowed(ip) => ip,
        ProxyDecision::Denied(reason) => {
            return deny(client.stream_mut(), denials, &authority_target, reason).await;
        }
    };

    let (mut upstream, upstream_leftover) =
        match dial(gate.env(), forward.scheme(), host, port, target, &addrs).await {
            Ok(upstream) => upstream,
            Err(_) => {
                write_response(
                    client.stream_mut(),
                    "502 Bad Gateway",
                    "upstream-unreachable",
                )
                .await?;
                return client.stream_mut().shutdown().await;
            }
        };

    match forward {
        Forward::Tunnel => {
            // The header block that follows the CONNECT request line belongs to
            // the proxy, not to the upstream: forwarding it would corrupt the
            // client's first TLS record. Consume it up to the blank line and
            // keep only what the client pipelined after it.
            let _ = client.read_header_block().await?;
            client
                .stream_mut()
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await?;
        }
        Forward::Rewrite {
            method,
            path,
            version,
        } => {
            let headers = client.read_header_block().await?;
            let rewritten = format!("{method} {path} {version}\r\n");
            upstream.write_all(rewritten.as_bytes()).await?;
            upstream.write_all(&headers).await?;
        }
    }

    if !upstream_leftover.is_empty() {
        client.stream_mut().write_all(&upstream_leftover).await?;
    }

    let (mut client_stream, leftover) = client.into_parts();
    if !leftover.is_empty() {
        upstream.write_all(&leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream).await;
    Ok(())
}

/// Resolve once: the decision and the dial share this address set.
async fn lookup_addrs(host: &str, port: u16) -> Vec<IpAddr> {
    if host.parse::<IpAddr>().is_ok() {
        return Vec::new();
    }
    lookup_host((host, port))
        .await
        .map(|addrs| addrs.map(|addr| addr.ip()).collect())
        .unwrap_or_default()
}

/// Dial `target`:`port`, directly or through the environment's upstream.
///
/// Callers pass only targets the gate already approved, so the gate decides
/// whether this runs at all. `target` is the address dialed when the decision
/// is direct; `addrs` is the same resolution, used only for `NO_PROXY` IP
/// matching. An unusable proxy is an error rather than a silent direct dial.
async fn dial(
    env: &dyn ProxyEnv,
    scheme: TargetScheme,
    host: &str,
    port: u16,
    target: IpAddr,
    addrs: &[IpAddr],
) -> io::Result<(TcpStream, Vec<u8>)> {
    match upstream::resolve(env, scheme, host, port, addrs) {
        UpstreamChoice::None => TcpStream::connect(SocketAddr::new(target, port))
            .await
            .map(|stream| (stream, Vec::new())),
        UpstreamChoice::Proxy(proxy) => connect_upstream(&proxy, host, port).await,
        UpstreamChoice::Unusable => Err(io::Error::other("upstream proxy unusable")),
    }
}

/// Open a tunnel to `host`:`port` through `upstream`.
async fn connect_upstream(
    upstream: &UpstreamProxy,
    host: &str,
    port: u16,
) -> io::Result<(TcpStream, Vec<u8>)> {
    connect_upstream_with_timeout(upstream, host, port, UPSTREAM_HANDSHAKE_TIMEOUT).await
}

/// [`connect_upstream`], bounded by `limit` for the whole handshake.
async fn connect_upstream_with_timeout(
    upstream: &UpstreamProxy,
    host: &str,
    port: u16,
    limit: std::time::Duration,
) -> io::Result<(TcpStream, Vec<u8>)> {
    let authority = format_authority(host, port);
    match tokio::time::timeout(limit, handshake(upstream, &authority)).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "upstream proxy handshake timed out",
        )),
    }
}

/// Perform the `CONNECT` exchange and return the tunnel with any bytes the
/// upstream sent after its reply.
///
/// Handshake transport errors propagate; the caller turns every failure into
/// one fixed 502 body, so the upstream address and its credentials never leave
/// the daemon.
async fn handshake(upstream: &UpstreamProxy, authority: &str) -> io::Result<(TcpStream, Vec<u8>)> {
    let stream = TcpStream::connect((upstream.host(), upstream.port())).await?;
    let mut conn = Conn::new(stream);
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(authorization) = upstream.authorization() {
        request.push_str(&format!("Proxy-Authorization: {authorization}\r\n"));
    }
    request.push_str("\r\n");
    conn.stream_mut().write_all(request.as_bytes()).await?;

    let line = conn.read_line(MAX_REQUEST_LINE).await?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "upstream proxy closed before replying",
        )
    })?;
    let status = http_status(&line).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "upstream proxy sent an unreadable reply",
        )
    })?;
    if !(200..300).contains(&status) {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "upstream proxy refused the connection",
        ));
    }
    let _ = conn.read_header_block().await?;
    Ok(conn.into_parts())
}

/// The status code of an `HTTP/1.x` status line, or `None` for anything else.
fn http_status(line: &[u8]) -> Option<u16> {
    let line = line.strip_suffix(b"\r\n").unwrap_or(line);
    let rest = line.strip_prefix(b"HTTP/1.")?;
    let (minor, rest) = rest.split_first()?;
    if !minor.is_ascii_digit() {
        return None;
    }
    let rest = rest.strip_prefix(b" ")?;
    let digits = rest.get(..3)?;
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    match rest.get(3) {
        None | Some(b' ') => {}
        _ => return None,
    }
    let code = digits
        .iter()
        .fold(0u16, |code, digit| code * 10 + u16::from(digit - b'0'));
    Some(code)
}

enum Forward {
    Tunnel,
    Rewrite {
        method: String,
        path: String,
        version: String,
    },
}

impl Forward {
    /// The scheme the client used, which selects the proxy variable family.
    fn scheme(&self) -> TargetScheme {
        match self {
            Self::Tunnel => TargetScheme::Https,
            Self::Rewrite { .. } => TargetScheme::Http,
        }
    }
}

async fn bad_request<S>(stream: &mut S) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    write_response(stream, "400 Bad Request", "bad-request").await?;
    stream.shutdown().await
}

async fn deny<S>(
    stream: &mut S,
    denials: &Mutex<VecDeque<ProxyDenial>>,
    target: &NetworkTarget,
    reason: ProxyDenialReason,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    {
        let mut ring = lock(denials);
        ring.push_back(ProxyDenial {
            at: SystemClock.now(),
            host: target.host.clone(),
            port: target.port,
            reason: reason.code(),
        });
        while ring.len() > DENIAL_RING {
            ring.pop_front();
        }
    }
    write_response(stream, "403 Forbidden", reason.code()).await?;
    stream.shutdown().await
}

async fn deny_allowlist<S>(
    client: &mut Conn<S>,
    denials: &Mutex<VecDeque<ProxyDenial>>,
    target: &NetworkTarget,
) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    deny(
        client.stream_mut(),
        denials,
        target,
        ProxyDenialReason::Allowlist,
    )
    .await
}

async fn write_response<S>(stream: &mut S, status: &str, body: &str) -> io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let response = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(response.as_bytes()).await
}

/// A request line parsed into exactly the shapes the proxy forwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Request {
    /// `CONNECT host:port HTTP/1.1`.
    Connect(Authority),
    /// `METHOD http://host[:port]/path HTTP/1.1`.
    Http {
        method: String,
        authority: Authority,
        path: String,
        version: String,
    },
}

/// A host and optional port taken from a request target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Authority {
    pub(crate) host: String,
    pub(crate) port: Option<u16>,
}

/// Parse one request line, rejecting every target shape the proxy must not
/// resolve (spec 139.1 Global Constraints 1).
pub(crate) fn parse_request_line(line: &str) -> Result<Request, ()> {
    if line.is_empty() || line.len() > MAX_REQUEST_LINE {
        return Err(());
    }
    if line.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(());
    }
    let mut parts = line.split(' ');
    let method = parts.next().ok_or(())?;
    let target = parts.next().ok_or(())?;
    let version = parts.next().ok_or(())?;
    if parts.next().is_some() {
        return Err(());
    }
    if method.is_empty()
        || !method
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte == b'-')
    {
        return Err(());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(());
    }
    if target
        .bytes()
        .any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err(());
    }
    if method == "CONNECT" {
        return Ok(Request::Connect(parse_authority(target, true)?));
    }
    let rest = target.strip_prefix("http://").ok_or(())?;
    let (authority_raw, path) = match rest.find('/') {
        Some(index) => (&rest[..index], &rest[index..]),
        None => (rest, "/"),
    };
    let authority = parse_authority(authority_raw, false)?;
    Ok(Request::Http {
        method: method.to_owned(),
        authority,
        path: path.to_owned(),
        version: version.to_owned(),
    })
}

/// Parse `host`, `host:port`, or `[v6]:port`.
pub(crate) fn parse_authority(raw: &str, require_port: bool) -> Result<Authority, ()> {
    if raw.is_empty() || raw.len() > 300 {
        return Err(());
    }
    if raw
        .bytes()
        .any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ' || byte == b'@')
    {
        return Err(());
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let end = rest.find(']').ok_or(())?;
        let host = &rest[..end];
        let tail = &rest[end + 1..];
        let port = if tail.is_empty() {
            None
        } else {
            Some(tail.strip_prefix(':').ok_or(())?)
        };
        (host, port)
    } else if let Some((host, port)) = raw.rsplit_once(':') {
        (host, Some(port))
    } else {
        (raw, None)
    };
    let host = host.to_ascii_lowercase();
    if host.contains('*') {
        return Err(());
    }
    if ProxyEntry::parse(&host).is_err() {
        return Err(());
    }
    let port = match port {
        Some(raw) => {
            if raw.is_empty() || !raw.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(());
            }
            let port = raw.parse::<u16>().map_err(|_| ())?;
            if port == 0 {
                return Err(());
            }
            Some(port)
        }
        None => None,
    };
    if require_port && port.is_none() {
        return Err(());
    }
    Ok(Authority { host, port })
}

/// A buffered connection that can hand its unread bytes to the upstream.
struct Conn<S> {
    stream: S,
    buffer: Vec<u8>,
    cursor: usize,
}

impl<S> Conn<S>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    fn new(stream: S) -> Self {
        Self {
            stream,
            buffer: Vec::new(),
            cursor: 0,
        }
    }

    fn stream_mut(&mut self) -> &mut S {
        &mut self.stream
    }

    fn into_parts(self) -> (S, Vec<u8>) {
        let leftover = self.buffer[self.cursor..].to_vec();
        (self.stream, leftover)
    }

    async fn fill(&mut self) -> io::Result<bool> {
        if self.cursor < self.buffer.len() {
            return Ok(true);
        }
        self.buffer.clear();
        self.cursor = 0;
        let mut chunk = [0u8; READ_CHUNK];
        let read = self.stream.read(&mut chunk).await?;
        self.buffer.extend_from_slice(&chunk[..read]);
        Ok(read > 0)
    }

    /// Read one CRLF-terminated line, refusing to grow past `remaining`.
    async fn read_line(&mut self, remaining: usize) -> io::Result<Option<Vec<u8>>> {
        let mut line = Vec::new();
        loop {
            if !self.fill().await? {
                return if line.is_empty() {
                    Ok(None)
                } else {
                    Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "line ended before its terminator",
                    ))
                };
            }
            let available = &self.buffer[self.cursor..];
            if let Some(index) = available.iter().position(|byte| *byte == b'\n') {
                line.extend_from_slice(&available[..=index]);
                self.cursor += index + 1;
                if line.len() > remaining {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "request line too long",
                    ));
                }
                return Ok(Some(line));
            }
            line.extend_from_slice(available);
            self.cursor = self.buffer.len();
            if line.len() > remaining {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "request line too long",
                ));
            }
        }
    }

    async fn read_header_block(&mut self) -> io::Result<Vec<u8>> {
        let mut headers = Vec::new();
        loop {
            let remaining = MAX_HEADERS.saturating_sub(headers.len());
            let line = self.read_line(remaining).await?;
            let Some(line) = line else {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "header block ended early",
                ));
            };
            let blank = line == b"\r\n" || line == b"\n";
            headers.extend_from_slice(&line);
            if blank {
                return Ok(headers);
            }
            if headers.len() >= MAX_HEADERS {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "header block too large",
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use rsia_core::sandbox::NetworkOnDenied;
    use rsia_core::sandbox::proxy::{ProxyDecision, ProxyDenialReason};

    use crate::sandbox_proxy::upstream::UpstreamProxy;

    use super::{
        Request, connect_upstream_with_timeout, http_status, parse_request_line, should_ask,
    };

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn only_public_misses_and_askable_private_targets_are_put_to_an_approver() {
        let none: &[IpAddr] = &[];
        let public = [ip("93.184.216.34")];
        let rfc1918 = [ip("192.168.1.5")];
        let loopback = [ip("127.0.0.1")];

        let denied = |reason| ProxyDecision::Denied(reason);
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::Allowlist),
                "api.github.com",
                &public,
                NetworkOnDenied::Ask,
                false
            ),
            Some(ProxyDenialReason::Allowlist)
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "127.0.0.1",
                none,
                NetworkOnDenied::Ask,
                false
            ),
            Some(ProxyDenialReason::PrivateTarget)
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "localhost",
                &loopback,
                NetworkOnDenied::Ask,
                false
            ),
            Some(ProxyDenialReason::PrivateTarget)
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "nas.example",
                &rfc1918,
                NetworkOnDenied::Ask,
                false
            ),
            None
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "169.254.169.254",
                none,
                NetworkOnDenied::Ask,
                false
            ),
            None
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "100.64.0.1",
                none,
                NetworkOnDenied::Ask,
                false
            ),
            None
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::PrivateTarget),
                "127.0.0.1",
                none,
                NetworkOnDenied::Deny,
                false
            ),
            None
        );
        assert_eq!(
            should_ask(
                denied(ProxyDenialReason::Allowlist),
                "api.github.com",
                &public,
                NetworkOnDenied::Ask,
                true
            ),
            None
        );
    }

    #[test]
    fn hostile_connect_targets_are_rejected() {
        for line in [
            "CONNECT evil@github.com:443 HTTP/1.1",
            "CONNECT github.com:443/../x HTTP/1.1",
            "CONNECT github.com HTTP/1.1",
            "GET http://user@host/ HTTP/1.1",
            "CONNECT github.com:0 HTTP/1.1",
            "CONNECT github.com:99999 HTTP/1.1",
            "CONNECT github.com:443 HTTP/1.1 extra",
            "CONNECT github.com:443\r\nHost: x HTTP/1.1",
            "connect github.com:443 HTTP/1.1",
            "CONNECT github.com:443 HTTP/2.0",
            "CONNECT *.github.com:443 HTTP/1.1",
        ] {
            assert!(parse_request_line(line).is_err(), "{line}");
        }
    }

    #[test]
    fn an_allowed_connect_target_parses() {
        let request = parse_request_line("CONNECT GitHub.com:443 HTTP/1.1").unwrap();
        match request {
            Request::Connect(authority) => {
                assert_eq!(authority.host, "github.com");
                assert_eq!(authority.port, Some(443));
            }
            Request::Http { .. } => panic!("CONNECT must not parse as HTTP"),
        }
    }

    #[test]
    fn an_absolute_uri_keeps_only_the_origin_path() {
        let request = parse_request_line("GET http://github.com/a?b=c HTTP/1.1").unwrap();
        match request {
            Request::Http {
                method,
                authority,
                path,
                version,
            } => {
                assert_eq!(method, "GET");
                assert_eq!(authority.host, "github.com");
                assert_eq!(authority.port, None);
                assert_eq!(path, "/a?b=c");
                assert_eq!(version, "HTTP/1.1");
            }
            Request::Connect(_) => panic!("an absolute URI must parse as HTTP"),
        }
    }

    #[test]
    fn a_connect_status_line_parses_only_for_http_1x() {
        assert_eq!(
            http_status(b"HTTP/1.1 200 Connection Established\r\n"),
            Some(200)
        );
        assert_eq!(
            http_status(b"HTTP/1.0 407 Proxy Authentication Required\r\n"),
            Some(407)
        );
        assert_eq!(http_status(b"HTTP/2 200\r\n"), None);
        assert_eq!(http_status(b"garbage\r\n"), None);
    }

    #[tokio::test]
    async fn a_stalled_upstream_fails_the_handshake_bound() {
        use std::time::Duration;
        use tokio::net::TcpListener;

        let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _held = listener.accept().await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        });
        let upstream = UpstreamProxy::parse(&format!("http://{addr}")).unwrap();
        let result = connect_upstream_with_timeout(
            &upstream,
            "example.com",
            443,
            Duration::from_millis(100),
        )
        .await;
        assert_eq!(result.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    }

    #[test]
    fn a_bracketed_ipv6_authority_parses() {
        let request = parse_request_line("CONNECT [::1]:443 HTTP/1.1").unwrap();
        match request {
            Request::Connect(authority) => {
                assert_eq!(authority.host, "::1");
                assert_eq!(authority.port, Some(443));
            }
            Request::Http { .. } => panic!("CONNECT must not parse as HTTP"),
        }
    }
}
