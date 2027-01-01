//! The command execution port and the reference Tokio implementation
//! (spec 52 §4.5-4.6).
//!
//! Spec 53 supplies the OS isolation boundary by implementing
//! [`CommandExecutor`]. `TokioExecutor` starts real processes, enforces the
//! deadline with a process group, and bounds both streams; it does not claim
//! any filesystem or network isolation. The process mechanics themselves live
//! in [`crate::process`] so the sandbox backend can reuse them.

use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use rsia_extension::{
    CallCtx, CancelToken, ClientEnv, GitAuthor, Limits, ProtectedWritePlan, Sandbox, SandboxError,
    SandboxProcess, SandboxRequest, SeamFuture,
};
use rsia_protocol::{SandboxMode, SessionId, Timestamp, ToolCallId, TurnId};
use tokio::io::AsyncRead;
use tokio::process::Command;

use super::capture::CapturedStream;
use super::error::ShellError;
use super::types::{ExecutionBackend, Launch, Plan};
use crate::config::SecurityProfile;
use crate::domain::WorkspaceRoot;
use crate::permissions::ExternalRoot;
use crate::process::exec::{self, ProcessError, ProcessRunOptions};
use crate::process::identity::IdentityRegistry;
use crate::process::lifecycle::GroupKill;
use crate::sandbox::audit::{SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink};
use crate::sandbox::bridge::BRIDGE_SOCKET_ENV;
use crate::sandbox::classify::{Classified, classify};
use crate::sandbox::clock::{Clock, SystemClock};
use crate::sandbox::config::{NetworkEgress, SandboxConfig};
use crate::sandbox::env::validate_passthrough;
use crate::sandbox::proxy::{ProxyDenial, SessionProxy, format_authority};
use crate::sandbox::types::{BackendPreference, ProbeReport, SandboxBackend};
use crate::sandbox::writable::EffectiveWritableRoots;
use crate::sandbox::{GateOutcome, SandboxUnavailableDiagnosis, diagnose, gate};

pub use crate::process::exec::SIGTERM_GRACE_MS;

/// One execution request.
#[derive(Debug, Clone)]
pub struct ExecRequest {
    /// The launcher, working directory, environment, and deadline.
    pub plan: Plan,
    /// Per-stream capture ceiling.
    pub capture_max_bytes: usize,
    /// The agent identity this execution must use, overriding repository and
    /// host identity.
    pub git_author: Option<GitAuthor>,
    /// The client environment of the session this execution belongs to.
    pub client_env: Option<ClientEnv>,
    /// The SIGTERM grace this execution must use.
    pub grace_ms: u64,
    /// The registry that records a host child for orphan recovery.
    pub identity_registry: Option<Arc<IdentityRegistry>>,
    /// The tool call this execution belongs to, used for the private exec
    /// directory. `None` for a run outside `shell.exec`.
    pub call_id: Option<ToolCallId>,
    /// The frozen protected-write plan for bounded Process calls (spec 278 §4.1).
    pub protected_write: Option<ProtectedWritePlan>,
}

/// The status and bounded streams of one finished command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandCapture {
    /// The exit code, or `128 + signal` on Unix.
    pub status: i32,
    /// Whether the deadline or cancellation stopped it.
    pub timed_out: bool,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// Bounded stdout.
    pub stdout: CapturedStream,
    /// Bounded stderr.
    pub stderr: CapturedStream,
    /// Whether the sandbox refused an operation the command attempted.
    pub denied: bool,
    /// Why the command was denied, when it was.
    pub denial_reason: Option<DenialReason>,
    /// The deduplicated targets as `host:port` the proxy refused, capped by the
    /// executor (spec 309.3 §3.2).
    pub denied_hosts: Vec<String>,
    /// Which backend ran the command.
    pub backend: ExecutionBackend,
    /// Whether a process was actually started.
    pub started: bool,
    /// What the termination attempt observed.
    pub group_kill: GroupKill,
}

/// The policy that denied a command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DenialReason {
    /// The backend's own denial dialect matched.
    Sandbox,
    /// The session proxy refused the target.
    ProxyDenied,
}

impl DenialReason {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::ProxyDenied => "proxy_denied",
        }
    }
}

/// The sandbox's denial facts for one finished session process (spec 52.4
/// D27).
///
/// The one-shot path derives these from its own `CommandCapture`; a session
/// derives them at exit through the same classification so the default-budget
/// projection can report the denial it would have reported one-shot.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SessionDenialFacts {
    /// Whether the sandbox or the proxy refused an operation.
    pub denied: bool,
    /// Why the process was denied, when it was.
    pub denial_reason: Option<DenialReason>,
    /// The deduplicated targets as `host:port` the proxy refused, capped at
    /// eight (spec 309.3 §3.2).
    pub denied_hosts: Vec<String>,
}

/// The output and exit-code files of one persist session (spec 52.10 §3 rule
/// 2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersistFiles {
    /// The merged stdout and stderr file the wrapper appends to.
    pub output: std::path::PathBuf,
    /// The companion file the wrapper atomically replaces with the exit code.
    pub exit: std::path::PathBuf,
}

/// One persist session process under an executor (spec 52.10 §3 rules 2, 4,
/// 7).
///
/// The gate stays shut until the registry has written the durable record; the
/// wrapper reads one line from stdin and exits 127 when the gate closes
/// without one.
pub trait PersistProcess: Send {
    /// The child process id.
    fn pid(&self) -> u32;
    /// Writes the gate line and closes the child's stdin.
    ///
    /// # Errors
    ///
    /// Returns the OS error when the gate byte cannot be written.
    fn release_gate(&mut self) -> std::io::Result<()>;
    /// Closes the gate without releasing it and reaps the child.
    fn abort(&mut self);
    /// The exit code the wrapper wrote, or `None` when the file is absent.
    fn exit_code(&self) -> Option<i32>;
    /// Whether the wrapper has exited, with its exit code or `-1`.
    ///
    /// # Errors
    ///
    /// Returns the OS error when the child status cannot be observed.
    fn try_wait(&mut self) -> std::io::Result<Option<i32>>;
    /// Blocks until the wrapper exits and returns its exit code or `-1`.
    fn wait(&mut self) -> i32;
}

/// Starts one command and returns its bounded capture.
pub trait CommandExecutor: Send + Sync {
    /// Runs `request`, honouring `cancel`.
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>>;

    /// Starts `request` as a process that stays alive past the call.
    ///
    /// Required, so every executor states what a session process means for it:
    /// a host executor starts a host child, a sandbox executor runs under its
    /// isolation boundary, and an executor without one refuses instead of
    /// falling back to the host.
    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, ShellError>>;

    /// The denial facts of a session process that has exited (spec 52.4 D27).
    ///
    /// `since` is the instant the process started, `status` its exit code, and
    /// `stderr_tail` its bounded stderr window. An executor without a sandbox
    /// or proxy denies nothing, so the default reports no denial.
    fn session_denial_facts(
        &self,
        _since: Timestamp,
        _status: i32,
        _stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        SessionDenialFacts::default()
    }

    /// Whether an explicit `timeout_ms` expiry is reported as
    /// [`ToolError::ToolTimeout`] rather than as a captured exit (spec 52.4
    /// §3 rule 9).
    ///
    /// The default budget projects a session that was terminated inside its
    /// window back to the one-shot result, so the projection asks the executor
    /// which shape that result takes. A host process returns a `124` capture;
    /// the sandbox seam reports a timeout as an error.
    ///
    /// [`ToolError::ToolTimeout`]: rsia_extension::ToolError::ToolTimeout
    fn timeout_is_error(&self) -> bool {
        false
    }

    /// Whether this executor can start a process behind a pseudo-terminal
    /// (spec 52.1 §3 rule 12). Only the local host backend can.
    fn supports_pty(&self) -> bool {
        false
    }

    /// Whether this executor can start a persist session (spec 52.10 §3 rule
    /// 1). Only the local host executor can.
    fn supports_persist(&self) -> bool {
        false
    }

    /// Starts `request` as a persist session whose output and exit code go to
    /// `files` (spec 52.10 §3 rules 2 and 4).
    ///
    /// The default refuses: an executor without the local host path cannot
    /// honour a process that outlives the daemon.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::InvalidParams`] unless the executor overrides
    /// this method.
    fn spawn_persist_session(
        &self,
        _request: ExecRequest,
        _files: PersistFiles,
    ) -> SeamFuture<'_, Result<Box<dyn PersistProcess>, ShellError>> {
        Box::pin(async {
            Err(ShellError::InvalidParams {
                field: "persist".to_owned(),
                message: "persist requires the local host backend".to_owned(),
            })
        })
    }
}

/// The seam that rebuilds the turn's sandbox when external roots are mounted.
///
/// A call that mounts an external root must run under a ruleset that grants
/// that root. Returning `None` (or an error) fails the call closed: the shell
/// never falls back to an executor that would not enforce the mount.
pub trait SandboxRebinder: Send + Sync {
    /// Builds an executor whose sandbox grants `external` beside
    /// `workspace_roots`.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::SandboxUnavailable`] when no sandbox can be built.
    fn rebind<'a>(
        &'a self,
        workspace_roots: &'a [WorkspaceRoot],
        external: &'a [ExternalRoot],
        writable: &'a EffectiveWritableRoots,
    ) -> SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>>;
}

/// A rebinder that never yields an executor.
///
/// A turn that mounts no external root never consults its rebinder, so this is
/// the inert default for callers that do not carry a sandbox service.
pub struct UnavailableRebinder;

impl SandboxRebinder for UnavailableRebinder {
    fn rebind<'a>(
        &'a self,
        _workspace_roots: &'a [WorkspaceRoot],
        _external: &'a [ExternalRoot],
        _writable: &'a EffectiveWritableRoots,
    ) -> SeamFuture<'a, Result<Option<Arc<dyn CommandExecutor>>, ShellError>> {
        Box::pin(async { Ok(None) })
    }
}

/// The reference executor. It performs no OS isolation.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioExecutor;

impl TokioExecutor {
    /// A new reference executor.
    #[must_use]
    pub fn new() -> Self {
        Self
    }
}

impl CommandExecutor for TokioExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        Box::pin(async move { run(request, cancel).await })
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        _cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, ShellError>> {
        Box::pin(async move {
            super::session::spawn::spawn_host(
                &request.plan,
                request.git_author.as_ref(),
                request.identity_registry,
            )
        })
    }

    fn supports_pty(&self) -> bool {
        true
    }

    fn supports_persist(&self) -> bool {
        true
    }

    fn spawn_persist_session(
        &self,
        request: ExecRequest,
        files: PersistFiles,
    ) -> SeamFuture<'_, Result<Box<dyn PersistProcess>, ShellError>> {
        Box::pin(async move {
            super::session::spawn::spawn_host_persist(
                &request.plan,
                request.git_author.as_ref(),
                files,
            )
        })
    }
}

async fn run(request: ExecRequest, cancel: CancelToken) -> Result<CommandCapture, ShellError> {
    let plan = &request.plan;
    let mut command = match &plan.launch {
        Launch::Argv(argv) => {
            if argv.is_empty() {
                return Err(ShellError::Spawn {
                    detail: "argv is empty".to_owned(),
                });
            }
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]);
            command
        }
        Launch::Shell {
            shell,
            command: command_line,
        } => {
            let mut command = Command::new(shell);
            command.args(super::shell_path::shell_args(shell, command_line));
            command
        }
    };
    command
        .current_dir(&plan.cwd)
        .env_clear()
        .envs(plan.env.iter().map(|(key, value)| (key, value)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    if let Some(author) = request.git_author.as_ref() {
        command.envs(crate::sandbox::git::agent_env(author));
    }

    let capture = exec::run_with_options(
        &mut command,
        ProcessRunOptions {
            timeout_ms: plan.timeout_ms,
            grace_ms: request.grace_ms.max(SIGTERM_GRACE_MS),
            max_bytes: request.capture_max_bytes,
            parent_death_signal: true,
            identity_registry: None,
        },
        cancel,
    )
    .await
    .map_err(map_process_error)?;
    Ok(CommandCapture {
        status: capture.status,
        timed_out: capture.timed_out,
        duration_ms: capture.duration_ms,
        stdout: capture.stdout,
        stderr: capture.stderr,
        denied: false,
        denial_reason: None,
        denied_hosts: Vec::new(),
        backend: ExecutionBackend::Process,
        started: true,
        group_kill: capture.group_kill,
    })
}

/// Runs shell commands through the OS sandbox, or refuses to run them.
///
/// Construction is the gate: a tool that requires full isolation either gets a
/// sandbox or fails with [`ShellError::SandboxUnavailable`]. The only path that
/// runs unsandboxed is an explicit `danger-full-access` turn with
/// `allow_unavailable`, and that path is audited before any command runs.
pub struct SandboxExecutor {
    sandbox: Option<Arc<dyn Sandbox>>,
    backend: SandboxBackend,
    fallback: Option<TokioExecutor>,
    network_egress: NetworkEgress,
    proxy: Option<Arc<dyn SessionProxy>>,
    audit: Arc<dyn SandboxAuditSink>,
    context: ExecutorAudit,
    requested: BackendPreference,
    /// The diagnosis every refusal from this executor carries.
    unavailable: SandboxUnavailableDiagnosis,
}

/// The turn identity and once-per-turn latch the sandbox audit needs.
///
/// The latch is shared by the turn's executor and every rebind of it, so the
/// network egress record is emitted exactly once per turn even when external
/// roots force a new executor.
#[derive(Debug, Clone)]
pub struct ExecutorAudit {
    /// The turn this executor serves; `None` for a user shell run, which has no
    /// turn to name.
    pub turn_id: Option<TurnId>,
    /// The session this turn belongs to.
    pub session_id: SessionId,
    /// The security profile the turn runs under, when known.
    pub profile: Option<SecurityProfile>,
    /// Whether the turn has already recorded its network egress event.
    pub network_egress_notified: Arc<AtomicBool>,
    /// Whether the turn has already recorded its proxy denial event.
    pub proxy_denied_notified: Arc<AtomicBool>,
}

impl SandboxExecutor {
    /// Builds the request a sandbox backend receives for one execution.
    fn sandbox_request(
        &self,
        plan: &Plan,
        git_author: Option<GitAuthor>,
        client_env: Option<ClientEnv>,
        protected_write: Option<ProtectedWritePlan>,
    ) -> Result<SandboxRequest, ShellError> {
        validate_env(&plan.env)?;
        let argv = match &plan.launch {
            Launch::Argv(argv) => argv.clone(),
            Launch::Shell { shell, command } => {
                let mut argv = vec![shell.to_string_lossy().into_owned()];
                argv.extend(super::shell_path::shell_args(shell, command));
                argv
            }
        };
        let mut sandbox_request = SandboxRequest::new(argv, plan.cwd.to_string_lossy());
        sandbox_request.env = plan.env.clone();
        sandbox_request.git_author = git_author;
        sandbox_request.client_env = client_env;
        if matches!(
            self.backend,
            SandboxBackend::Bubblewrap | SandboxBackend::Seatbelt
        ) && let Some(protected_write) = protected_write
        {
            sandbox_request = sandbox_request.with_protected_write(protected_write);
        }
        if self.network_egress == NetworkEgress::Proxy {
            sandbox_request.proxy = self.proxy.as_ref().map(|proxy| proxy.endpoint());
            if self.backend == SandboxBackend::Bubblewrap
                && let Some(socket) = self.proxy.as_ref().and_then(|proxy| proxy.bridge_socket())
            {
                sandbox_request
                    .env
                    .push((BRIDGE_SOCKET_ENV.to_owned(), socket.display().to_string()));
            }
        }
        Ok(sandbox_request)
    }

    /// Starts one session process under the sandbox, or refuses.
    async fn spawn_session_inner(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> Result<Box<dyn SandboxProcess>, ShellError> {
        if let Some(fallback) = &self.fallback {
            return fallback.spawn_session(request, cancel).await;
        }
        let Some(sandbox) = &self.sandbox else {
            return Err(ShellError::SandboxUnavailable {
                diagnosis: self.unavailable.clone(),
            });
        };
        if self.network_egress == NetworkEgress::Proxy && self.proxy.is_none() {
            return Err(ShellError::SandboxProxyUnavailable);
        }
        let ExecRequest {
            plan,
            capture_max_bytes,
            git_author,
            client_env,
            grace_ms: _,
            identity_registry: _,
            call_id,
            protected_write,
        } = request;
        let sandbox_request =
            self.sandbox_request(&plan, git_author, client_env, protected_write)?;
        let limits = Limits::new(plan.timeout_ms, capture_max_bytes);
        let ctx = CallCtx::new(None, call_id, &limits, &cancel);
        sandbox
            .spawn(sandbox_request, &ctx)
            .await
            .map_err(|error| map_sandbox_error(error, plan.timeout_ms, &self.unavailable))
    }

    /// Builds the restricted executor for one tool and turn mode.
    ///
    /// # Errors
    ///
    /// Returns [`ShellError::SandboxUnavailable`] when the gate refuses the
    /// call, or when it permits sandboxed execution but no sandbox is supplied.
    pub fn new(
        report: Arc<ProbeReport>,
        config: &SandboxConfig,
        mode: SandboxMode,
        sandbox: Option<Arc<dyn Sandbox>>,
        audit: Arc<dyn SandboxAuditSink>,
        context: ExecutorAudit,
    ) -> Result<Self, ShellError> {
        let unavailable = diagnose(Some(report.as_ref()), config, mode);
        let executor = match gate::check(
            &report,
            config,
            crate::tools::shell::provider::SHELL_EXEC_ID,
            mode,
        ) {
            GateOutcome::Refused { .. } => Err(ShellError::SandboxUnavailable {
                diagnosis: unavailable.clone(),
            }),
            GateOutcome::PermittedUnavailable => {
                audit.record(SandboxAuditEvent {
                    kind: SandboxAuditKind::AllowUnavailable,
                    requested: report.requested,
                    selected: report.selected,
                    reasons: unavailable_reasons(&report),
                    turn_id: None,
                    session_id: None,
                    profile: context.profile,
                });
                Ok(Self {
                    sandbox: None,
                    backend: report.selected,
                    fallback: Some(TokioExecutor::new()),
                    network_egress: config.network_egress,
                    proxy: None,
                    audit: Arc::clone(&audit),
                    context: context.clone(),
                    requested: report.requested,
                    unavailable,
                })
            }
            GateOutcome::Permitted => match sandbox {
                Some(sandbox) => Ok(Self {
                    sandbox: Some(sandbox),
                    backend: report.selected,
                    fallback: None,
                    network_egress: config.network_egress,
                    proxy: None,
                    audit: Arc::clone(&audit),
                    context: context.clone(),
                    requested: report.requested,
                    unavailable,
                }),
                None => Err(ShellError::SandboxUnavailable {
                    diagnosis: unavailable.clone(),
                }),
            },
        }?;
        emit_network_egress_audit(&report, config, &context, audit.as_ref());
        Ok(executor)
    }

    /// Attach the session proxy this executor must use for every call.
    #[must_use]
    pub fn with_proxy(mut self, proxy: Arc<dyn SessionProxy>) -> Self {
        self.proxy = Some(proxy);
        self
    }

    async fn run(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> Result<CommandCapture, ShellError> {
        if let Some(fallback) = &self.fallback {
            return fallback.execute(request, cancel).await;
        }
        let Some(sandbox) = &self.sandbox else {
            return Err(ShellError::SandboxUnavailable {
                diagnosis: self.unavailable.clone(),
            });
        };
        if self.network_egress == NetworkEgress::Proxy && self.proxy.is_none() {
            return Err(ShellError::SandboxProxyUnavailable);
        }
        let ExecRequest {
            plan,
            capture_max_bytes,
            git_author,
            client_env,
            grace_ms: _,
            identity_registry: _,
            call_id,
            protected_write,
        } = request;
        let window_start = SystemClock.now();
        let sandbox_request =
            self.sandbox_request(&plan, git_author, client_env, protected_write)?;
        let limits = Limits::new(plan.timeout_ms, capture_max_bytes);
        let ctx = CallCtx::new(None, call_id, &limits, &cancel);
        let started = Instant::now();
        let output = sandbox
            .execute(sandbox_request, &ctx)
            .await
            .map_err(|error| map_sandbox_error(error, plan.timeout_ms, &self.unavailable))?;
        if self.network_egress == NetworkEgress::Proxy
            && self
                .proxy
                .as_ref()
                .is_some_and(|proxy| !proxy.is_listening())
        {
            return Err(ShellError::SandboxProxyFailure);
        }
        let denials = self
            .proxy
            .as_ref()
            .map(|proxy| proxy.denials_since(window_start))
            .unwrap_or_default();
        let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
        let classified = classify(self.backend, output.status, &output.stderr);
        if matches!(classified, Classified::RunnerFault { .. }) {
            return Err(ShellError::SandboxUnavailable {
                diagnosis: self.unavailable.clone(),
            });
        }
        if let Classified::Spawn { detail } = classified {
            return Err(ShellError::Spawn { detail });
        }
        let facts = self.denial_facts(&denials, output.status, &output.stderr);
        let denied = facts.denied;
        let denial_reason = facts.denial_reason;
        let denied_hosts = facts.denied_hosts;
        let (stdout, stderr) = match output.capture {
            Some(totals) => (
                exact_stream("stdout", output.stdout, totals.stdout_bytes)?,
                exact_stream("stderr", output.stderr, totals.stderr_bytes)?,
            ),
            None => (
                CapturedStream::from_bounded(output.stdout, capture_max_bytes),
                CapturedStream::from_bounded(output.stderr, capture_max_bytes),
            ),
        };
        Ok(CommandCapture {
            status: output.status,
            timed_out: false,
            duration_ms,
            stdout,
            stderr,
            denied,
            denial_reason,
            denied_hosts,
            backend: ExecutionBackend::Process,
            started: true,
            group_kill: GroupKill::Ok,
        })
    }
}

/// Records that the turn runs with network egress permitted, once per turn.
///
/// The gate already accepted this call, so the record describes a real policy
/// outcome rather than an attempt. Both the configuration and the report must
/// say `allow`: a report probed under `deny` can never be audited as an allowed
/// turn even if `shell.exec` leaves `require_full_for`. A rebind shares the
/// latch and stays silent.
fn emit_network_egress_audit(
    report: &ProbeReport,
    config: &SandboxConfig,
    context: &ExecutorAudit,
    audit: &dyn SandboxAuditSink,
) {
    if config.network_egress != NetworkEgress::Allow
        || !config.permits_report(report)
        || report.network_egress != NetworkEgress::Allow
    {
        return;
    }
    if context.network_egress_notified.swap(true, Ordering::AcqRel) {
        return;
    }
    audit.record(SandboxAuditEvent {
        kind: SandboxAuditKind::NetworkEgressAllowed,
        requested: report.requested,
        selected: report.selected,
        reasons: vec![SandboxAuditKind::NetworkEgressAllowed.as_str().to_owned()],
        turn_id: context.turn_id,
        session_id: Some(context.session_id),
        profile: context.profile,
    });
}

/// The most proxy-refused targets reported in one audit line or denial result.
const MAX_DENIED_HOSTS: usize = 8;

/// The first `limit` distinct `(host, port)` targets, in denial order, each
/// rendered as `host:port` (spec 309.3 §3.2).
fn unique_hosts(denials: &[ProxyDenial], limit: usize) -> Vec<String> {
    let mut seen: Vec<(&str, u16)> = Vec::new();
    let mut targets: Vec<String> = Vec::new();
    for denial in denials {
        let key = (denial.host.as_str(), denial.port);
        if !seen.contains(&key) {
            seen.push(key);
            targets.push(format_authority(&denial.host, denial.port));
            if targets.len() == limit {
                break;
            }
        }
    }
    targets
}

/// Record one `NetworkProxyDenied` per turn, with the count and first targets.
fn emit_proxy_denied_audit(
    denials: &[ProxyDenial],
    audit: &dyn SandboxAuditSink,
    context: &ExecutorAudit,
    requested: BackendPreference,
    selected: SandboxBackend,
) {
    if context.proxy_denied_notified.swap(true, Ordering::AcqRel) {
        return;
    }
    let mut reasons = vec![format!("count={}", denials.len())];
    reasons.extend(unique_hosts(denials, MAX_DENIED_HOSTS));
    audit.record(SandboxAuditEvent {
        kind: SandboxAuditKind::NetworkProxyDenied,
        requested,
        selected,
        reasons,
        turn_id: context.turn_id,
        session_id: Some(context.session_id),
        profile: context.profile,
    });
}

impl CommandExecutor for SandboxExecutor {
    fn execute(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<CommandCapture, ShellError>> {
        Box::pin(async move { self.run(request, cancel).await })
    }

    fn spawn_session(
        &self,
        request: ExecRequest,
        cancel: CancelToken,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, ShellError>> {
        Box::pin(async move { self.spawn_session_inner(request, cancel).await })
    }

    fn session_denial_facts(
        &self,
        since: Timestamp,
        status: i32,
        stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        if let Some(fallback) = &self.fallback {
            return fallback.session_denial_facts(since, status, stderr_tail);
        }
        let denials = self
            .proxy
            .as_ref()
            .map(|proxy| proxy.denials_since(since))
            .unwrap_or_default();
        self.denial_facts(&denials, status, stderr_tail)
    }

    fn timeout_is_error(&self) -> bool {
        self.fallback.is_none()
    }
}

impl SandboxExecutor {
    /// The denial facts of one finished command: the proxy refusals since the
    /// window opened, or the backend's own denial dialect (spec 52.4 D27).
    ///
    /// The one-shot path and an exited session share this decision so the
    /// default-budget projection reports the denial the one-shot path would
    /// have reported.
    fn denial_facts(
        &self,
        denials: &[ProxyDenial],
        status: i32,
        stderr_tail: &[u8],
    ) -> SessionDenialFacts {
        if !denials.is_empty() {
            emit_proxy_denied_audit(
                denials,
                self.audit.as_ref(),
                &self.context,
                self.requested,
                self.backend,
            );
            return SessionDenialFacts {
                denied: true,
                denial_reason: Some(DenialReason::ProxyDenied),
                denied_hosts: unique_hosts(denials, MAX_DENIED_HOSTS),
            };
        }
        let denied = matches!(
            classify(self.backend, status, stderr_tail),
            Classified::Denied
        );
        SessionDenialFacts {
            denied,
            denial_reason: denied.then_some(DenialReason::Sandbox),
            denied_hosts: Vec::new(),
        }
    }
}

/// Reject a passthrough list that names a sanitized key.
///
/// The plan's environment was already filtered by p52, but the sandbox path
/// must not rely on that: a key the sandbox strips would silently disagree
/// with what the shell path promised, so construction fails instead.
fn validate_env(env: &[(String, String)]) -> Result<(), ShellError> {
    let keys: Vec<String> = env.iter().map(|(key, _)| key.clone()).collect();
    validate_passthrough(&keys).map_err(|error| ShellError::InvalidParams {
        field: "shell_env_passthrough".to_owned(),
        message: error.to_string(),
    })
}

/// The fixed reason identifiers that justify an audited bypass.
fn unavailable_reasons(report: &ProbeReport) -> Vec<String> {
    let mut reasons = crate::sandbox::status::attempt_reasons(report);
    reasons.push(crate::sandbox::gate::SANDBOX_UNAVAILABLE.to_owned());
    reasons
}

fn map_sandbox_error(
    error: SandboxError,
    timeout_ms: u64,
    diagnosis: &SandboxUnavailableDiagnosis,
) -> ShellError {
    match error {
        SandboxError::SandboxTimeout => ShellError::ToolTimeout { timeout_ms },
        SandboxError::Cancelled => ShellError::Cancelled,
        SandboxError::SandboxUnavailable => ShellError::SandboxUnavailable {
            diagnosis: diagnosis.clone(),
        },
        SandboxError::ProxyUnavailable => ShellError::SandboxProxyUnavailable,
        SandboxError::ProxyFailure => ShellError::SandboxProxyFailure,
        SandboxError::InternalError => ShellError::Internal {
            detail: error.to_string(),
        },
    }
}

pub(crate) fn map_process_error(error: ProcessError) -> ShellError {
    match error {
        ProcessError::Spawn { detail } => ShellError::Spawn { detail },
        ProcessError::Io { detail } => ShellError::Io { detail },
        ProcessError::Cancelled { .. } => ShellError::Cancelled,
    }
}

/// Builds one stream from an exact count and its retained window.
///
/// # Errors
///
/// Returns [`ShellError::Internal`] when the count is smaller than the
/// retained window, a combination an honest producer cannot report.
fn exact_stream(
    stream: &'static str,
    bytes: Vec<u8>,
    count: u64,
) -> Result<CapturedStream, ShellError> {
    let window = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    CapturedStream::from_total(bytes, count).ok_or_else(|| ShellError::Internal {
        detail: format!(
            "{stream} capture count {count} is smaller than its retained window of {window} bytes"
        ),
    })
}

/// Reads one stream to EOF, retaining only the bounded tail.
///
/// # Errors
///
/// Returns [`ShellError::Io`] when the stream cannot be read.
pub async fn read_bounded<R: AsyncRead + Unpin>(
    reader: &mut R,
    max: usize,
) -> Result<CapturedStream, ShellError> {
    exec::read_bounded(reader, max)
        .await
        .map_err(|error| ShellError::Io {
            detail: error.to_string(),
        })
}
