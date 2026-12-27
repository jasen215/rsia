//! The shell execution seam and its sandbox-backed implementation
//! (spec 130.1 §4.1, §4.3).
//!
//! A cron shell job resolves the global sandbox at execution time, runs
//! `sh -c <command>` in the data root with a five-second SIGTERM grace, and
//! reports a short failure code. There is no fallback: a gate refusal or a
//! missing backend is `sandbox_unavailable`, never an unsandboxed run. The
//! cron proxy carries no approver, so an `ask` policy denies rather than
//! hanging an unattended tick.

use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Instant;

use rsia_core::config::CronExecutionBackend;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::process::lifecycle::GroupKill;
use rsia_core::sandbox::{
    BRIDGE_SOCKET_ENV, Classified, GateOutcome, NetworkEgress, ProbeReport, ProxySession,
    SandboxBackend, SandboxConfig, SandboxService, classify, gate,
};
use rsia_core::tools::shell::{
    CommandExecutor, CommandPolicy, EnvModel, ExecRequest, ExecutionBackend, HostExecutor, Launch,
    SHELL_EXEC_ID as SHELL_TOOL_ID, SandboxCapabilities, ShellError, ShellOrigin, ShellRequest,
    evaluate,
};
use rsia_extension::{
    CallCtx, CancelToken, Limits, Sandbox, SandboxError, SandboxOrigin, SandboxOutput,
    SandboxRequest,
};
use rsia_protocol::security::ReadScope;
use rsia_protocol::{CronJobId, RootMode, SandboxMode, Timestamp};
use rsia_storage::DataPaths;

use crate::publication::ConfigService;

use crate::sandbox_proxy::SandboxProxyRegistry;

/// The SIGTERM-to-SIGKILL grace a cron shell run uses.
pub const SHELL_TERMINATE_GRACE_MS: u64 = 5_000;

/// One command a shell job asks to run.
pub struct ShellRunRequest {
    /// The job whose command is running.
    pub job_id: CronJobId,
    /// The command passed verbatim to `sh -c`.
    pub command: String,
    /// The per-job timeout.
    pub timeout_seconds: u32,
    /// The archive-side capture cap per stream.
    pub capture_max_bytes: usize,
    /// When the run was claimed, for proxy denial counting.
    pub started_at: Timestamp,
    /// The tick's cancellation token.
    pub cancel: CancelToken,
}

/// What one shell run produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShellRunOutcome {
    /// The exit status, or `None` when no process ran.
    pub status: Option<i32>,
    /// Captured stdout, already bounded by the capture cap.
    pub stdout: Vec<u8>,
    /// Captured stderr, already bounded by the capture cap.
    pub stderr: Vec<u8>,
    /// Whether the deadline stopped the process.
    pub timed_out: bool,
    /// Whether the sandbox or proxy refused the command.
    pub denied: bool,
    /// Whether stdout lost bytes to the capture cap.
    pub stdout_truncated: bool,
    /// Whether stderr lost bytes to the capture cap.
    pub stderr_truncated: bool,
    /// Wall-clock duration.
    pub duration_ms: u64,
    /// One short failure code, when the run did not complete ordinarily.
    pub error: Option<String>,
    /// Which backend ran or would have run the command.
    pub backend: ExecutionBackend,
    /// The backend's isolation label.
    pub isolation: &'static str,
    /// What the termination attempt observed.
    pub group_kill: GroupKill,
    /// Whether a process was actually started.
    pub started: bool,
}

impl ShellRunOutcome {
    fn failure(backend: ExecutionBackend, code: &str) -> Self {
        Self {
            status: None,
            stdout: Vec::new(),
            stderr: Vec::new(),
            timed_out: false,
            denied: false,
            stdout_truncated: false,
            stderr_truncated: false,
            duration_ms: 0,
            error: Some(code.to_owned()),
            backend,
            isolation: backend.isolation(),
            group_kill: GroupKill::Unobserved,
            started: false,
        }
    }
}

/// The seam a cron shell delivery calls.
pub trait ShellExecutor: Send + Sync {
    /// Run one command.
    fn run<'a>(
        &'a self,
        request: ShellRunRequest,
    ) -> Pin<Box<dyn Future<Output = ShellRunOutcome> + Send + 'a>>;
}

/// The sandbox, proxy, and paths one execution needs.
pub struct PreparedShellSandbox {
    /// The resolved global configuration.
    pub config: SandboxConfig,
    /// The probe report the gate checks.
    pub report: Arc<ProbeReport>,
    /// The selected backend.
    pub sandbox: Arc<dyn Sandbox>,
    /// The cron proxy, when the egress policy needs one.
    pub proxy: Option<Arc<dyn rsia_core::sandbox::proxy::SessionProxy>>,
    /// The working directory, always the data root.
    pub cwd: PathBuf,
}

/// Where the executor gets its sandbox.
pub trait SandboxGateway: Send + Sync {
    /// Resolve and prepare the global sandbox for one job.
    fn prepare<'a>(
        &'a self,
        job_id: CronJobId,
    ) -> Pin<Box<dyn Future<Output = Result<PreparedShellSandbox, String>> + Send + 'a>>;
}

/// The production gateway over the process-wide sandbox and proxy registry.
pub struct SystemSandboxGateway {
    sandbox: Arc<SandboxService>,
    proxy_registry: Arc<SandboxProxyRegistry>,
    paths: DataPaths,
}

impl SystemSandboxGateway {
    /// Build the gateway from the daemon's collaborators.
    #[must_use]
    pub fn new(
        sandbox: Arc<SandboxService>,
        proxy_registry: Arc<SandboxProxyRegistry>,
        paths: DataPaths,
    ) -> Self {
        Self {
            sandbox,
            proxy_registry,
            paths,
        }
    }
}

impl SandboxGateway for SystemSandboxGateway {
    fn prepare<'a>(
        &'a self,
        job_id: CronJobId,
    ) -> Pin<Box<dyn Future<Output = Result<PreparedShellSandbox, String>> + Send + 'a>> {
        Box::pin(async move {
            // Cron is a non-local origin and always runs with the scoped read
            // view (spec 309 §1.6 P-2 / D-3), regardless of the process default.
            let process_config = self.sandbox.config();
            let sandbox = self
                .sandbox
                .for_config_with_read_scope(process_config, ReadScope::Scoped);
            let mut config = process_config.clone();
            config.read_scope = ReadScope::Scoped;
            let proxy: Option<Arc<dyn rsia_core::sandbox::proxy::SessionProxy>> =
                if config.network_egress == NetworkEgress::Proxy {
                    let policy = config.policy.as_ref().ok_or("sandbox_unavailable")?;
                    let handle = self
                        .proxy_registry
                        .ensure_cron(job_id, policy)
                        .map_err(|_| "sandbox_unavailable".to_owned())?;
                    Some(handle)
                } else {
                    None
                };
            let roots = [WorkspaceRoot {
                path: self.paths.root.clone(),
                mode: RootMode::Rw,
                primary: true,
            }];
            let session = sandbox
                .prepare_with_proxy(
                    &roots,
                    SandboxMode::WorkspaceWrite,
                    proxy.as_ref().map(|proxy| ProxySession {
                        endpoint: proxy.endpoint(),
                        bridge_socket: proxy.bridge_socket(),
                    }),
                )
                .await
                .map_err(|_| "sandbox_unavailable".to_owned())?;
            if !matches!(
                gate::check(
                    &session.report,
                    &config,
                    SHELL_TOOL_ID,
                    SandboxMode::WorkspaceWrite
                ),
                GateOutcome::Permitted
            ) {
                return Err("sandbox_unavailable".to_owned());
            }
            let sandbox = session
                .sandbox
                .clone()
                .ok_or_else(|| "sandbox_unavailable".to_owned())?;
            Ok(PreparedShellSandbox {
                config,
                report: session.report,
                sandbox,
                proxy,
                cwd: self.paths.root.clone(),
            })
        })
    }
}

/// The executor that runs every shell job through the global sandbox.
pub struct SandboxShellExecutor {
    gateway: Arc<dyn SandboxGateway>,
}

impl SandboxShellExecutor {
    /// Build the executor over `gateway`.
    #[must_use]
    pub fn new(gateway: Arc<dyn SandboxGateway>) -> Self {
        Self { gateway }
    }
}

impl ShellExecutor for SandboxShellExecutor {
    fn run<'a>(
        &'a self,
        request: ShellRunRequest,
    ) -> Pin<Box<dyn Future<Output = ShellRunOutcome> + Send + 'a>> {
        Box::pin(async move {
            let prepared = match self.gateway.prepare(request.job_id).await {
                Ok(prepared) => prepared,
                Err(code) => return ShellRunOutcome::failure(ExecutionBackend::Process, &code),
            };
            let mut sandbox_request = shell_sandbox_request(&request.command, &prepared.cwd);
            if prepared.config.network_egress == NetworkEgress::Proxy
                && let Some(proxy) = &prepared.proxy
            {
                sandbox_request.proxy = Some(proxy.endpoint());
                if prepared.report.selected == SandboxBackend::Bubblewrap
                    && let Some(socket) = proxy.bridge_socket()
                {
                    sandbox_request
                        .env
                        .push((BRIDGE_SOCKET_ENV.to_owned(), socket.display().to_string()));
                }
            }
            let timeout_ms = u64::from(request.timeout_seconds).saturating_mul(1_000);
            let limits = Limits::new(timeout_ms, request.capture_max_bytes)
                .with_terminate_grace_ms(SHELL_TERMINATE_GRACE_MS);
            let ctx = CallCtx::new(None, None, &limits, &request.cancel);
            let started = Instant::now();
            let result = prepared.sandbox.execute(sandbox_request, &ctx).await;
            let duration_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
            match result {
                Ok(output) => outcome_from_output(
                    &prepared,
                    &output,
                    request.capture_max_bytes,
                    request.started_at,
                    duration_ms,
                ),
                Err(SandboxError::SandboxTimeout) => ShellRunOutcome {
                    status: Some(124),
                    timed_out: true,
                    duration_ms,
                    error: Some("cron_shell_timeout".to_owned()),
                    backend: ExecutionBackend::Process,
                    isolation: ExecutionBackend::Process.isolation(),
                    group_kill: GroupKill::Ok,
                    started: true,
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "cron_shell_timeout")
                },
                Err(SandboxError::Cancelled) => ShellRunOutcome {
                    duration_ms,
                    backend: ExecutionBackend::Process,
                    isolation: ExecutionBackend::Process.isolation(),
                    group_kill: GroupKill::Unobserved,
                    started: true,
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "cancelled")
                },
                Err(SandboxError::SandboxUnavailable)
                | Err(SandboxError::ProxyUnavailable)
                | Err(SandboxError::ProxyFailure) => ShellRunOutcome {
                    duration_ms,
                    backend: ExecutionBackend::Process,
                    isolation: ExecutionBackend::Process.isolation(),
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "sandbox_unavailable")
                },
                Err(SandboxError::InternalError) => ShellRunOutcome {
                    duration_ms,
                    backend: ExecutionBackend::Process,
                    isolation: ExecutionBackend::Process.isolation(),
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "sandbox_internal")
                },
            }
        })
    }
}

/// The host-backed cron executor (spec 268 §7).
///
/// The unattended policy is read from the published snapshot on every run, so
/// an operator can change the allow and deny lists without a restart. A host
/// run requires an explicit allowlist; an empty list fails closed rather than
/// inheriting the interactive agent's safe set.
pub struct HostShellExecutor {
    paths: DataPaths,
    config: Arc<ConfigService>,
    host_processes: Option<Arc<rsia_core::process::identity::IdentityRegistry>>,
}

impl HostShellExecutor {
    /// Build the executor over the daemon's data paths and published config.
    #[must_use]
    pub fn new(
        paths: DataPaths,
        config: Arc<ConfigService>,
        host_processes: Option<Arc<rsia_core::process::identity::IdentityRegistry>>,
    ) -> Self {
        Self {
            paths,
            config,
            host_processes,
        }
    }

    fn shell_config(&self) -> rsia_core::config::CronShellConfig {
        self.config
            .snapshot()
            .0
            .deployment
            .cron
            .clone()
            .unwrap_or_default()
            .shell
    }
}

impl ShellExecutor for HostShellExecutor {
    fn run<'a>(
        &'a self,
        request: ShellRunRequest,
    ) -> Pin<Box<dyn Future<Output = ShellRunOutcome> + Send + 'a>> {
        Box::pin(async move {
            let shell = self.shell_config();
            // The backend is a cold setting: a run that reaches this executor
            // must be host. An explicit process choice never falls back here,
            // and this executor never silently becomes the process path.
            if shell.execution != CronExecutionBackend::Host {
                return ShellRunOutcome::failure(ExecutionBackend::Host, "sandbox_unavailable");
            }
            if shell.allow_commands.is_empty() {
                return ShellRunOutcome::failure(ExecutionBackend::Host, "cron_policy_missing");
            }
            let cwd = self.paths.root.clone();
            let mut policy = CommandPolicy::new(vec![cwd.clone()], vec![cwd.clone()], Vec::new());
            policy.allowed_commands = shell.allow_commands;
            policy.forbidden_commands = shell.deny_commands;
            policy.require_approval_for_unknown = true;
            policy.capabilities = SandboxCapabilities::host();
            policy.sandbox_mode = SandboxMode::WorkspaceWrite;
            policy.execution = ExecutionBackend::Host;
            policy.origin = ShellOrigin::Cron;
            policy.env_model = EnvModel::Inherit;
            let home =
                std::env::var_os("HOME").map_or_else(|| cwd.clone(), std::path::PathBuf::from);
            policy.policy_paths =
                rsia_core::tools::shell::PolicyPathSet::from_environment(&cwd, &home);
            let timeout_ms = u64::from(request.timeout_seconds).saturating_mul(1_000);
            let command_text = request.command;
            let shell_request = ShellRequest {
                argv: None,
                command: Some(command_text.clone()),
                cwd: None,
                timeout_ms: Some(timeout_ms),
                escalate: None,
            };
            let mut plan = match evaluate(&shell_request, &policy, &cwd, None) {
                Ok(plan) => plan,
                Err(ShellError::Blocked { .. } | ShellError::Forbidden { .. }) => {
                    return denied_outcome("cron_policy_denied");
                }
                Err(_) => {
                    return ShellRunOutcome::failure(ExecutionBackend::Host, "internal_error");
                }
            };
            if !matches!(plan.verdict.level, rsia_core::tools::shell::RiskLevel::Safe) {
                return denied_outcome("cron_policy_denied");
            }
            // A cron payload is a shell string by contract, not argv-first.
            // Classification runs over the parsed words; execution always
            // goes through `sh -c` so quoting and expansion keep working.
            plan.launch = Launch::Shell {
                shell: PathBuf::from("/bin/sh"),
                command: command_text,
            };
            let executor = HostExecutor::new(
                SHELL_TERMINATE_GRACE_MS,
                self.host_processes.as_ref().map(Arc::clone),
            );
            let started = Instant::now();
            match executor
                .execute(
                    ExecRequest {
                        plan,
                        capture_max_bytes: request.capture_max_bytes,
                        git_author: None,
                        client_env: None,
                        grace_ms: SHELL_TERMINATE_GRACE_MS,
                        identity_registry: self.host_processes.as_ref().map(Arc::clone),
                        call_id: None,
                        protected_write: None,
                    },
                    request.cancel,
                )
                .await
            {
                Ok(capture) => {
                    let duration_ms =
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
                    ShellRunOutcome {
                        status: Some(capture.status),
                        stdout: capture.stdout.tail,
                        stderr: capture.stderr.tail,
                        timed_out: capture.timed_out,
                        denied: false,
                        stdout_truncated: capture.stdout.truncated,
                        stderr_truncated: capture.stderr.truncated,
                        duration_ms,
                        error: capture.timed_out.then(|| "cron_shell_timeout".to_owned()),
                        backend: ExecutionBackend::Host,
                        isolation: ExecutionBackend::Host.isolation(),
                        group_kill: capture.group_kill,
                        started: capture.started,
                    }
                }
                Err(ShellError::Cancelled) => ShellRunOutcome {
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    backend: ExecutionBackend::Host,
                    isolation: ExecutionBackend::Host.isolation(),
                    group_kill: GroupKill::Unobserved,
                    started: true,
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "cancelled")
                },
                Err(ShellError::ToolTimeout { .. }) => ShellRunOutcome {
                    status: Some(124),
                    timed_out: true,
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    backend: ExecutionBackend::Host,
                    isolation: ExecutionBackend::Host.isolation(),
                    group_kill: GroupKill::Ok,
                    started: true,
                    ..ShellRunOutcome::failure(ExecutionBackend::Process, "cron_shell_timeout")
                },
                Err(ShellError::Spawn { .. }) => ShellRunOutcome {
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    ..ShellRunOutcome::failure(ExecutionBackend::Host, "spawn_failed")
                },
                Err(_) => ShellRunOutcome {
                    duration_ms: u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                    ..ShellRunOutcome::failure(ExecutionBackend::Host, "internal_error")
                },
            }
        })
    }
}

/// A policy refusal that never started a process.
fn denied_outcome(code: &str) -> ShellRunOutcome {
    ShellRunOutcome {
        denied: true,
        ..ShellRunOutcome::failure(ExecutionBackend::Host, code)
    }
}

/// The request every cron shell run builds: `sh -c`, the command verbatim,
/// and the process-wide passthrough environment.
#[must_use]
pub fn shell_sandbox_request(command: &str, cwd: &Path) -> SandboxRequest {
    shell_sandbox_request_with_env(command, cwd, |key| std::env::var(key).ok())
}

/// Build the cron request, projecting the existing `PASSTHROUGH` keys through
/// `source`. Keys outside the list are never requested.
#[must_use]
pub fn shell_sandbox_request_with_env(
    command: &str,
    cwd: &Path,
    source: impl Fn(&str) -> Option<String>,
) -> SandboxRequest {
    let mut request = SandboxRequest::new(
        vec!["/bin/sh".to_owned(), "-c".to_owned(), command.to_owned()],
        cwd.to_string_lossy(),
    )
    .with_origin(SandboxOrigin::Cron);
    request.env = rsia_core::process::env::PASSTHROUGH
        .iter()
        .filter_map(|key| source(key).map(|value| ((*key).to_owned(), value)))
        .collect();
    request
}

fn outcome_from_output(
    prepared: &PreparedShellSandbox,
    output: &SandboxOutput,
    capture_max_bytes: usize,
    started_at: Timestamp,
    duration_ms: u64,
) -> ShellRunOutcome {
    let (stdout_truncated, stderr_truncated) = match &output.capture {
        Some(totals) => (
            totals.stdout_bytes > output.stdout.len() as u64,
            totals.stderr_bytes > output.stderr.len() as u64,
        ),
        None => (
            output.stdout.len() >= capture_max_bytes,
            output.stderr.len() >= capture_max_bytes,
        ),
    };
    let mut outcome = ShellRunOutcome {
        status: Some(output.status),
        stdout: output.stdout.clone(),
        stderr: output.stderr.clone(),
        timed_out: false,
        denied: false,
        stdout_truncated,
        stderr_truncated,
        duration_ms,
        error: None,
        backend: ExecutionBackend::Process,
        isolation: ExecutionBackend::Process.isolation(),
        group_kill: GroupKill::Ok,
        started: true,
    };
    match classify(prepared.report.selected, output.status, &output.stderr) {
        Classified::RunnerFault { .. } => outcome.error = Some("sandbox_unavailable".to_owned()),
        Classified::Spawn { .. } => outcome.error = Some("spawn_failed".to_owned()),
        Classified::Denied => {
            outcome.denied = true;
            outcome.error = Some("sandbox_denied".to_owned());
        }
        Classified::Ordinary => {}
    }
    if let Some(proxy) = &prepared.proxy
        && !proxy.denials_since(started_at).is_empty()
    {
        outcome.denied = true;
        outcome.error = Some("sandbox_denied".to_owned());
    }
    outcome
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use rsia_core::cron::SHELL_ARCHIVE_MAX_BYTES;
    use rsia_core::sandbox::{
        BackendPreference, DimensionState, ProbeAttempt, ProbeReport, SandboxDimensions,
    };
    use rsia_extension::{SandboxEnforcement, SeamFuture};
    use rsia_protocol::{BlobRef, RootMode};

    use super::*;

    fn report() -> Arc<ProbeReport> {
        Arc::new(ProbeReport {
            requested: BackendPreference::Auto,
            selected: SandboxBackend::None,
            enforcement: SandboxEnforcement::Unavailable,
            dimensions: SandboxDimensions {
                files: DimensionState::Unavailable,
                network: DimensionState::Unavailable,
                sockets: DimensionState::Unavailable,
                process: DimensionState::Unavailable,
            },
            attempts: Vec::<ProbeAttempt>::new(),
            fallback: false,
            abi: None,
            kernel: None,
            platform: "test".to_owned(),
            probed_at: Timestamp::from_millis(0),
            config_hash: BlobRef::parse(&"0".repeat(64)).unwrap(),
            network_egress: NetworkEgress::Deny,
            bridge: None,
        })
    }

    fn config() -> SandboxConfig {
        SandboxConfig {
            network_egress: NetworkEgress::Deny,
            ..SandboxConfig::default()
        }
    }

    struct CaptureSandbox {
        output: Result<SandboxOutput, SandboxError>,
        request: Mutex<Option<SandboxRequest>>,
        limits: Mutex<Option<Limits>>,
    }

    impl CaptureSandbox {
        fn new(output: SandboxOutput) -> Arc<Self> {
            Arc::new(Self {
                output: Ok(output),
                request: Mutex::new(None),
                limits: Mutex::new(None),
            })
        }

        fn with_error(error: SandboxError) -> Arc<Self> {
            Arc::new(Self {
                output: Err(error),
                request: Mutex::new(None),
                limits: Mutex::new(None),
            })
        }
    }

    impl Sandbox for CaptureSandbox {
        fn execute(
            &self,
            request: SandboxRequest,
            ctx: &CallCtx<'_>,
        ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
            *self.request.lock().unwrap() = Some(request);
            *self.limits.lock().unwrap() = Some(*ctx.limits);
            let output = self.output.clone();
            Box::pin(async move { output })
        }

        fn enforcement(&self) -> rsia_extension::SandboxEnforcement {
            rsia_extension::SandboxEnforcement::Partial
        }
    }

    struct FakeGateway {
        report: Arc<ProbeReport>,
        sandbox: Arc<dyn Sandbox>,
    }

    impl SandboxGateway for FakeGateway {
        fn prepare<'a>(
            &'a self,
            _job_id: CronJobId,
        ) -> Pin<Box<dyn Future<Output = Result<PreparedShellSandbox, String>> + Send + 'a>>
        {
            let report = Arc::clone(&self.report);
            let sandbox = Arc::clone(&self.sandbox);
            Box::pin(async move {
                Ok(PreparedShellSandbox {
                    config: config(),
                    report,
                    sandbox,
                    proxy: None,
                    cwd: PathBuf::from("/data"),
                })
            })
        }
    }

    fn runner(sandbox: Arc<dyn Sandbox>) -> SandboxShellExecutor {
        SandboxShellExecutor::new(Arc::new(FakeGateway {
            report: report(),
            sandbox,
        }))
    }

    async fn run_once(executor: &SandboxShellExecutor, command: &str) -> ShellRunOutcome {
        executor
            .run(ShellRunRequest {
                job_id: CronJobId::new(),
                command: command.to_owned(),
                timeout_seconds: 30,
                capture_max_bytes: SHELL_ARCHIVE_MAX_BYTES,
                started_at: Timestamp::from_millis(0),
                cancel: CancelToken::new(),
            })
            .await
    }

    #[test]
    fn the_sandbox_request_is_marked_cron_and_keeps_the_command_verbatim() {
        let request = shell_sandbox_request("echo 'a  b' && printf 'x\\n'", Path::new("/data"));
        assert_eq!(request.origin, SandboxOrigin::Cron);
        assert_eq!(
            request.argv,
            ["/bin/sh", "-c", "echo 'a  b' && printf 'x\\n'"]
        );
        assert_eq!(request.cwd, "/data");
    }

    #[test]
    fn the_cron_shell_carries_no_agent_identity() {
        let request = shell_sandbox_request("git commit -m x", Path::new("/data"));
        assert_eq!(request.origin, SandboxOrigin::Cron);
        assert_eq!(request.git_author, None);
    }

    #[test]
    fn the_cron_request_projects_the_existing_passthrough_list() {
        let request =
            shell_sandbox_request_with_env("echo hi", Path::new("/data"), |key| match key {
                "PATH" => Some("/fake/bin:/usr/bin".to_owned()),
                "HOME" => Some("/home/u".to_owned()),
                "SECRET_TOKEN" => Some("nope".to_owned()),
                _ => None,
            });
        assert!(
            request
                .env
                .contains(&("PATH".to_owned(), "/fake/bin:/usr/bin".to_owned()))
        );
        assert!(
            request
                .env
                .contains(&("HOME".to_owned(), "/home/u".to_owned()))
        );
        assert!(!request.env.iter().any(|(key, _)| key == "SECRET_TOKEN"));
        assert_eq!(request.origin, SandboxOrigin::Cron);
    }

    #[tokio::test]
    async fn the_runner_passes_a_five_second_grace_and_returns_the_capture() {
        let capture = CaptureSandbox::new(SandboxOutput::new(0, b"ok\n".to_vec(), Vec::new()));
        let executor = runner(capture.clone());
        let outcome = run_once(&executor, "echo ok").await;
        assert_eq!(outcome.status, Some(0));
        assert_eq!(outcome.stdout, b"ok\n");
        let limits = capture.limits.lock().unwrap().unwrap();
        assert_eq!(limits.terminate_grace_ms, SHELL_TERMINATE_GRACE_MS);
        assert_eq!(limits.timeout_ms, 30_000);
        assert_eq!(
            capture.request.lock().unwrap().as_ref().unwrap().origin,
            SandboxOrigin::Cron
        );
        assert_eq!(
            capture.request.lock().unwrap().as_ref().unwrap().argv[0],
            "/bin/sh"
        );
    }

    #[tokio::test]
    async fn a_sandbox_failure_is_a_short_code_not_an_exit() {
        let executor = runner(CaptureSandbox::with_error(SandboxError::SandboxUnavailable));
        let outcome = run_once(&executor, "echo ok").await;
        assert_eq!(outcome.status, None);
        assert_eq!(outcome.error.as_deref(), Some("sandbox_unavailable"));
    }

    #[tokio::test]
    async fn a_denial_is_sandbox_denied_not_exit_code_one() {
        let capture = CaptureSandbox::new(SandboxOutput::new(
            1,
            Vec::new(),
            b"Operation not permitted".to_vec(),
        ));
        let outcome = run_once(&runner(capture), "curl http://x").await;
        assert_eq!(outcome.status, Some(1));
        assert!(outcome.denied);
        assert_eq!(outcome.error.as_deref(), Some("sandbox_denied"));
    }

    #[tokio::test]
    async fn a_timeout_and_a_cancel_are_distinct() {
        let timeout = run_once(
            &runner(CaptureSandbox::with_error(SandboxError::SandboxTimeout)),
            "sleep 999",
        )
        .await;
        assert!(timeout.timed_out);
        assert_eq!(timeout.status, Some(124));
        assert_eq!(timeout.error.as_deref(), Some("cron_shell_timeout"));

        let cancel = run_once(
            &runner(CaptureSandbox::with_error(SandboxError::Cancelled)),
            "sleep 999",
        )
        .await;
        assert!(!cancel.timed_out);
        assert_eq!(cancel.error.as_deref(), Some("cancelled"));
    }

    #[test]
    fn the_request_helper_does_not_touch_the_command() {
        let request = shell_sandbox_request("  echo hi  ", Path::new("/data"));
        assert_eq!(request.argv[2], "  echo hi  ");
        assert_eq!(request.origin.as_str(), "cron");
        let _ = RootMode::Rw;
    }
}
