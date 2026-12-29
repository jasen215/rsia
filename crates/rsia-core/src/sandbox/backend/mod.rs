//! Backend command construction and execution (spec 53 §4.6).
//!
//! Each backend turns a validated ruleset and one request into the argv a
//! launcher receives. Construction is pure: nothing is spawned, and the only
//! host reads are metadata lookups the profiles need. [`SandboxHandle`] owns
//! execution: it creates the per-call private directory, runs the launcher,
//! maps its outcome, and removes the directory on every path.

use std::borrow::Cow;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_extension::{
    CallCtx, ProxyEndpoint, Sandbox, SandboxCaptureTotals, SandboxEnforcement, SandboxError,
    SandboxOutput, SandboxProcess, SandboxRequest, SeamFuture,
};
use rsia_protocol::SandboxMode;
use tokio::process::Command;

use crate::process::capture::CapturedStream;
use crate::process::exec::{self, ProcessError};

use super::bridge::{
    BRIDGE_FAILURE_EXIT, BRIDGE_PORT, BRIDGE_SOCKET_ENV, BRIDGE_SUBCOMMAND,
    stderr_has_bridge_prefix,
};
use super::classify::{Classified, classify};
use super::credential;
use super::env;
use super::git::{self, HostAuthor, HostAuthorProbe};
use super::launcher::{Launcher, Locator};
use super::platform::Platform;
use super::{
    BackendCapabilities, NetworkEgress, NetworkOutbound, RejectReason, RuleSet, SandboxBackend,
    SandboxConfig, SandboxDimensions, ScratchTmp,
};

pub mod bwrap;
pub mod seatbelt;

/// The sandbox temp path Bubblewrap binds each execution's private directory
/// onto. Seatbelt needs no mount, so it uses the host directory instead.
const EXEC_TMP: &str = bwrap::SELFTEST_TMP;

/// The protected-write view frozen at prepare time (spec 278 §4.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandleProtected {
    /// Digest of the turn's frozen protected set, compared at every launch.
    pub protected_fingerprint: String,
    /// The writable snapshot fingerprint the ruleset was compiled from.
    pub roots_fingerprint: String,
    /// The workspace generation the posture was checked against.
    pub workspace_generation: u64,
}

impl HandleProtected {
    #[must_use]
    pub(crate) fn with_roots_fingerprint(mut self, fingerprint: String) -> Self {
        self.roots_fingerprint = fingerprint;
        self
    }
}

/// Build the [`Sandbox`] a selected backend executes through.
///
/// The builder receives the launcher-independent ruleset a candidate must
/// enforce. A backend with no usable launcher, or one this build cannot wire,
/// returns a [`RejectReason`] and the probe records a `Rejected` attempt.
pub trait CandidateBuilder: Send + Sync {
    /// Build one candidate for `backend` under `ruleset`.
    ///
    /// # Errors
    ///
    /// Returns a [`RejectReason`] when the backend cannot be constructed.
    fn build(
        &self,
        backend: SandboxBackend,
        ruleset: &RuleSet,
        config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason>;
}

/// The production builder: resolve the launcher again, then build a handle.
pub struct SystemCandidateBuilder {
    /// The platform the launcher is validated against.
    pub platform: Platform,
    /// The working directory a launcher may not live under.
    pub workspace_cwd: PathBuf,
    /// Launcher resolution, shared with the cheap probe.
    pub locator: Arc<dyn Locator>,
    /// The instance data root; each execution gets a directory below it.
    pub data_root: PathBuf,
    /// The deadline for the launcher version check.
    pub probe_timeout_ms: u64,
    /// The `rsia` executable that runs the bridge supervisor, when the egress
    /// policy needs one.
    pub supervisor: Option<PathBuf>,
    /// The host identity probe every handle this builder creates uses.
    pub host_author: Arc<dyn HostAuthorProbe>,
    /// The host `gh` executable the credential listener queries, when one was
    /// resolved from the daemon's startup `PATH`.
    pub credential_gh: Option<PathBuf>,
    /// The turn's frozen protected-write view, attached to every handle this
    /// builder produces (spec 278 §4.1).
    pub(crate) protected: Option<HandleProtected>,
}

impl SystemCandidateBuilder {
    /// Attach the turn's frozen protected-write view to handles built by this
    /// builder.
    #[must_use]
    pub fn with_protected(mut self, protected: Option<HandleProtected>) -> Self {
        self.protected = protected;
        self
    }
}

impl CandidateBuilder for SystemCandidateBuilder {
    fn build(
        &self,
        backend: SandboxBackend,
        ruleset: &RuleSet,
        config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason> {
        let launcher = self.locator.locate(
            backend,
            self.platform,
            &self.workspace_cwd,
            self.probe_timeout_ms,
        )?;
        if backend == SandboxBackend::Bubblewrap
            && config.network_egress == NetworkEgress::Proxy
            && self.supervisor.is_none()
        {
            return Err(RejectReason {
                code: "proxy_bridge_unavailable",
                detail: "supervisor_missing".to_owned(),
            });
        }
        Ok(Arc::new(
            SandboxHandle::new(
                backend,
                dimensions_for(backend, config),
                Arc::new(ruleset.clone()),
                launcher,
                self.data_root.clone(),
                config,
                HandleSeams {
                    supervisor: self.supervisor.clone(),
                    host_author: self.host_author.clone(),
                    credential_gh: self.credential_gh.clone(),
                },
            )
            .with_protected(self.protected.clone()),
        ))
    }
}

/// The dimensions an executing backend reports (spec 53 §4.2).
///
/// The row is derived from the emitted argv or profile, never assumed:
/// Bubblewrap reports `Full` only when the network plan emits `--unshare-net`
/// and `--unshare-pid`; Seatbelt only when its allow profile grants no outbound
/// network. The configured `allow` policy removes those network guarantees, so
/// the row records the resulting `Unavailable` or `Partial` state instead.
pub(crate) fn dimensions_for(backend: SandboxBackend, config: &SandboxConfig) -> SandboxDimensions {
    SandboxDimensions::for_backend(backend, capabilities_for(backend, config))
}

/// The capabilities the backend's emitted argv or profile establishes.
fn capabilities_for(backend: SandboxBackend, config: &SandboxConfig) -> BackendCapabilities {
    let egress = config.network_egress;
    match backend {
        SandboxBackend::Bubblewrap => bwrap::capabilities(egress),
        SandboxBackend::Seatbelt => seatbelt::capabilities(egress),
        _ => BackendCapabilities {
            unshare_net: false,
            unshare_pid: false,
            network_outbound: NetworkOutbound::Isolated,
        },
    }
}

/// One selected backend, ready to execute commands.
pub struct SandboxHandle {
    /// The backend this handle executes through.
    pub backend: SandboxBackend,
    /// The measured dimensions the probe reports.
    pub dimensions: SandboxDimensions,
    /// The ruleset the backend enforces.
    pub ruleset: Arc<RuleSet>,
    /// The resolved launcher.
    pub launcher: Launcher,
    /// The instance data root that holds per-execution directories.
    pub data_root: PathBuf,
    /// Whether the sandbox policy permits IP egress.
    pub network_egress: NetworkEgress,
    /// Whether the proxy policy permits the child to bind loopback TCP.
    allow_local_bind: bool,
    /// Whether the profile grants the host scratch roots (spec 178).
    scratch_tmp: ScratchTmp,
    /// The `rsia` executable that runs the bridge supervisor, when one is
    /// needed.
    supervisor: Option<PathBuf>,
    /// The host identity probe one execution uses.
    host_author: Arc<dyn HostAuthorProbe>,
    /// The host `gh` executable the credential listener queries, when one was
    /// resolved.
    credential_gh: Option<PathBuf>,
    /// The turn's frozen protected-write view (spec 278 §4.1).
    protected: Option<HandleProtected>,
}

/// The non-policy seams a handle carries: the supervisor executable, the host
/// identity probe, and the host `gh` executable.
struct HandleSeams {
    supervisor: Option<PathBuf>,
    host_author: Arc<dyn HostAuthorProbe>,
    credential_gh: Option<PathBuf>,
}

/// One prepared launch: the private directory, its guards, and the child
/// environment, shared by one-shot execution and started processes.
struct PreparedLaunch {
    /// Declared first so the placeholders are removed before the directory.
    _synthetic_guard: Option<super::protected_fs::mount_plan::SyntheticGuard>,
    exec_dir: ExecDir,
    child_env: Vec<(String, String)>,
    protected_args: Option<Vec<String>>,
    /// Kept alive for the whole launch so git credentials keep forwarding.
    _credentials: Option<CredentialPlan>,
}

/// One execution's time and capture budget.
#[derive(Clone, Copy)]
struct ExecLimits {
    timeout_ms: u64,
    max_output_bytes: usize,
    grace_ms: u64,
}

/// One execution's credential client and the listener that backs it.
struct CredentialPlan {
    /// The finished `credential.helper` value the child receives.
    client: String,
    /// Keeps the listener alive for the execution; dropping it aborts.
    _forwarder: credential::CredentialForwarder,
}

/// The `PATH` a sandboxed execution was requested with.
///
/// The session's client value wins; otherwise the request's own environment
/// supplies it.
fn request_path(request: &SandboxRequest) -> Option<&str> {
    request
        .client_env
        .as_ref()
        .and_then(|env| env.path.as_deref())
        .or_else(|| {
            request
                .env
                .iter()
                .find(|(key, _)| key == "PATH")
                .map(|(_, value)| value.as_str())
        })
}

/// One process the handle starts: a launcher directly, or the supervisor that
/// hosts it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCommand {
    /// The executable to spawn.
    pub program: PathBuf,
    /// Its argv, without the program name.
    pub args: Vec<String>,
    /// The bridge socket that must travel in the supervisor's environment.
    pub bridge_socket: Option<String>,
}

impl SandboxHandle {
    /// Build a handle for `backend` from explicit parts.
    ///
    /// The egress policy, and the loopback bind grant that goes with it, are
    /// derived from `config` so the handle cannot carry a policy the
    /// configuration does not.
    fn new(
        backend: SandboxBackend,
        dimensions: SandboxDimensions,
        ruleset: Arc<RuleSet>,
        launcher: Launcher,
        data_root: PathBuf,
        config: &SandboxConfig,
        seams: HandleSeams,
    ) -> Self {
        let HandleSeams {
            supervisor,
            host_author,
            credential_gh,
        } = seams;
        Self {
            backend,
            dimensions,
            ruleset,
            launcher,
            data_root,
            network_egress: config.network_egress,
            allow_local_bind: config
                .policy
                .as_ref()
                .is_some_and(|policy| policy.allow_local_bind),
            scratch_tmp: config.scratch_tmp,
            supervisor,
            host_author,
            credential_gh,
            protected: None,
        }
    }

    /// Attach the turn's frozen protected view before first execution.
    #[must_use]
    pub fn with_protected(mut self, protected: Option<HandleProtected>) -> Self {
        self.protected = protected;
        self
    }

    /// Attach or clear the bridge supervisor. A test hook and the builder's
    /// only way to inject the resolved executable.
    #[doc(hidden)]
    #[must_use]
    pub fn with_supervisor(mut self, supervisor: Option<PathBuf>) -> Self {
        self.supervisor = supervisor;
        self
    }

    /// Attach the host identity probe. A test hook; production uses the
    /// service's probe.
    #[doc(hidden)]
    #[must_use]
    pub fn with_host_author_probe(mut self, probe: Arc<dyn HostAuthorProbe>) -> Self {
        self.host_author = probe;
        self
    }

    /// Attach the host `gh` executable. A test hook; production uses the
    /// daemon-resolved path.
    #[doc(hidden)]
    #[must_use]
    pub fn with_credential_gh(mut self, gh: Option<PathBuf>) -> Self {
        self.credential_gh = gh;
        self
    }

    /// Build a handle for a test against an explicit launcher and ruleset.
    ///
    /// The dimensions row is derived from `network_egress`, so a test that
    /// asserts the emitted argv also sees the matching capability row. Only
    /// `network_egress` affects that row today; every other field keeps
    /// [`SandboxConfig::default`].
    #[must_use]
    pub fn for_test(
        backend: SandboxBackend,
        launcher: Launcher,
        ruleset: RuleSet,
        data_root: PathBuf,
        network_egress: NetworkEgress,
    ) -> Self {
        let config = SandboxConfig {
            network_egress,
            ..SandboxConfig::default()
        };
        Self::new(
            backend,
            dimensions_for(backend, &config),
            Arc::new(ruleset),
            launcher,
            data_root,
            &config,
            HandleSeams {
                supervisor: None,
                host_author: Arc::new(git::NoHostAuthorProbe),
                credential_gh: None,
            },
        )
    }

    /// Build a handle for a test from an explicit configuration.
    #[must_use]
    pub fn for_test_with_config(
        backend: SandboxBackend,
        launcher: Launcher,
        ruleset: RuleSet,
        data_root: PathBuf,
        config: &SandboxConfig,
    ) -> Self {
        Self::new(
            backend,
            dimensions_for(backend, config),
            Arc::new(ruleset),
            launcher,
            data_root,
            config,
            HandleSeams {
                supervisor: None,
                host_author: Arc::new(git::NoHostAuthorProbe),
                credential_gh: None,
            },
        )
    }

    /// Create the private directory, run the launcher, and clean up.
    async fn run(
        &self,
        request: SandboxRequest,
        call_id: String,
        timeout_ms: u64,
        max_output_bytes: usize,
        grace_ms: u64,
        cancel: rsia_extension::CancelToken,
    ) -> Result<SandboxOutput, SandboxError> {
        let prepared = self.prepare_launch(&request, &call_id).await?;
        let limits = ExecLimits {
            timeout_ms,
            max_output_bytes,
            grace_ms,
        };
        self.launch(&request, prepared, limits, cancel).await
    }

    /// Prepare the private directory, its guards, and the child environment.
    ///
    /// Every launch path shares this sequence: the directory guard is armed
    /// before anything is written, protected-write mounts are frozen and
    /// guarded, the host git identity is written, credentials are planned, and
    /// the environment is sanitized.
    async fn prepare_launch(
        &self,
        request: &SandboxRequest,
        call_id: &str,
    ) -> Result<PreparedLaunch, SandboxError> {
        let exec_dir = super::writable::exec_base(&self.data_root).join(call_id);
        // Armed first: a failure after the directory exists must still remove it.
        let exec_dir = ExecDir(exec_dir);
        // Protected-write fail-closed sequence on Bubblewrap under a posture
        // (spec 278 §4.1, §5.2, §9); see [`Self::protected_mounts_for`].
        let (protected_args, synthetic_guard) =
            self.protected_mounts_for(request, &exec_dir.0, call_id)?;
        create_private_dir(&exec_dir.0).map_err(|error| {
            setup_failed(
                &exec_dir.0,
                &error,
                "could not create the private sandbox exec directory",
            )
        })?;
        // An agent identity must never receive the host identity, so the probe
        // is skipped entirely when one is set.
        let host_author = if request.git_author.is_some() {
            None
        } else {
            Some(self.host_author.probe(Path::new(&request.cwd)).await)
        };
        write_host_gitconfig(&exec_dir.0, host_author.as_ref()).map_err(|error| {
            setup_failed(&exec_dir.0, &error, "could not write the sandbox gitconfig")
        })?;
        let sandbox_tmp = self.sandbox_tmp(&exec_dir.0)?;
        let credentials = self.credential_plan(&exec_dir.0).await;
        let path = request_path(request);
        // The session's client PATH replaces any inherited value before the
        // sanitizer sees it. The sanitizer's redirects and passthrough table
        // still decide what else survives; only the value of PATH changes.
        let env_input = match path {
            None => Cow::Borrowed(request.env.as_slice()),
            Some(path) => {
                let mut patched = request.env.clone();
                patched.retain(|(key, _)| key != "PATH");
                patched.push(("PATH".to_owned(), path.to_owned()));
                Cow::Owned(patched)
            }
        };
        let mut child_env = env::sanitize_with_author(
            &env_input,
            &sandbox_tmp,
            self.child_proxy_endpoint(request),
            request.git_author.as_ref(),
            credentials.as_ref().map(|plan| plan.client.as_str()),
            None,
        );
        self.inject_gh_token(&mut child_env).await;
        Ok(PreparedLaunch {
            _synthetic_guard: synthetic_guard,
            exec_dir,
            child_env,
            protected_args,
            _credentials: credentials,
        })
    }

    /// Inject the host `gh` token as `GH_TOKEN` for this execution (spec 256).
    ///
    /// Runs only for `workspace_write` with a resolved host `gh`, independently
    /// of the 241 forwarder. The client's own `GH_TOKEN` was already removed by
    /// the sanitizer; the explicit retain-then-push keeps the key unique even if
    /// that ever changes.
    async fn inject_gh_token(&self, child_env: &mut Vec<(String, String)>) {
        if self.ruleset.mode != SandboxMode::WorkspaceWrite {
            return;
        }
        let Some(gh) = self.credential_gh.as_deref() else {
            return;
        };
        let (token, result) =
            credential::query_token(gh, "github.com", credential::TOKEN_TIMEOUT).await;
        tracing::info!(host = "github.com", result = result, "gh.token");
        if let Some(token) = token {
            child_env.retain(|(key, _)| key != "GH_TOKEN");
            child_env.push(("GH_TOKEN".to_owned(), token));
        }
    }

    /// The credential client this execution exposes, or `None`.
    ///
    /// Forwarding is derived, never configured: it requires `workspace_write`,
    /// a resolved `rsia` executable, and a socket path that fits
    /// `sun_path`. Every refusal logs one fixed reason and leaves the
    /// execution running with the plain git block.
    async fn credential_plan(&self, exec_dir: &Path) -> Option<CredentialPlan> {
        if self.ruleset.mode != SandboxMode::WorkspaceWrite {
            return None;
        }
        let Some(tool) = self.ruleset.tool.as_deref() else {
            tracing::info!(reason = "cli_missing", "git.credential.forward_disabled");
            return None;
        };
        if !tool.is_file() {
            tracing::info!(reason = "not_readable", "git.credential.forward_disabled");
            return None;
        }
        let socket = exec_dir.join(credential::SOCKET_NAME);
        if !super::socket::path_fits(&socket) {
            tracing::info!(reason = "path_too_long", "git.credential.forward_disabled");
            return None;
        }
        let Some(gh) = self.credential_gh.clone() else {
            tracing::info!(reason = "gh_missing", "git.credential.forward_disabled");
            return None;
        };
        let forwarder = match credential::spawn(&socket, gh).await {
            Ok(forwarder) => forwarder,
            Err(error) => {
                tracing::warn!(%error, "could not bind the credential socket");
                return None;
            }
        };
        Some(CredentialPlan {
            client: credential::helper_value(tool),
            _forwarder: forwarder,
        })
    }

    /// Run one launcher invocation and map its outcome.
    async fn launch(
        &self,
        request: &SandboxRequest,
        prepared: PreparedLaunch,
        limits: ExecLimits,
        cancel: rsia_extension::CancelToken,
    ) -> Result<SandboxOutput, SandboxError> {
        let ExecLimits {
            timeout_ms,
            max_output_bytes,
            grace_ms,
        } = limits;
        let parts = self.command_parts_with_plan(
            request,
            &prepared.exec_dir.0,
            &prepared.child_env,
            prepared.protected_args.as_deref(),
        )?;
        let mut command = Command::new(&parts.program);
        command
            .args(&parts.args)
            .current_dir(&request.cwd)
            .env_clear();
        if let Some(socket) = &parts.bridge_socket {
            command.env(BRIDGE_SOCKET_ENV, socket);
        }
        command
            .envs(prepared.child_env.iter().map(|(key, value)| (key, value)))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        let capture = exec::run(&mut command, timeout_ms, cancel, max_output_bytes, grace_ms)
            .await
            .map_err(map_process_error)?;
        if capture.timed_out {
            return Err(SandboxError::SandboxTimeout);
        }
        // `125` is the supervisor's reserved failure code. A payload can exit
        // `125` too, so only the fixed stderr prefix makes it a bridge fault.
        // spec 139.2 §3.2 and §4.4 fix the prefix and the exit code, not the line, and
        // a process-level wrapper can write ahead of the supervisor's output.
        if parts.bridge_socket.is_some()
            && capture.status == BRIDGE_FAILURE_EXIT
            && stderr_has_bridge_prefix(&capture.stderr.tail)
        {
            tracing::warn!(
                stage = "payload",
                status = capture.status,
                "bubblewrap bridge supervisor reported failure"
            );
            return Err(SandboxError::SandboxUnavailable);
        }
        if let Classified::RunnerFault { marker } =
            classify(self.backend, capture.status, &capture.stderr.tail)
        {
            tracing::warn!(
                stage = "payload",
                status = capture.status,
                marker,
                "sandbox runner fault classified from payload output"
            );
            return Err(SandboxError::SandboxUnavailable);
        }
        let totals = exact_capture_totals(&capture.stdout, &capture.stderr);
        let mut output =
            SandboxOutput::new(capture.status, capture.stdout.tail, capture.stderr.tail);
        if let Some(totals) = totals {
            output = output.with_capture(totals);
        }
        Ok(output)
    }

    /// The protected-write mounts and synthetic guard for one call.
    ///
    /// Fails closed on every disagreement: a carrier on a handle without the
    /// frozen view, a call without a carrier on a handle that froze one, a
    /// call-id or fingerprint mismatch, a launch-time symlink crossing, and
    /// a mount-plan or guard registration failure all refuse the call before
    /// spawn (spec 278 §9). Seatbelt enforces the same view with write-only
    /// profile denies rather than a mount plan. Host execution is unchanged.
    fn protected_mounts_for(
        &self,
        request: &SandboxRequest,
        exec_dir: &Path,
        call_id: &str,
    ) -> Result<
        (
            Option<Vec<String>>,
            Option<super::protected_fs::mount_plan::SyntheticGuard>,
        ),
        SandboxError,
    > {
        if !matches!(
            &self.backend,
            SandboxBackend::Bubblewrap | SandboxBackend::Seatbelt
        ) {
            return Ok((None, None));
        }
        let Some(carrier) = request.protected_write.as_ref() else {
            if self.protected.is_some() {
                // A workspace-bounded turn prepared this handle with a frozen
                // protected view; an execution that reaches Bubblewrap
                // without a carrier would run unmasked under a posture that
                // promises masking (spec 278 §11), so refuse instead of
                // degrading to zero masks.
                tracing::warn!(
                    stage = "policy",
                    call_id = %call_id,
                    "workspace-bounded handle received a call without a protected_write carrier"
                );
                return Err(SandboxError::SandboxUnavailable);
            }
            return Ok((None, None));
        };
        if carrier.call_id != call_id {
            tracing::warn!(
                stage = "policy",
                expected_call_id = %call_id,
                carrier_call_id = %carrier.call_id,
                "protected_write carrier call_id mismatch"
            );
            return Err(SandboxError::SandboxUnavailable);
        }
        let Some(handle_protected) = self.protected.as_ref() else {
            tracing::warn!(
                stage = "policy",
                call_id = %call_id,
                "protected_write carrier present on handle without frozen protected view"
            );
            return Err(SandboxError::SandboxUnavailable);
        };
        if carrier.roots_fingerprint != handle_protected.roots_fingerprint
            || carrier.workspace_generation != handle_protected.workspace_generation
            || carrier.protected_fingerprint != handle_protected.protected_fingerprint
        {
            tracing::warn!(
                stage = "policy",
                call_id = %call_id,
                "protected_write carrier fingerprint or generation mismatch with handle"
            );
            return Err(SandboxError::SandboxUnavailable);
        }
        // Launch-time re-check of every entry: a writable component swapped
        // into a symlink after the freeze still refuses the whole call
        // (spec 278 §4.3).
        for entry in &carrier.entries {
            let path = Path::new(&entry.path);
            if let Some(component) =
                super::protected_fs::policy::writable_symlink_component(path, &self.ruleset.write)
            {
                tracing::warn!(
                    stage = "policy",
                    call_id = %call_id,
                    path = %path.display(),
                    component = %component.display(),
                    "protected_write path crosses writable symlink at launch"
                );
                return Err(SandboxError::SandboxUnavailable);
            }
        }
        if self.backend != SandboxBackend::Bubblewrap {
            // Seatbelt projects the validated carrier as write-only profile
            // rules; only Bubblewrap needs mounts and placeholders.
            return Ok((None, None));
        }
        let plan = super::protected_fs::mount_plan::build(carrier, &self.ruleset.write).map_err(
            |error| {
                tracing::warn!(
                    stage = "mount",
                    call_id = %call_id,
                    %error,
                    "protected_write mount plan build failed"
                );
                SandboxError::SandboxUnavailable
            },
        )?;
        let super::protected_fs::mount_plan::MountPlan { args, placeholders } = plan;
        let guard = super::protected_fs::mount_plan::SyntheticGuard::new(placeholders, exec_dir)
            .map_err(|error| {
                tracing::warn!(
                    stage = "lifecycle",
                    call_id = %call_id,
                    %error,
                    "protected_write synthetic guard registration failed"
                );
                SandboxError::SandboxUnavailable
            })?;
        Ok((Some(args), Some(guard)))
    }

    /// The proxy endpoint the payload's environment names.
    ///
    /// A bridged bubblewrap execution reaches the fixed sandbox-side endpoint,
    /// not the host proxy's kernel-assigned port.
    fn child_proxy_endpoint(&self, request: &SandboxRequest) -> Option<ProxyEndpoint> {
        match (self.backend, self.network_egress) {
            (SandboxBackend::Bubblewrap, NetworkEgress::Proxy) => Some(ProxyEndpoint::new(
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                BRIDGE_PORT,
            )),
            _ => request.proxy,
        }
    }

    /// The path the child sees as its private directory.
    fn sandbox_tmp(&self, exec_dir: &Path) -> Result<PathBuf, SandboxError> {
        match self.backend {
            SandboxBackend::Bubblewrap => Ok(PathBuf::from(EXEC_TMP)),
            SandboxBackend::Seatbelt => Ok(exec_dir.to_path_buf()),
            _ => Err(SandboxError::SandboxUnavailable),
        }
    }

    /// The program and argv one execution starts.
    ///
    /// A bubblewrap `proxy` execution is wrapped in the hidden supervisor
    /// subcommand: the supervisor owns the network namespace and the listener,
    /// and bwrap shares them. The socket path travels in the supervisor's
    /// environment, never in argv.
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when a bridged execution is missing its
    /// supervisor or its socket path.
    pub fn command_parts(
        &self,
        request: &SandboxRequest,
        exec_dir: &Path,
        child_env: &[(String, String)],
    ) -> Result<SandboxCommand, SandboxError> {
        self.command_parts_with_plan(request, exec_dir, child_env, None)
    }

    /// The program and argv one execution starts, with optional protected-write
    /// mount arguments.
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when a bridged execution is missing its
    /// supervisor or its socket path.
    pub fn command_parts_with_plan(
        &self,
        request: &SandboxRequest,
        exec_dir: &Path,
        child_env: &[(String, String)],
        protected: Option<&[String]>,
    ) -> Result<SandboxCommand, SandboxError> {
        let args = self.backend_arguments_with_plan(request, exec_dir, child_env, protected)?;
        if self.backend != SandboxBackend::Bubblewrap || self.network_egress != NetworkEgress::Proxy
        {
            return Ok(SandboxCommand {
                program: self.launcher.path.clone(),
                args,
                bridge_socket: None,
            });
        }
        let socket = request
            .env
            .iter()
            .find(|(key, _)| key == BRIDGE_SOCKET_ENV)
            .map(|(_, value)| value.clone());
        let (Some(socket), Some(supervisor)) = (socket, self.supervisor.clone()) else {
            return Err(SandboxError::SandboxUnavailable);
        };
        let mut bridged = vec![
            BRIDGE_SUBCOMMAND.to_owned(),
            "--port".to_owned(),
            BRIDGE_PORT.to_string(),
            "--".to_owned(),
            self.launcher.path.to_string_lossy().into_owned(),
        ];
        bridged.extend(args);
        Ok(SandboxCommand {
            program: supervisor,
            args: bridged,
            bridge_socket: Some(socket),
        })
    }

    /// The launcher argv for this backend.
    ///
    /// `child_env` is the already sanitized environment, redirects included.
    /// Bubblewrap rebuilds the payload environment from `--setenv`, so it must
    /// receive the sanitized list as the request environment; otherwise the
    /// payload would see none of the redirects.
    /// The launcher argv for one execution request.
    ///
    /// Public so an integration test can assert the emitted argv without
    /// spawning a launcher.
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when the request and policy disagree, for
    /// example a proxy execution without an endpoint.
    pub fn backend_arguments(
        &self,
        request: &SandboxRequest,
        exec_dir: &Path,
        child_env: &[(String, String)],
    ) -> Result<Vec<String>, SandboxError> {
        self.backend_arguments_with_plan(request, exec_dir, child_env, None)
    }

    /// The launcher argv for this backend with optional protected-write mounts.
    ///
    /// Protected mounts are spliced after every deny mask and before `--chdir`,
    /// ahead of the per-call private temp bind so `TMPDIR` keeps winning
    /// (spec 278 §5.3).
    ///
    /// # Errors
    ///
    /// Returns `SandboxUnavailable` when the request and policy disagree, for
    /// example a proxy execution without an endpoint.
    pub fn backend_arguments_with_plan(
        &self,
        request: &SandboxRequest,
        exec_dir: &Path,
        child_env: &[(String, String)],
        protected: Option<&[String]>,
    ) -> Result<Vec<String>, SandboxError> {
        let egress = self.network_egress;
        match self.backend {
            SandboxBackend::Bubblewrap => {
                let mut sandboxed = request.clone();
                sandboxed.env = child_env.to_vec();
                let mut args =
                    bwrap::arguments(&self.launcher, &self.ruleset, &sandboxed, EXEC_TMP, egress);
                if let Some(protected) = protected {
                    bwrap::insert_protected_mounts(&mut args, protected);
                }
                bwrap::insert_exec_bind(&mut args, exec_dir, EXEC_TMP);
                Ok(args)
            }
            SandboxBackend::Seatbelt => {
                // Seatbelt has no mount namespace, so the private directory is
                // used at its host path and its profile allows that path.
                if egress == NetworkEgress::Proxy && request.proxy.is_none() {
                    return Err(SandboxError::SandboxUnavailable);
                }
                let host_tmp = exec_dir.to_string_lossy();
                let rendered = if let Some(plan) = request.protected_write.as_ref() {
                    seatbelt::write_protected_profile(
                        exec_dir,
                        &self.ruleset,
                        &host_tmp,
                        &seatbelt::ProfilePolicy {
                            egress,
                            proxy: request.proxy.as_ref(),
                            allow_local_bind: self.allow_local_bind,
                            scratch: self.scratch_tmp,
                        },
                        plan,
                    )
                } else {
                    seatbelt::write_profile(
                        exec_dir,
                        &self.ruleset,
                        &host_tmp,
                        egress,
                        request.proxy,
                        self.allow_local_bind,
                        self.scratch_tmp,
                    )
                };
                let profile = rendered.map_err(|error| {
                    tracing::warn!(
                        path = %exec_dir.display(),
                        %error,
                        "could not write the Seatbelt profile"
                    );
                    SandboxError::SandboxUnavailable
                })?;
                Ok(seatbelt::arguments(&profile.to_string_lossy(), request))
            }
            _ => Err(SandboxError::SandboxUnavailable),
        }
    }
}

impl Sandbox for SandboxHandle {
    fn execute(
        &self,
        req: SandboxRequest,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        let call_id = super::writable::exec_component(ctx.tool_call_id.as_ref());
        let timeout_ms = ctx.limits.timeout_ms;
        let max_output_bytes = ctx.limits.max_output_bytes;
        let grace_ms = ctx.limits.terminate_grace_ms;
        let cancel = ctx.cancel.clone();
        Box::pin(async move {
            self.run(req, call_id, timeout_ms, max_output_bytes, grace_ms, cancel)
                .await
        })
    }

    fn spawn(
        &self,
        req: SandboxRequest,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<Box<dyn SandboxProcess>, SandboxError>> {
        let call_id = super::writable::exec_component(ctx.tool_call_id.as_ref());
        Box::pin(async move {
            let prepared = self.prepare_launch(&req, &call_id).await?;
            let parts = self.command_parts_with_plan(
                &req,
                &prepared.exec_dir.0,
                &prepared.child_env,
                prepared.protected_args.as_deref(),
            )?;
            let mut command = std::process::Command::new(&parts.program);
            command.args(&parts.args).current_dir(&req.cwd).env_clear();
            if let Some(socket) = &parts.bridge_socket {
                command.env(BRIDGE_SOCKET_ENV, socket);
            }
            command
                .envs(prepared.child_env.iter().map(|(key, value)| (key, value)))
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped());
            let child = exec::spawn_std_command(&mut command).map_err(|error| {
                tracing::warn!(%error, "could not start a sandboxed session process");
                SandboxError::SandboxUnavailable
            })?;
            Ok(Box::new(SandboxChild {
                child,
                _prepared: prepared,
            }) as Box<dyn SandboxProcess>)
        })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        self.dimensions.enforcement()
    }
}

/// One started sandbox process, with the guards that keep its private
/// directory alive for as long as it runs.
struct SandboxChild {
    child: std::process::Child,
    _prepared: PreparedLaunch,
}

impl SandboxProcess for SandboxChild {
    fn pid(&self) -> Option<u32> {
        Some(self.child.id())
    }

    fn take_stdin(&mut self) -> Option<Box<dyn std::io::Write + Send>> {
        self.child
            .stdin
            .take()
            .map(|stdin| Box::new(stdin) as Box<dyn std::io::Write + Send>)
    }

    fn take_stdout(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        self.child
            .stdout
            .take()
            .map(|stdout| Box::new(stdout) as Box<dyn std::io::Read + Send>)
    }

    fn take_stderr(&mut self) -> Option<Box<dyn std::io::Read + Send>> {
        self.child
            .stderr
            .take()
            .map(|stderr| Box::new(stderr) as Box<dyn std::io::Read + Send>)
    }

    fn try_wait(&mut self) -> std::io::Result<Option<i32>> {
        self.child
            .try_wait()
            .map(|status| status.map(exec::status_code))
    }

    fn wait(&mut self) -> std::io::Result<i32> {
        self.child.wait().map(exec::status_code)
    }
}

/// Map a process failure onto the sandbox error a caller sees.
fn map_process_error(error: ProcessError) -> SandboxError {
    match error {
        ProcessError::Spawn { .. } | ProcessError::Io { .. } => SandboxError::SandboxUnavailable,
        ProcessError::Cancelled { .. } => SandboxError::Cancelled,
    }
}

/// Map a private-file setup failure onto the caller's sandbox error.
fn setup_failed(path: &Path, error: &std::io::Error, message: &str) -> SandboxError {
    tracing::warn!(path = %path.display(), %error, "{message}");
    SandboxError::SandboxUnavailable
}

/// Create `dir` and, on Unix, restrict it to the owner.
///
/// The directory holds `HOME`, the XDG redirects, and the host-identity
/// `$HOME/.gitconfig` when one is written, so another local user must not be
/// able to enter or list it.
pub(crate) fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Write the per-execution host git identity into `dir` when one exists.
///
/// The file is `0600` from the moment it exists: it is the child's
/// `$HOME/.gitconfig`, so another host user must not read or replace it
/// between writing and execution.
fn write_host_gitconfig(dir: &Path, author: Option<&HostAuthor>) -> std::io::Result<()> {
    use std::io::Write as _;

    let Some(contents) = author.and_then(git::gitconfig_contents) else {
        return Ok(());
    };
    let path = dir.join(".gitconfig");
    let mut file = open_private_file(&path, true)?;
    file.write_all(contents.as_bytes())
}

/// Open a file only the owner can read or write.
///
/// `create_new` is used for a name that may already exist from an earlier
/// execution, so a planted symlink cannot redirect the write.
pub(crate) fn open_private_file(path: &Path, create_new: bool) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    options.open(path)
}

/// Removes one private execution directory when it drops.
struct ExecDir(PathBuf);

impl Drop for ExecDir {
    fn drop(&mut self) {
        if let Err(error) = std::fs::remove_dir_all(&self.0)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            tracing::warn!(
                path = %self.0.display(),
                %error,
                "could not remove the private sandbox exec directory"
            );
        }
    }
}

/// Builds the reported counts only when both streams reached EOF.
///
/// Presence encodes that contract: if either stream stopped short of EOF its
/// count is inexact, so no facts are attached at all.
fn exact_capture_totals(
    stdout: &CapturedStream,
    stderr: &CapturedStream,
) -> Option<SandboxCaptureTotals> {
    if stdout.bytes_seen_exact && stderr.bytes_seen_exact {
        Some(SandboxCaptureTotals::new(stdout.total, stderr.total))
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sandbox::{DimensionState, LauncherKind, NetworkOutbound};
    use rsia_protocol::SandboxMode;

    fn ruleset() -> RuleSet {
        RuleSet {
            read: Vec::new(),
            write: Vec::new(),
            deny: Vec::new(),
            workspace_roots: Vec::new(),
            temp_root: PathBuf::from("/tmp"),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        }
    }

    #[tokio::test]
    async fn a_missing_gh_disables_forwarding() {
        let mut set = ruleset();
        set.tool = Some(PathBuf::from("/bin/sh"));
        let handle = SandboxHandle::for_test(
            SandboxBackend::Bubblewrap,
            Launcher {
                path: PathBuf::from("/usr/bin/bwrap"),
                kind: LauncherKind::Bubblewrap,
                version: Some("0.9.0".to_owned()),
            },
            set,
            PathBuf::from("/data"),
            NetworkEgress::Deny,
        );
        let dir = tempfile::tempdir().unwrap();
        assert!(handle.credential_plan(dir.path()).await.is_none());
    }

    #[test]
    fn the_bubblewrap_row_is_full_only_with_both_namespace_flags() {
        let emitted = bwrap::capabilities(NetworkEgress::Deny);
        assert!(emitted.unshare_net && emitted.unshare_pid);
        assert_eq!(
            dimensions_for(SandboxBackend::Bubblewrap, &SandboxConfig::default()),
            SandboxDimensions::full()
        );
        for (unshare_net, unshare_pid) in [(false, true), (true, false), (false, false)] {
            let dimensions = SandboxDimensions::for_backend(
                SandboxBackend::Bubblewrap,
                BackendCapabilities {
                    unshare_net,
                    unshare_pid,
                    network_outbound: NetworkOutbound::Isolated,
                },
            );
            assert_eq!(
                dimensions.files,
                DimensionState::Full,
                "{unshare_net} {unshare_pid}"
            );
            assert_eq!(dimensions.network, DimensionState::Unavailable);
            assert_eq!(dimensions.sockets, DimensionState::Unavailable);
            let process = if unshare_pid {
                DimensionState::Full
            } else {
                DimensionState::Unavailable
            };
            assert_eq!(dimensions.process, process);
            assert_eq!(
                dimensions.enforcement(),
                rsia_extension::SandboxEnforcement::Partial
            );
        }
    }

    #[test]
    fn the_seatbelt_row_is_full_without_an_ip_outbound_allow() {
        let emitted = seatbelt::capabilities(NetworkEgress::Deny);
        assert_eq!(
            emitted.network_outbound,
            NetworkOutbound::Isolated,
            "the MVP profile grants no network"
        );
        assert_eq!(
            dimensions_for(SandboxBackend::Seatbelt, &SandboxConfig::default()),
            SandboxDimensions::full()
        );
        let profile = seatbelt::profile(
            &ruleset(),
            EXEC_TMP,
            NetworkEgress::Deny,
            None,
            false,
            ScratchTmp::Deny,
        );
        assert!(
            !profile.contains("remote ip")
                && !profile.contains("local ip")
                && !profile.contains("network-inbound"),
            "the emitted profile must not grant IP access"
        );
        let degraded = SandboxDimensions::for_backend(
            SandboxBackend::Seatbelt,
            BackendCapabilities {
                unshare_net: false,
                unshare_pid: false,
                network_outbound: NetworkOutbound::IpOnly,
            },
        );
        assert_eq!(degraded.network, DimensionState::Partial);
        assert_eq!(degraded.sockets, DimensionState::Partial);
        assert_eq!(
            degraded.enforcement(),
            rsia_extension::SandboxEnforcement::Partial
        );
    }

    #[test]
    fn the_bubblewrap_row_keeps_process_isolation_when_network_is_not_unshared() {
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        assert_eq!(
            dimensions_for(SandboxBackend::Bubblewrap, &config),
            SandboxDimensions {
                files: DimensionState::Full,
                network: DimensionState::Unavailable,
                sockets: DimensionState::Unavailable,
                process: DimensionState::Full,
            }
        );
    }

    #[test]
    fn the_exec_dir_component_never_carries_a_separator_or_dot_segment() {
        for hostile in ["../../etc/passwd", "..", ".", "a/b", "/", "id\0"] {
            let component = super::super::writable::sanitize_component(hostile);
            assert!(
                component
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'),
                "{hostile:?} produced {component:?}"
            );
            assert!(!component.contains('/'), "{hostile:?}");
            assert!(!component.contains('.'), "{hostile:?}");
            assert_ne!(component, "..");
            assert_ne!(component, ".");
        }
    }

    #[test]
    fn the_exec_dir_component_encoding_is_injective() {
        assert_eq!(super::super::writable::sanitize_component("Ab-9"), "Ab-9");
        // `_` is encoded too, so a literal escape sequence cannot collide.
        assert_ne!(
            super::super::writable::sanitize_component("a/b"),
            super::super::writable::sanitize_component("a_2fb")
        );
        let ulid = rsia_protocol::ToolCallId::new().to_string();
        assert_eq!(super::super::writable::sanitize_component(&ulid), ulid);
    }

    #[test]
    fn bwrap_receives_the_sanitized_environment_as_setenv_pairs() {
        let handle = SandboxHandle::for_test(
            SandboxBackend::Bubblewrap,
            Launcher {
                path: PathBuf::from("/usr/bin/bwrap"),
                kind: LauncherKind::Bubblewrap,
                version: Some("0.9.0".to_owned()),
            },
            ruleset(),
            PathBuf::from("/data"),
            NetworkEgress::Deny,
        );
        let mut request = SandboxRequest::new(vec!["/bin/echo".to_owned()], "/");
        request.env = vec![("TMPDIR".to_owned(), "/host-tmp".to_owned())];
        let child_env = env::sanitize(&request.env, Path::new(EXEC_TMP), request.proxy);
        let args = handle
            .backend_arguments(&request, Path::new("/data/tmp/exec/1"), &child_env)
            .unwrap();
        let text = args.join("\n");
        for key in [
            "HOME",
            "TMPDIR",
            "XDG_CACHE_HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
        ] {
            assert!(
                text.contains(&format!("--setenv\n{key}\n/tmp/rsia-exec")),
                "{key} must reach the payload"
            );
        }
        assert!(!text.contains("/host-tmp"));
    }

    #[cfg(unix)]
    fn proxy_handle_with_script(body: &str) -> (tempfile::TempDir, SandboxHandle) {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let script = dir.path().join("supervisor");
        std::fs::write(&script, body).unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
        let handle = SandboxHandle::for_test(
            SandboxBackend::Bubblewrap,
            Launcher {
                path: PathBuf::from("/usr/bin/bwrap"),
                kind: LauncherKind::Bubblewrap,
                version: Some("0.9.0".to_owned()),
            },
            ruleset(),
            dir.path().to_path_buf(),
            NetworkEgress::Proxy,
        )
        .with_supervisor(Some(script));
        (dir, handle)
    }

    #[cfg(unix)]
    fn proxy_request() -> SandboxRequest {
        let mut request = SandboxRequest::new(vec!["/bin/true".to_owned()], "/");
        request.env = vec![(
            super::BRIDGE_SOCKET_ENV.to_owned(),
            "/tmp/rsia-bridge-test.sock".to_owned(),
        )];
        request
    }

    #[cfg(unix)]
    async fn execute(
        handle: &SandboxHandle,
        request: SandboxRequest,
    ) -> Result<SandboxOutput, SandboxError> {
        let limits = rsia_extension::Limits::new(2_000, 4096);
        let cancel = rsia_extension::CancelToken::new();
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        handle.execute(request, &ctx).await
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_prefixed_supervisor_failure_is_sandbox_unavailable() {
        let (_dir, handle) = proxy_handle_with_script(
            "#!/bin/sh\necho 'rsia-bridge: bind: Address already in use' >&2\nexit 125\n",
        );
        let error = execute(&handle, proxy_request()).await.unwrap_err();
        assert_eq!(error, SandboxError::SandboxUnavailable);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_payload_exit_125_without_the_prefix_is_a_command_failure() {
        let (_dir, handle) = proxy_handle_with_script("#!/bin/sh\nexit 125\n");
        let output = execute(&handle, proxy_request()).await.unwrap();
        assert_eq!(output.status, 125);
    }

    #[test]
    fn a_stream_that_was_not_fully_observed_withholds_the_counts() {
        let exact = crate::process::capture::StreamCapture::from_bytes(b"hi".to_vec(), 8);
        let missing = crate::process::capture::CapturedStream::unobserved();
        assert_eq!(
            exact_capture_totals(&exact, &exact),
            Some(SandboxCaptureTotals::new(2, 2))
        );
        assert_eq!(exact_capture_totals(&exact, &missing), None);
        assert_eq!(exact_capture_totals(&missing, &exact), None);
    }
}
