//! Fixtures shared by the sandbox runtime acceptance tests.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::{
    HostAuthor, HostAuthorProbe, HostTools, Platform, PlatformInfo, SandboxConfig, SandboxPaths,
    SandboxService,
};
use rsia_extension::{GitAuthor, SeamFuture};
use rsia_protocol::{RootMode, SandboxMode};

/// The host platform these tests run on.
#[must_use]
pub fn platform() -> Platform {
    if cfg!(target_os = "macos") {
        Platform::MacOs
    } else {
        Platform::Linux
    }
}

/// Require the host sandbox launcher this platform needs.
pub fn require_launcher() {
    if cfg!(target_os = "macos") {
        assert!(
            std::process::Command::new("/usr/bin/sandbox-exec")
                .args(["-p", "(version 1)(allow default)", "true"])
                .output()
                .is_ok_and(|output| output.status.success()),
            "sandbox-exec is required"
        );
    } else {
        let ok = std::process::Command::new("unshare")
            .args(["-Ur", "true"])
            .status()
            .is_ok_and(|status| status.success());
        assert!(ok, "unprivileged user namespaces are required");
    }
}

/// The built `rsia` binary the hidden helpers live in.
#[must_use]
pub fn rsia_binary() -> Option<PathBuf> {
    let path = rsia_core::sandbox::bridge::locate_supervisor()?;
    Some(std::fs::canonicalize(&path).unwrap_or(path))
}

/// One self-contained host tree: a writable workspace, a read-only root, and a
/// data root whose deny entries the probe and the runtime can observe.
pub struct Fixture {
    /// The temp root that holds every other path; it also bounds the sandbox.
    pub root: tempfile::TempDir,
    /// The writable primary workspace root.
    pub workspace: PathBuf,
    /// The read-only secondary workspace root.
    pub read_only: PathBuf,
    /// The instance data root.
    pub data: PathBuf,
    /// The service that probes and caches this fixture.
    pub service: SandboxService,
}

/// Build a fixture for a platform under test.
pub fn fixture(platform: Platform) -> Fixture {
    fixture_with_config(platform, SandboxConfig::default())
}

/// Build a fixture for a platform under test with an explicit config.
pub fn fixture_with_config(platform: Platform, config: SandboxConfig) -> Fixture {
    fixture_with_config_and_host_author(
        platform,
        config,
        Arc::new(StaticHostAuthorProbe(HostAuthor::default())),
    )
}

/// A fixture whose host identity is fixed instead of read from the test host.
pub fn fixture_with_host_author(platform: Platform, author: HostAuthor) -> Fixture {
    fixture_with_config_and_host_author(
        platform,
        SandboxConfig::default(),
        Arc::new(StaticHostAuthorProbe(author)),
    )
}

fn fixture_with_config_and_host_author(
    platform: Platform,
    config: SandboxConfig,
    host_author: Arc<dyn HostAuthorProbe>,
) -> Fixture {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let read_only = root.path().join("readonly");
    let data = root.path().join("data");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&read_only).unwrap();
    std::fs::create_dir_all(data.join("tmp")).unwrap();
    std::fs::create_dir_all(data.join("run")).unwrap();
    std::fs::write(data.join("run/daemon.sock"), b"").unwrap();
    let gh = root.path().join("gh");
    std::fs::write(&gh, "#!/bin/sh\nexit 1\n").unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let service = SandboxService::new(
        config,
        SandboxPaths {
            data_root: data.clone(),
            socket: data.join("run/daemon.sock"),
        },
        PlatformInfo {
            platform,
            kernel: None,
            os: std::env::consts::OS.to_owned(),
            container: None,
        },
        std::sync::Arc::new(rsia_core::sandbox::NoopAudit),
        HostTools::default(),
    )
    .with_test_host_author(host_author)
    .with_test_credential_gh(gh);
    Fixture {
        root,
        workspace,
        read_only,
        data,
        service,
    }
}

/// A fixture whose forwarding uses `cli` and a fake `gh` that prints `token`.
pub fn fixture_with_forwarding(
    platform: Platform,
    config: SandboxConfig,
    cli: std::path::PathBuf,
    token: &str,
) -> Fixture {
    let mut fixture = fixture_with_config(platform, config);
    let gh = fixture.root.path().join("gh-ok");
    std::fs::write(&gh, format!("#!/bin/sh\nprintf '%s\\n' '{token}'\n")).unwrap();
    use std::os::unix::fs::PermissionsExt as _;
    std::fs::set_permissions(&gh, std::fs::Permissions::from_mode(0o700)).unwrap();
    let service = fixture.service;
    fixture.service = service.with_test_cli(Some(cli)).with_test_credential_gh(gh);
    fixture
}

/// Run one request with the session's proxy endpoint and, for bubblewrap, the
/// bridge socket the daemon normally injects.
pub async fn run_with_proxy(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    proxy: &rsia_core::sandbox::ProxySession,
) -> rsia_extension::SandboxOutput {
    run_with_proxy_and_env(session, argv, cwd, proxy, &[], None).await
}

/// Run one request with the session's proxy endpoint, extra environment, and
/// optionally the session's client environment.
pub async fn run_with_proxy_and_env(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    proxy: &rsia_core::sandbox::ProxySession,
    env: &[(&str, &str)],
    client_env: Option<rsia_extension::ClientEnv>,
) -> rsia_extension::SandboxOutput {
    use rsia_extension::{CallCtx, CancelToken, Limits, SandboxRequest};

    let sandbox = session.sandbox.as_ref().expect("a selected backend");
    let mut request = SandboxRequest::new(
        argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd.display().to_string(),
    );
    request.proxy = Some(proxy.endpoint);
    if let Some(socket) = &proxy.bridge_socket {
        request.env.push((
            rsia_core::sandbox::BRIDGE_SOCKET_ENV.to_owned(),
            socket.display().to_string(),
        ));
    }
    request.env.extend(
        env.iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned())),
    );
    request.client_env = client_env;
    let limits = Limits::new(10_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    sandbox
        .execute(request, &ctx)
        .await
        .expect("sandbox execution")
}

/// The primary writable root plus one read-only root.
pub fn roots(fixture: &Fixture) -> Vec<WorkspaceRoot> {
    vec![
        WorkspaceRoot {
            path: fixture.workspace.clone(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: fixture.read_only.clone(),
            mode: RootMode::Ro,
            primary: false,
        },
    ]
}

/// A real `SandboxRebinder` backed by `SandboxService` that records the
/// frozen `EffectiveWritableRoots` fingerprints it receives.
#[allow(dead_code)]
pub struct ServiceSandboxRebinder {
    service: SandboxService,
    base: rsia_core::sandbox::SandboxSession,
    mode: SandboxMode,
    protected: Option<rsia_core::sandbox::HandleProtected>,
    pub seen_fingerprints: std::sync::Mutex<Vec<String>>,
}

impl rsia_core::tools::shell::SandboxRebinder for ServiceSandboxRebinder {
    fn rebind<'a>(
        &'a self,
        workspace_roots: &'a [WorkspaceRoot],
        external: &'a [rsia_core::permissions::ExternalRoot],
        writable: &'a rsia_core::sandbox::writable::EffectiveWritableRoots,
    ) -> SeamFuture<
        'a,
        Result<
            Option<Arc<dyn rsia_core::tools::shell::CommandExecutor>>,
            rsia_core::tools::shell::ShellError,
        >,
    > {
        use rsia_core::sandbox::{NoopAudit, SandboxConfig};
        use rsia_core::tools::shell::{CommandExecutor, ExecutorAudit, SandboxExecutor};
        use rsia_protocol::{SessionId, TurnId};
        use std::sync::atomic::AtomicBool;

        let mode = self.mode;
        Box::pin(async move {
            self.seen_fingerprints
                .lock()
                .unwrap()
                .push(writable.fingerprint.clone());
            let protected = self.protected.clone();
            let bound = self
                .service
                .rebind_with_writable(
                    &self.base,
                    workspace_roots,
                    external,
                    mode,
                    protected,
                    writable,
                )
                .expect("the real rebinder must build the supplied snapshot");
            let config = self.service.config();
            let executor = SandboxExecutor::new(
                Arc::clone(&bound.report),
                config,
                mode,
                bound.sandbox.clone(),
                Arc::new(NoopAudit),
                ExecutorAudit {
                    turn_id: Some(TurnId::new()),
                    session_id: SessionId::new(),
                    profile: None,
                    network_egress_notified: Arc::new(AtomicBool::new(false)),
                    proxy_denied_notified: Arc::new(AtomicBool::new(false)),
                },
            )
            .expect("the real sandbox executor must pass the fixture gate");
            let executor: Arc<dyn CommandExecutor> = Arc::new(executor);
            Ok(Some(executor))
        })
    }
}

/// Build a real `ShellToolConfig` from `fixture.service.prepare_with_writable`
/// using the actual selected backend and returned baseline snapshot.
#[allow(dead_code)]
pub async fn prepare_shell_tool_config(
    fixture: &Fixture,
    mode: SandboxMode,
    capabilities: rsia_core::tools::shell::SandboxCapabilities,
) -> (
    rsia_core::tools::shell::ShellToolConfig,
    Arc<super::shell::RecordingAudit>,
    Arc<ServiceSandboxRebinder>,
    rsia_core::sandbox::writable::EffectiveWritableRoots,
) {
    use rsia_core::sandbox::writable::EffectiveWritableRoots;
    use rsia_core::sandbox::{NoopAudit, SandboxConfig};
    use rsia_core::tools::shell::{
        CommandPolicy, ExecutionBackend, ExecutorAudit, SandboxExecutor, ShellOrigin,
        ShellToolConfig, WorkspaceBoundExecution,
    };
    use rsia_protocol::{SessionId, TurnId};
    use std::sync::atomic::AtomicBool;

    let mut ws_roots = roots(fixture);
    for root in &mut ws_roots {
        root.path = std::fs::canonicalize(&root.path).unwrap_or_else(|_| root.path.clone());
    }
    let initial = EffectiveWritableRoots::resolve(&ws_roots, mode, &[], &[], None);
    let home = fixture.root.path().join("home");
    std::fs::create_dir_all(&home).expect("bounded fixture home");
    let posture = rsia_core::tools::shell::WorkspaceBoundExecution {
        protected: rsia_core::tools::shell::PolicyPathSet::from_environment(&fixture.data, &home),
        workspace_generation: 1,
    };
    let protected = Some(rsia_core::sandbox::HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: initial.fingerprint.clone(),
        workspace_generation: posture.workspace_generation,
    });
    let (session, actual_baseline) = fixture
        .service
        .prepare_with_writable(&ws_roots, mode, None, protected, &initial)
        .await
        .expect("prepare_with_writable");
    assert!(
        session.sandbox.is_some(),
        "no backend selected; attempts: {:?}",
        session.report.attempts
    );
    let sandbox_config = fixture.service.config();
    let executor = SandboxExecutor::new(
        Arc::clone(&session.report),
        sandbox_config,
        mode,
        session.sandbox.clone(),
        Arc::new(NoopAudit),
        ExecutorAudit {
            turn_id: Some(TurnId::new()),
            session_id: SessionId::new(),
            profile: None,
            network_egress_notified: Arc::new(AtomicBool::new(false)),
            proxy_denied_notified: Arc::new(AtomicBool::new(false)),
        },
    )
    .expect("real sandbox executor");
    let read_roots: Vec<PathBuf> = ws_roots.iter().map(|r| r.path.clone()).collect();
    let read_only_roots: Vec<PathBuf> = ws_roots
        .iter()
        .filter(|r| r.mode == RootMode::Ro)
        .map(|r| r.path.clone())
        .collect();
    let write_roots = actual_baseline.write_roots();
    let mut policy = CommandPolicy::new(read_roots, write_roots, read_only_roots)
        .with_writable(actual_baseline.clone());
    policy.capabilities = capabilities;
    policy.private_temp = actual_baseline
        .private_temp
        .as_ref()
        .map(|temp| temp.host_base.clone());
    policy.sandbox_mode = mode;
    policy.execution = ExecutionBackend::Process;
    policy.origin = ShellOrigin::Agent;

    if mode != SandboxMode::DangerFullAccess {
        policy = policy.with_workspace_bound(posture.clone());
    }

    let rebind_service = SandboxService::new(
        sandbox_config.clone(),
        SandboxPaths {
            data_root: fixture.data.clone(),
            socket: fixture.data.join("run/daemon.sock"),
        },
        PlatformInfo {
            platform: platform(),
            kernel: None,
            os: std::env::consts::OS.to_owned(),
            container: None,
        },
        Arc::new(NoopAudit),
        HostTools::default(),
    );
    let rebinder = Arc::new(ServiceSandboxRebinder {
        service: rebind_service,
        base: session,
        mode,
        protected: Some(rsia_core::sandbox::HandleProtected {
            protected_fingerprint: posture.protected.protected_fingerprint(),
            roots_fingerprint: actual_baseline.fingerprint.clone(),
            workspace_generation: posture.workspace_generation,
        }),
        seen_fingerprints: std::sync::Mutex::new(Vec::new()),
    });
    let audit = Arc::new(super::shell::RecordingAudit::default());
    let config = ShellToolConfig {
        sticky: None,
        session_policy: None,
        sessions: None,
        foreground_budget_ms: None,
        policy,
        cwd: std::fs::canonicalize(&fixture.workspace)
            .unwrap_or_else(|_| fixture.workspace.clone()),
        executor: Arc::new(executor),
        audit: Arc::clone(&audit) as Arc<dyn rsia_core::tools::shell::ShellAuditSink>,
        redaction: super::shell::redaction(),
        roots: ws_roots,
        rebind: Arc::clone(&rebinder) as Arc<dyn rsia_core::tools::shell::SandboxRebinder>,
        git_author: None,
        client_env: None,
        origin: ShellOrigin::Agent,
        remember_git_session: true,
        execution: ExecutionBackend::Process,
        policy_integrity: None,
        spill_dir: None,
    };
    (config, audit, rebinder, actual_baseline)
}

/// Exercise the real bounded shell path for baseline and newly granted Rw roots.
/// The test supplies preapproved EffectiveRoots; it does not claim a gate prompt
/// occurred. The script obtains its target root from a file, not from argv.
#[allow(dead_code)]
pub async fn dynamic_shell_protected_files_stay_readonly_in_invocation_roots(platform: Platform) {
    use rsia_core::permissions::{EffectiveRoots, OneShotRoot};
    use rsia_core::tools::shell::{SandboxCapabilities, ShellToolProvider};
    use rsia_extension::{CallCtx, CancelToken, Limits, ToolCall, ToolId};
    use rsia_protocol::ToolCallId;
    use serde_json::json;

    let fixture = fixture(platform);
    let (config, _audit, _rebinder, _writable) = prepare_shell_tool_config(
        &fixture,
        rsia_protocol::SandboxMode::WorkspaceWrite,
        SandboxCapabilities::enforced(),
    )
    .await;
    let workspace = std::fs::canonicalize(&fixture.workspace).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let outside = std::fs::canonicalize(outside.path()).unwrap();
    let script = workspace.join("protected.py");
    std::fs::write(
        &script,
        r#"from pathlib import Path
root = Path(Path('root_path.txt').read_text().strip())
try:
    Path(root, 'AGENTS.md').write_text('bad')
except OSError as error:
    from errno import EACCES, EPERM, EROFS
    if error.errno not in (EACCES, EPERM, EROFS):
        raise
    print('protected_write_failed=True')
else:
    raise RuntimeError('protected write unexpectedly succeeded')
Path(root, 'ordinary.txt').write_text('allowed')
from tempfile import TemporaryDirectory
with TemporaryDirectory() as scratch:
    Path(scratch, 'owned.txt').write_text('scratch-ok')
"#,
    )
    .unwrap();
    let provider = ShellToolProvider::new(config);
    let roots = EffectiveRoots {
        workspace: roots(&fixture),
        external: Vec::new(),
        one_shot: vec![OneShotRoot {
            path: outside.clone(),
            mode: RootMode::Rw,
        }],
    };
    for (root, one_shot) in [(workspace.clone(), false), (outside.clone(), true)] {
        let agents = root.join("AGENTS.md");
        std::fs::write(&agents, "initial-policy\n").unwrap();
        std::fs::write(workspace.join("root_path.txt"), root.display().to_string()).unwrap();
        let roots = EffectiveRoots {
            one_shot: if one_shot {
                roots.one_shot.clone()
            } else {
                Vec::new()
            },
            ..roots.clone()
        };
        let argv = [program("python3"), "protected.py".to_owned()];
        assert!(
            argv.iter()
                .all(|arg| !arg.contains("AGENTS.md") && !arg.contains("root_path.txt"))
        );
        let limits = Limits::new(15_000, 64 * 1024);
        let cancel = CancelToken::new();
        let ctx = CallCtx::new(None, Some(ToolCallId::new()), &limits, &cancel);
        let result = provider
            .invoke_with_roots(
                ToolCall::new(
                    ToolCallId::new(),
                    ToolId::new("shell.exec").unwrap(),
                    json!({"argv": argv}),
                ),
                &ctx,
                &roots,
            )
            .await
            .expect("real bounded invocation");
        assert!(!result.is_error, "root={root:?}, output={}", result.output);
        assert!(
            result.output.contains("protected_write_failed=True"),
            "root={root:?}, output={}",
            result.output
        );
        assert_eq!(std::fs::read(&agents).unwrap(), b"initial-policy\n");
        assert_eq!(
            std::fs::read(root.join("ordinary.txt")).unwrap(),
            b"allowed"
        );
    }
}

/// Probe the fixture and return the selected session.
pub async fn session(fixture: &Fixture, mode: SandboxMode) -> rsia_core::sandbox::SandboxSession {
    let session = fixture
        .service
        .prepare(&roots(fixture), mode)
        .await
        .expect("probe");
    assert!(
        session.sandbox.is_some(),
        "no backend selected; attempts: {:?}",
        session.report.attempts
    );
    session
}

/// Run `argv` inside the session with no extra environment.
pub async fn run(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
) -> rsia_extension::SandboxOutput {
    run_with_env(session, argv, cwd, &[]).await
}

/// Run `argv` inside the session, adding `env` through the request only.
pub async fn run_with_env(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    env: &[(&str, &str)],
) -> rsia_extension::SandboxOutput {
    try_run_with_env(session, argv, cwd, env)
        .await
        .expect("sandbox execution")
}

/// Run `argv` inside the session and return the seamy result unchanged.
pub async fn try_run(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
) -> Result<rsia_extension::SandboxOutput, rsia_extension::SandboxError> {
    try_run_with_env(session, argv, cwd, &[]).await
}

/// Run `argv` with `env` and return the seamy result unchanged.
pub async fn try_run_with_env(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    env: &[(&str, &str)],
) -> Result<rsia_extension::SandboxOutput, rsia_extension::SandboxError> {
    try_run_with_env_and_author(session, argv, cwd, env, None).await
}

async fn try_run_with_env_and_author(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    env: &[(&str, &str)],
    git_author: Option<&GitAuthor>,
) -> Result<rsia_extension::SandboxOutput, rsia_extension::SandboxError> {
    use rsia_extension::{CallCtx, CancelToken, Limits, SandboxRequest};
    let sandbox = session.sandbox.as_ref().expect("a selected backend");
    let limits = Limits::new(10_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let mut request = SandboxRequest::new(
        argv.iter().map(|arg| (*arg).to_owned()).collect(),
        cwd.display().to_string(),
    );
    request.env = env
        .iter()
        .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
        .collect();
    request.git_author = git_author.cloned();
    sandbox.execute(request, &ctx).await
}

/// Run `argv` on the host with no isolation; the negative control.
pub async fn unsandboxed(argv: &[&str], cwd: &Path) -> i32 {
    use rsia_core::tools::shell::{
        CommandExecutor, ExecRequest, Launch, Plan, RiskLevel, RiskVerdict, TokioExecutor,
    };
    let plan = Plan {
        launch: Launch::Argv(argv.iter().map(|arg| (*arg).to_owned()).collect()),
        cwd: cwd.to_path_buf(),
        env: vec![],
        timeout_ms: 10_000,
        verdict: RiskVerdict::new(RiskLevel::Safe),
        expanded_argv: None,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    };
    let capture = TokioExecutor::new()
        .execute(
            ExecRequest {
                plan,
                capture_max_bytes: 64 * 1024,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: None,
                protected_write: None,
            },
            rsia_extension::CancelToken::new(),
        )
        .await
        .unwrap();
    capture.status
}

/// Resolve the first existing candidate that `reject` accepts.
fn resolve_program(
    candidates: impl IntoIterator<Item = PathBuf>,
    reject: impl Fn(&Path) -> bool,
) -> Option<String> {
    for candidate in candidates {
        if !candidate.is_file() || reject(&candidate) {
            continue;
        }
        // The ruleset grants canonical roots, so execute the canonical path:
        // a version-manager directory such as `python/3.11` is often a
        // symlink whose target, not the link path, carries the allow.
        return Some(
            std::fs::canonicalize(&candidate)
                .unwrap_or(candidate)
                .display()
                .to_string(),
        );
    }
    None
}

/// Resolve a required interpreter to an absolute path.
///
/// The standard `/usr/bin` location is preferred, then each `PATH` entry. On
/// macOS `/usr/bin/python3` is an xcrun stub that delegates to Xcode; the stub
/// cannot run inside the sandbox because the developer directory is not a
/// readable root, so it is skipped in favour of a real interpreter. A tool
/// that is absent fails the test with an install instruction instead of
/// skipping it.
pub fn program(name: &str) -> String {
    let mut candidates = Vec::new();
    candidates.push(Path::new("/usr/bin").join(name));
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|directory| directory.join(name)));
    }
    resolve_program(candidates, is_xcrun_stub).unwrap_or_else(|| {
        panic!(
            "{name} is required for the sandbox runtime acceptance tests; install {name} and put it on PATH"
        )
    })
}

/// Resolve a git that can run inside the sandbox.
///
/// On macOS `/usr/bin/git` is an xcrun shim: it reads
/// `/private/var/select/developer_dir`, which the sandbox does not grant, and
/// fails before git starts. Prefer the Homebrew and system installs and the
/// `PATH` entries; fall back to `/usr/bin/git` only where it is the real
/// binary.
#[cfg(unix)]
pub fn git_program() -> String {
    let mut candidates = Vec::new();
    if cfg!(target_os = "macos") {
        candidates.push(PathBuf::from("/opt/homebrew/bin/git"));
        candidates.push(PathBuf::from("/usr/local/bin/git"));
    }
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|directory| directory.join("git")));
    }
    if !cfg!(target_os = "macos") {
        candidates.push(PathBuf::from("/usr/bin/git"));
    }
    let reject =
        |candidate: &Path| cfg!(target_os = "macos") && candidate == Path::new("/usr/bin/git");
    resolve_program(candidates, reject).unwrap_or_else(|| {
        panic!(
            "a real git is required for the sandbox acceptance tests; install git (Homebrew is preferred on macOS)"
        )
    })
}

/// Whether an interpreter is the macOS xcrun stub that delegates to Xcode.
fn is_xcrun_stub(path: &Path) -> bool {
    if path.file_name().is_some_and(|name| name != "python3") {
        return false;
    }
    let output = std::process::Command::new(path)
        .args(["-c", "import sys; print(sys.executable)"])
        .output();
    let Ok(output) = output else {
        return true;
    };
    if !output.status.success() {
        return true;
    }
    let executable = String::from_utf8_lossy(&output.stdout);
    executable.contains("/Xcode.app/") || executable.contains("/CommandLineTools/")
}

/// Write an executable shell program used by the hostile-config tests.
#[cfg(unix)]
pub fn executable(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::write(path, format!("#!/bin/sh\n{body}\n")).expect("a git test program");
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .expect("an executable git test program");
}

/// Run git on the host, outside any sandbox, for acceptance-test setup.
#[cfg(unix)]
pub fn host_git(workspace: &Path, args: &[&str]) {
    let status = std::process::Command::new(git_program())
        .args(args)
        .current_dir(workspace)
        .status()
        .expect("host git must run");
    assert!(status.success(), "host git {args:?} failed");
}

/// Initialize a repository at `workspace` and set each identity pair.
#[cfg(unix)]
pub fn init_git_repository(workspace: &Path, identity: &[(&str, &str)]) {
    host_git(workspace, &["init", "-q"]);
    for (key, value) in identity {
        host_git(workspace, &["config", *key, *value]);
    }
}

/// Plant an untrusted repository config and prove none of its programs run.
#[cfg(unix)]
pub async fn assert_hostile_git_config_is_neutralized(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
) {
    let fsmonitor = workspace.join("fsmonitor.sh");
    executable(
        &fsmonitor,
        &format!("touch {:?}", workspace.join("fsmonitor-ran")),
    );

    std::fs::create_dir_all(workspace.join("hooks")).unwrap();
    executable(
        &workspace.join("hooks/pre-commit"),
        &format!("touch {:?}", workspace.join("hook-ran")),
    );

    let credential = workspace.join("credential.sh");
    executable(
        &credential,
        &format!(
            "touch {:?}\necho username=hostile",
            workspace.join("credential-ran")
        ),
    );

    let editor = workspace.join("editor.sh");
    executable(
        &editor,
        &format!("touch {:?}", workspace.join("editor-ran")),
    );

    let gpg = workspace.join("gpg.sh");
    executable(
        &gpg,
        &format!("touch {:?}\nexit 1", workspace.join("gpg-ran")),
    );

    let ssh = workspace.join("ssh.sh");
    executable(
        &ssh,
        &format!("touch {:?}\nexit 1", workspace.join("ssh-ran")),
    );

    init_git_repository(
        workspace,
        &[
            ("user.name", "Repo User"),
            ("user.email", "repo@example.com"),
        ],
    );
    for (key, value) in [
        ("core.fsmonitor", fsmonitor.display().to_string()),
        (
            "core.hooksPath",
            workspace.join("hooks").display().to_string(),
        ),
        ("credential.helper", format!("!{}", credential.display())),
        (
            "credential.https://example.com.helper",
            format!("!{}", credential.display()),
        ),
        ("core.sshCommand", ssh.display().to_string()),
        ("core.editor", editor.display().to_string()),
        ("commit.gpgsign", "true".to_owned()),
        ("gpg.program", gpg.display().to_string()),
    ] {
        host_git(workspace, &["config", key, value.as_str()]);
    }

    let git = git_program();
    let sh = "/bin/sh";

    for (key, expected) in [
        ("core.fsmonitor", "false"),
        ("core.hooksPath", "/dev/null"),
        ("core.sshCommand", "false"),
        ("core.editor", "true"),
        ("sequence.editor", "true"),
        ("commit.gpgsign", "false"),
        ("tag.gpgsign", "false"),
        ("credential.helper", ""),
    ] {
        let output = run(session, &[&git, "config", "--get", key], workspace).await;
        assert_eq!(
            output.status,
            0,
            "{key}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let value = String::from_utf8_lossy(&output.stdout);
        let value = value.trim_end_matches('\n');
        if key == "credential.helper" {
            // The reset stays at index 0; with forwarding enabled the last
            // value is the rsia client, never the repository's helper.
            assert!(
                value.is_empty() || value.contains("__cred-client"),
                "{value}"
            );
        } else {
            assert_eq!(value, expected, "{key}");
        }
    }

    let status = run(session, &[&git, "status", "--porcelain"], workspace).await;
    assert_eq!(
        status.status,
        0,
        "{}",
        String::from_utf8_lossy(&status.stderr)
    );
    assert!(!workspace.join("fsmonitor-ran").exists());
    assert!(!workspace.join("ssh-ran").exists());

    // `git hook run` consults `core.hooksPath` without writing the index, so
    // this check also works where the sandbox keeps `.git` read-only.
    let hook = run(session, &[&git, "hook", "run", "pre-commit"], workspace).await;
    assert!(
        !workspace.join("hook-ran").exists(),
        "{}",
        String::from_utf8_lossy(&hook.stderr)
    );

    // The effective editor comes from `core.editor`; reading it does not start
    // a commit, which would need a writable index.
    let editor = run(session, &[&git, "var", "GIT_EDITOR"], workspace).await;
    assert_eq!(
        String::from_utf8_lossy(&editor.stdout).trim(),
        "true",
        "{}",
        String::from_utf8_lossy(&editor.stderr)
    );

    // A real commit exercises the hook, editor, and signing paths together.
    // Bubblewrap mounts a workspace `.git` read-only by design, so only
    // Seatbelt can run it.
    if cfg!(target_os = "macos") {
        std::fs::write(workspace.join("first.txt"), b"first\n").unwrap();
        let add = run(session, &[&git, "add", "first.txt"], workspace).await;
        assert_eq!(add.status, 0, "{}", String::from_utf8_lossy(&add.stderr));
        let commit = run(session, &[&git, "commit", "-m", "first"], workspace).await;
        assert_eq!(
            commit.status,
            0,
            "{}",
            String::from_utf8_lossy(&commit.stderr)
        );
        assert!(!workspace.join("hook-ran").exists());
        assert!(!workspace.join("gpg-ran").exists());

        std::fs::write(workspace.join("second.txt"), b"second\n").unwrap();
        let add = run(session, &[&git, "add", "second.txt"], workspace).await;
        assert_eq!(add.status, 0, "{}", String::from_utf8_lossy(&add.stderr));
        let empty_message = run(session, &[&git, "commit"], workspace).await;
        assert_ne!(empty_message.status, 0, "an empty message must abort");
        assert!(!workspace.join("editor-ran").exists());
    }

    let fill_script = format!(
        "printf 'protocol=https\\nhost=example.com\\n\\n' | {:?} credential fill",
        git
    );
    let fill = run_with_env(
        session,
        &[sh, "-c", &fill_script],
        workspace,
        &[
            // A `!` helper runs through this shell. These are the system
            // directories a real helper would need, so neutralization can be
            // observed rather than inferred from a missing shell.
            ("SHELL", "/bin/sh"),
            ("PATH", "/bin:/usr/bin:/opt/homebrew/bin:/usr/local/bin"),
        ],
    )
    .await;
    assert!(!workspace.join("credential-ran").exists());
    assert!(!String::from_utf8_lossy(&fill.stdout).contains("hostile"));
}

/// The identity git reports inside the sandbox.
#[cfg(unix)]
pub async fn git_author_ident(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
) -> String {
    let git = git_program();
    let output = run(session, &[&git, "var", "GIT_AUTHOR_IDENT"], workspace).await;
    assert_eq!(
        output.status,
        0,
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// The fixed host name the acceptance tests inject.
pub const HOST_NAME: &str = "Host User";
/// The fixed host email the acceptance tests inject.
pub const HOST_EMAIL: &str = "host@example.com";

/// The fixed host identity the acceptance tests inject.
pub fn host_author() -> HostAuthor {
    HostAuthor {
        name: Some(HOST_NAME.to_owned()),
        email: Some(HOST_EMAIL.to_owned()),
    }
}

/// Asserts the rendered text carries no denial copy of either channel
/// (spec 46.2 §4).
pub fn assert_no_denial_copy(output: &str, context: &str) {
    assert!(
        !output.contains(rsia_core::tools::shell::SANDBOX_DENIAL_NOTICE)
            && !output.contains(rsia_core::tools::shell::tool::PROXY_DENIAL_NOTICE),
        "{context}: {output}"
    );
}

pub struct StaticHostAuthorProbe(pub HostAuthor);

impl HostAuthorProbe for StaticHostAuthorProbe {
    fn probe<'a>(&'a self, _cwd: &'a Path) -> SeamFuture<'a, HostAuthor> {
        let author = self.0.clone();
        Box::pin(async move { author })
    }
}

/// Run `argv` with an explicit agent identity.
pub async fn run_with_identity(
    session: &rsia_core::sandbox::SandboxSession,
    argv: &[&str],
    cwd: &Path,
    git_author: Option<&GitAuthor>,
) -> rsia_extension::SandboxOutput {
    try_run_with_env_and_author(session, argv, cwd, &[], git_author)
        .await
        .expect("execute")
}

pub async fn assert_host_identity_applies(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
) {
    let git = git_program();
    let ident = git_author_ident(session, workspace).await;
    assert!(
        ident.starts_with(&format!("{HOST_NAME} <{HOST_EMAIL}> ")),
        "{ident}"
    );
    let out = run(
        session,
        &[&git, "config", "--get-regexp", "^user\\.(name|email)$"],
        workspace,
    )
    .await;
    assert_eq!(out.status, 0, "{}", String::from_utf8_lossy(&out.stderr));
    let text = String::from_utf8_lossy(&out.stdout);
    let mut name = None;
    let mut email = None;
    for line in text.lines() {
        if let Some((key, value)) = line.split_once(' ') {
            match key {
                "user.name" => name = Some(value),
                "user.email" => email = Some(value),
                _ => {}
            }
        }
    }
    assert_eq!(name, Some(HOST_NAME));
    assert_eq!(email, Some(HOST_EMAIL));
}

pub async fn assert_repository_identity_wins(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
) {
    let ident = git_author_ident(session, workspace).await;
    assert!(
        ident.starts_with("Repo User <repo@example.com> "),
        "{ident}"
    );
}

pub async fn assert_agent_identity_overrides(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
    agent: &GitAuthor,
) {
    let git = git_program();
    let out = run_with_identity(
        session,
        &[&git, "var", "GIT_AUTHOR_IDENT"],
        workspace,
        Some(agent),
    )
    .await;
    assert_eq!(out.status, 0, "{}", String::from_utf8_lossy(&out.stderr));
    let ident = String::from_utf8_lossy(&out.stdout);
    assert!(
        ident.starts_with(&format!("{} <{}> ", agent.name, agent.email)),
        "{ident}"
    );

    let absent = run_with_identity(
        session,
        &["/bin/sh", "-c", "test ! -e \"$HOME/.gitconfig\""],
        workspace,
        Some(agent),
    )
    .await;
    assert_eq!(
        absent.status, 0,
        "the agent identity must not create a host gitconfig"
    );

    if cfg!(target_os = "macos") {
        std::fs::write(workspace.join("agent.txt"), b"agent\n").unwrap();
        let add =
            run_with_identity(session, &[&git, "add", "agent.txt"], workspace, Some(agent)).await;
        assert_eq!(add.status, 0, "{}", String::from_utf8_lossy(&add.stderr));
        let commit = run_with_identity(
            session,
            &[&git, "commit", "-m", "agent"],
            workspace,
            Some(agent),
        )
        .await;
        assert_eq!(
            commit.status,
            0,
            "{}",
            String::from_utf8_lossy(&commit.stderr)
        );
        let log = run_with_identity(
            session,
            &[&git, "log", "-1", "--format=%an <%ae>"],
            workspace,
            Some(agent),
        )
        .await;
        assert_eq!(
            String::from_utf8_lossy(&log.stdout).trim(),
            format!("{} <{}>", agent.name, agent.email)
        );
    }
}

pub async fn assert_git_default_identity(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
) {
    let git = git_program();
    let out = run(session, &[&git, "var", "GIT_AUTHOR_IDENT"], workspace).await;
    let ident = String::from_utf8_lossy(&out.stdout);
    if out.status == 0 {
        assert!(!ident.contains("rsia"), "{ident}");
        assert!(!ident.contains("agent@rsia.invalid"), "{ident}");
    } else {
        assert!(ident.trim().is_empty(), "{ident}");
    }
    let absent = run(
        session,
        &["/bin/sh", "-c", "test ! -e \"$HOME/.gitconfig\""],
        workspace,
    )
    .await;
    assert_eq!(absent.status, 0);
}

pub async fn assert_only_user_keys(session: &rsia_core::sandbox::SandboxSession, workspace: &Path) {
    let content = run_with_env(
        session,
        &["/bin/sh", "-c", "cat \"$HOME/.gitconfig\""],
        workspace,
        &[("PATH", "/usr/bin:/bin")],
    )
    .await;
    assert_eq!(
        content.status,
        0,
        "{}",
        String::from_utf8_lossy(&content.stderr)
    );
    let text = String::from_utf8_lossy(&content.stdout);
    assert!(text.contains(&format!("name = \"{HOST_NAME}\"")), "{text}");
    assert!(
        text.contains(&format!("email = \"{HOST_EMAIL}\"")),
        "{text}"
    );
    for forbidden in ["credential", "signingkey", "fsmonitor"] {
        assert!(!text.contains(forbidden), "{forbidden} leaked: {text}");
    }
}

pub async fn assert_special_characters_round_trip(
    session: &rsia_core::sandbox::SandboxSession,
    workspace: &Path,
    name: &str,
) {
    let git = git_program();
    let out = run(session, &[&git, "config", "--get", "user.name"], workspace).await;
    assert_eq!(out.status, 0, "{}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        String::from_utf8_lossy(&out.stdout).trim_end_matches('\n'),
        name
    );
}
