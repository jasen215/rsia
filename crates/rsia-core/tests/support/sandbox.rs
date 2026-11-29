//! Fixtures shared by the sandbox runtime acceptance tests.

use std::path::{Path, PathBuf};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::{Platform, PlatformInfo, SandboxConfig, SandboxPaths, SandboxService};
use rsia_protocol::{RootMode, SandboxMode};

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
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("workspace");
    let read_only = root.path().join("readonly");
    let data = root.path().join("data");
    std::fs::create_dir_all(&workspace).unwrap();
    std::fs::create_dir_all(&read_only).unwrap();
    std::fs::create_dir_all(data.join("tmp")).unwrap();
    std::fs::create_dir_all(data.join("run")).unwrap();
    std::fs::write(data.join("run/daemon.sock"), b"").unwrap();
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
    );
    Fixture {
        root,
        workspace,
        read_only,
        data,
        service,
    }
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

/// Probe the fixture and return the selected session.
pub async fn session(fixture: &Fixture, mode: SandboxMode) -> rsia_core::sandbox::SandboxSession {
    fixture
        .service
        .prepare(&roots(fixture), mode)
        .await
        .expect("probe")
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
    };
    let capture = TokioExecutor::new()
        .execute(
            ExecRequest {
                plan,
                capture_max_bytes: 64 * 1024,
            },
            rsia_extension::CancelToken::new(),
        )
        .await
        .unwrap();
    capture.status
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
    let standard = Path::new("/usr/bin").join(name);
    candidates.push(standard);
    if let Some(path) = std::env::var_os("PATH") {
        candidates.extend(std::env::split_paths(&path).map(|directory| directory.join(name)));
    }
    for candidate in candidates {
        if !candidate.is_file() || is_xcrun_stub(&candidate) {
            continue;
        }
        // The ruleset grants canonical roots, so execute the canonical path:
        // a version-manager directory such as `python/3.11` is often a
        // symlink whose target, not the link path, carries the allow.
        return std::fs::canonicalize(&candidate)
            .unwrap_or(candidate)
            .display()
            .to_string();
    }
    panic!(
        "{name} is required for the sandbox runtime acceptance tests; install {name} and put it on PATH"
    );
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
