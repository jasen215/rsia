//! The process spawn seam: host children, the sandbox default, and refusal
//! (spec 52.1 §3 rule 5, Task 2).

use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use rsia_core::process::identity::IdentityRegistry;
use rsia_core::process::lifecycle;
use rsia_core::sandbox::{
    AttemptOutcome, BackendPreference, BridgeFacts, DimensionState, NetworkEgress, ProbeAttempt,
    ProbeReport, SandboxBackend, SandboxConfig, SandboxDimensions,
};
use rsia_core::tools::shell::{
    CommandExecutor, ExecRequest, ExecutorAudit, HostExecutor, Launch, Plan, RiskLevel,
    RiskVerdict, SIGTERM_GRACE_MS, SandboxExecutor, ShellError, TokioExecutor,
};
use rsia_extension::{
    CallCtx, CancelToken, Limits, Sandbox, SandboxEnforcement, SandboxError, SandboxOutput,
    SandboxProcess, SandboxRequest, SeamFuture,
};
use rsia_protocol::{SandboxMode, SessionId, Timestamp, TurnId};
use std::sync::atomic::AtomicBool;

fn plan(launch: Launch, env: Vec<(String, String)>) -> Plan {
    Plan {
        launch,
        cwd: std::env::temp_dir(),
        env,
        timeout_ms: 5_000,
        verdict: RiskVerdict::new(RiskLevel::Safe),
        expanded_argv: None,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    }
}

fn sh(command: &str, env: Vec<(String, String)>) -> Plan {
    plan(
        Launch::Shell {
            shell: PathBuf::from("/bin/sh"),
            command: command.to_owned(),
        },
        env,
    )
}

fn path_env() -> Vec<(String, String)> {
    vec![(
        "PATH".to_owned(),
        "/usr/bin:/bin:/usr/sbin:/sbin".to_owned(),
    )]
}

fn request(plan: Plan) -> ExecRequest {
    ExecRequest {
        plan,
        capture_max_bytes: 64 * 1024,
        git_author: None,
        client_env: None,
        grace_ms: 2_000,
        identity_registry: None,
        call_id: None,
        protected_write: None,
    }
}

fn read_all(process: &mut Box<dyn SandboxProcess>) -> Vec<u8> {
    let mut stream = process.take_stdout().expect("a stdout stream");
    let mut bytes = Vec::new();
    stream.read_to_end(&mut bytes).expect("stdout is readable");
    bytes
}

#[tokio::test]
async fn host_spawn_returns_live_stdio_and_an_exit_code() {
    let executor = HostExecutor::new(SIGTERM_GRACE_MS, None);
    let mut process = executor
        .spawn_session(
            request(sh("printf hi; exit 3", path_env())),
            CancelToken::new(),
        )
        .await
        .expect("the session starts");
    assert!(process.pid().is_some(), "a started child reports a pid");
    assert_eq!(read_all(&mut process), b"hi");
    assert_eq!(process.wait().expect("wait observes the exit"), 3);
}

#[tokio::test]
async fn host_spawn_keeps_stdin_open_for_writes() {
    let executor = TokioExecutor::new();
    let mut process = executor
        .spawn_session(
            request(sh("read line; printf 'got:%s' \"$line\"", path_env())),
            CancelToken::new(),
        )
        .await
        .expect("the session starts");
    let mut stdin = process.take_stdin().expect("a stdin stream");
    stdin.write_all(b"x\n").expect("stdin accepts the line");
    stdin.flush().expect("stdin flushes");
    drop(stdin);
    assert_eq!(read_all(&mut process), b"got:x");
    assert_eq!(process.wait().expect("wait observes the exit"), 0);
}

#[tokio::test]
async fn host_spawn_records_and_removes_the_process_identity() {
    let dir = tempfile::tempdir().expect("a temp dir");
    let registry = Arc::new(IdentityRegistry::new(dir.path().join("procs")));
    let executor = HostExecutor::new(SIGTERM_GRACE_MS, Some(Arc::clone(&registry)));
    let mut process = executor
        .spawn_session(request(sh("sleep 5", path_env())), CancelToken::new())
        .await
        .expect("the session starts");
    let pid = process.pid().expect("a pid");
    let live = registry.live().expect("a readable registry");
    assert!(
        live.iter().any(|identity| identity.pid == pid),
        "the started child must be recorded: {live:?}"
    );
    let _ = lifecycle::terminate_group(
        pid,
        Duration::from_millis(SIGTERM_GRACE_MS),
        Duration::from_secs(5),
    );
    let _ = process.wait();
    let live = registry.live().expect("a readable registry");
    assert!(
        live.iter().all(|identity| identity.pid != pid),
        "a reaped child must leave the registry: {live:?}"
    );
}

#[tokio::test]
async fn tokio_and_host_spawn_agree_on_env_and_group() {
    let mut env = path_env();
    env.push(("PAGER".to_owned(), "cat".to_owned()));
    let executors: [Arc<dyn CommandExecutor>; 2] = [
        Arc::new(HostExecutor::new(SIGTERM_GRACE_MS, None)),
        Arc::new(TokioExecutor::new()),
    ];
    for executor in executors {
        let mut process = executor
            .spawn_session(
                request(sh("printf '%s\\n%s' \"$PAGER\" \"$$\"", env.clone())),
                CancelToken::new(),
            )
            .await
            .expect("the session starts");
        let pid = process.pid().expect("a pid");
        assert!(
            lifecycle::group_alive(pid),
            "the child must lead its own process group"
        );
        let stdout = String::from_utf8(read_all(&mut process)).expect("utf-8 output");
        let mut lines = stdout.lines();
        assert_eq!(lines.next(), Some("cat"));
        assert_eq!(lines.next(), Some(pid.to_string().as_str()));
        assert_eq!(process.wait().expect("wait observes the exit"), 0);
    }
}

#[tokio::test]
async fn spawn_session_failure_is_a_spawn_error() {
    let executor = TokioExecutor::new();
    let error = match executor
        .spawn_session(
            request(plan(Launch::Argv(Vec::new()), path_env())),
            CancelToken::new(),
        )
        .await
    {
        Ok(_) => panic!("an empty argv cannot start"),
        Err(error) => error,
    };
    match error {
        ShellError::Spawn { detail } => assert!(detail.contains("argv is empty"), "{detail}"),
        other => panic!("expected a spawn error, got {other:?}"),
    }
}

/// A sandbox that implements only the required methods.
struct MinimalSandbox;

impl Sandbox for MinimalSandbox {
    fn execute(
        &self,
        _req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        Box::pin(async { Ok(SandboxOutput::new(0, b"ok".to_vec(), Vec::new())) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Full
    }
}

fn full() -> SandboxDimensions {
    SandboxDimensions {
        files: DimensionState::Full,
        network: DimensionState::Full,
        sockets: DimensionState::Full,
        process: DimensionState::Full,
    }
}

fn report(config: &SandboxConfig, selected: SandboxBackend) -> Arc<ProbeReport> {
    Arc::new(ProbeReport {
        requested: BackendPreference::Auto,
        selected,
        enforcement: SandboxEnforcement::Full,
        dimensions: full(),
        attempts: vec![ProbeAttempt {
            backend: selected,
            outcome: AttemptOutcome::Selected,
            detail: "selftest_passed".to_owned(),
        }],
        fallback: false,
        abi: None,
        kernel: None,
        platform: "linux".to_owned(),
        probed_at: Timestamp::from_millis(0),
        config_hash: config.hash(),
        network_egress: config.network_egress,
        bridge: (selected == SandboxBackend::Bubblewrap
            && config.network_egress == NetworkEgress::Proxy)
            .then(BridgeFacts::ready),
    })
}

#[tokio::test]
async fn sandbox_spawn_default_fails_closed() {
    let config = SandboxConfig::default();
    let limits = Limits::new(1_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let error = match MinimalSandbox
        .spawn(SandboxRequest::new(vec!["/bin/echo".to_owned()], "/"), &ctx)
        .await
    {
        Ok(_) => panic!("the default spawn refuses"),
        Err(error) => error,
    };
    assert_eq!(error, SandboxError::SandboxUnavailable);

    let executor = SandboxExecutor::new(
        report(&config, SandboxBackend::Seatbelt),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(Arc::new(MinimalSandbox)),
        Arc::new(rsia_core::sandbox::NoopAudit),
        ExecutorAudit {
            turn_id: Some(TurnId::new()),
            session_id: SessionId::new(),
            profile: None,
            network_egress_notified: Arc::new(AtomicBool::new(false)),
            proxy_denied_notified: Arc::new(AtomicBool::new(false)),
        },
    )
    .expect("the gate permits a full backend");
    let error = match executor
        .spawn_session(request(sh("printf ok", path_env())), CancelToken::new())
        .await
    {
        Ok(_) => panic!("a sandbox without spawn refuses instead of falling back"),
        Err(error) => error,
    };
    assert!(
        matches!(error, ShellError::SandboxUnavailable { .. }),
        "expected sandbox_unavailable, got {error:?}"
    );
}
