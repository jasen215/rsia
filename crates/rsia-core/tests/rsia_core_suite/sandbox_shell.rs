#![allow(dead_code, unused_imports)]
use crate::support;
use rsia_core::sandbox::backend::HandleProtected;
use rsia_core::sandbox::writable::EffectiveWritableRoots;
use rsia_core::sandbox::{
    AttemptOutcome, BackendPreference, BridgeFacts, DimensionState, GateOutcome, Launcher,
    LauncherKind, NetworkEgress, PolicyPathSet, ProbeAttempt, ProbeReport, RuleSet,
    SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink, SandboxBackend, SandboxConfig,
    SandboxDimensions, SandboxHandle, gate,
};
use rsia_core::tools::shell::{
    CapturedStream, CommandExecutor, ExecRequest, ExecutorAudit, Launch,
    MAX_CAPTURE_BYTES_PER_STREAM, Plan, RiskLevel, RiskVerdict, STDERR_HEADER, STDOUT_HEADER,
    SandboxExecutor, ShellError, WorkspaceBoundExecution, merge_captures, sha256_hex,
};
use rsia_extension::{
    CallCtx, CancelToken, Limits, ProtectedEntry, ProtectedKind, ProtectedWritePlan, Sandbox,
    SandboxCaptureTotals, SandboxEnforcement, SandboxError, SandboxOutput, SandboxRequest,
    SeamFuture,
};
use rsia_protocol::{RootMode, SandboxMode, SessionId, Timestamp, ToolCallId, TurnId};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn report(
    config: &SandboxConfig,
    selected: SandboxBackend,
    dims: SandboxDimensions,
) -> Arc<ProbeReport> {
    Arc::new(ProbeReport {
        requested: BackendPreference::Auto,
        selected,
        enforcement: dims.enforcement(),
        dimensions: dims,
        attempts: vec![ProbeAttempt {
            backend: selected,
            outcome: AttemptOutcome::Selected,
            detail: "selftest_passed".to_owned(),
        }],
        fallback: selected == SandboxBackend::None,
        abi: None,
        kernel: None,
        platform: "linux".to_owned(),
        probed_at: Timestamp::from_millis(0),
        config_hash: config.hash(),
        network_egress: config.network_egress,
        // A bridged selection is only reachable with ready facts; the gate
        // refuses the pair otherwise, so the fixture carries them.
        bridge: (selected == SandboxBackend::Bubblewrap
            && config.network_egress == NetworkEgress::Proxy)
            .then(BridgeFacts::ready),
    })
}

fn full() -> SandboxDimensions {
    SandboxDimensions {
        files: DimensionState::Full,
        network: DimensionState::Full,
        sockets: DimensionState::Full,
        process: DimensionState::Full,
    }
}

fn unavailable() -> SandboxDimensions {
    SandboxDimensions {
        files: DimensionState::Unavailable,
        network: DimensionState::Unavailable,
        sockets: DimensionState::Unavailable,
        process: DimensionState::Unavailable,
    }
}

#[derive(Default)]
struct RecordingAudit(std::sync::Mutex<Vec<SandboxAuditEvent>>);

impl SandboxAuditSink for RecordingAudit {
    fn record(&self, event: SandboxAuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

impl RecordingAudit {
    fn events(&self) -> Vec<SandboxAuditEvent> {
        self.0.lock().unwrap().clone()
    }
}

/// One fresh turn context for a test that does not inspect the egress latch.
fn executor_audit() -> ExecutorAudit {
    ExecutorAudit {
        turn_id: Some(TurnId::new()),
        session_id: SessionId::new(),
        profile: None,
        network_egress_notified: Arc::new(AtomicBool::new(false)),
        proxy_denied_notified: Arc::new(AtomicBool::new(false)),
    }
}

struct Fake {
    output: SandboxOutput,
    error: Option<SandboxError>,
}

impl Sandbox for Fake {
    fn execute<'a>(
        &'a self,
        _req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'a, Result<SandboxOutput, SandboxError>> {
        let result = match &self.error {
            Some(error) => Err(error.clone()),
            None => Ok(self.output.clone()),
        };
        Box::pin(async move { result })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Full
    }
}

fn plan() -> Plan {
    Plan {
        launch: Launch::Argv(vec!["/bin/echo".into()]),
        cwd: PathBuf::from("/"),
        env: vec![],
        timeout_ms: 1_000,
        verdict: RiskVerdict::new(RiskLevel::Safe),
        expanded_argv: None,
        unwrapped: None,
        paths: Vec::new(),
        destructive_targets: Vec::new(),
        policy_writes: Vec::new(),
    }
}

async fn run(
    executor: &dyn CommandExecutor,
) -> Result<rsia_core::tools::shell::CommandCapture, ShellError> {
    let _limits = Limits::new(1_000, TEST_CAPTURE_CEILING);
    let cancel = CancelToken::new();
    executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: None,
                protected_write: None,
            },
            cancel,
        )
        .await
}

#[test]
fn a_forced_none_backend_refuses_shell_exec() {
    let config = SandboxConfig::default();
    let outcome = gate::check(
        &report(&config, SandboxBackend::None, unavailable()),
        &config,
        "shell.exec",
        SandboxMode::WorkspaceWrite,
    );
    assert!(matches!(outcome, GateOutcome::Refused { .. }));
}

#[test]
fn a_full_backend_permits_shell_exec() {
    let outcome = gate::check(
        &report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        "shell.exec",
        SandboxMode::WorkspaceWrite,
    );
    assert_eq!(outcome, GateOutcome::Permitted);
}

#[test]
fn an_unlisted_tool_is_not_required_to_be_full() {
    let outcome = gate::check(
        &report(
            &SandboxConfig::default(),
            SandboxBackend::None,
            unavailable(),
        ),
        &SandboxConfig::default(),
        "fs.read",
        SandboxMode::WorkspaceWrite,
    );
    assert_eq!(outcome, GateOutcome::Permitted);
}

#[test]
fn allow_unavailable_permits_only_in_danger_full_access() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        allow_unavailable: true,
        ..SandboxConfig::default()
    };
    let unavailable_report = report(&config, SandboxBackend::None, unavailable());
    assert_eq!(
        gate::check(
            &unavailable_report,
            &config,
            "shell.exec",
            SandboxMode::WorkspaceWrite
        ),
        GateOutcome::Refused {
            reason: "sandbox_unavailable".to_owned()
        }
    );
    assert_eq!(
        gate::check(
            &unavailable_report,
            &config,
            "shell.exec",
            SandboxMode::DangerFullAccess
        ),
        GateOutcome::PermittedUnavailable
    );
}

#[test]
fn allow_unavailable_writes_one_audit_record_only_in_danger_mode() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        allow_unavailable: true,
        ..SandboxConfig::default()
    };
    let audit = Arc::new(RecordingAudit::default());
    let report = report(&config, SandboxBackend::None, unavailable());
    let _ = SandboxExecutor::new(
        Arc::clone(&report),
        &config,
        SandboxMode::WorkspaceWrite,
        None,
        audit.clone(),
        executor_audit(),
    );
    assert!(
        audit.0.lock().unwrap().is_empty(),
        "no audit outside danger-full-access"
    );
    let _ = SandboxExecutor::new(
        Arc::clone(&report),
        &config,
        SandboxMode::DangerFullAccess,
        None,
        audit.clone(),
        executor_audit(),
    );
    let events = audit.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].kind,
        rsia_core::sandbox::SandboxAuditKind::AllowUnavailable
    );
    assert_eq!(events[0].selected, SandboxBackend::None);
    assert!(!events[0].reasons.is_empty());
}

#[tokio::test]
async fn a_denied_command_sets_denied_without_a_violation() {
    let fake = Arc::new(Fake {
        output: SandboxOutput::new(1, Vec::new(), b"cat: /x: Permission denied\n".to_vec()),
        error: None,
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(fake),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    let capture = run(&executor).await.unwrap();
    assert!(capture.denied);
    assert_eq!(capture.status, 1);
}

#[tokio::test]
async fn a_runner_fault_is_sandbox_unavailable_and_not_denied() {
    let fake = Arc::new(Fake {
        output: SandboxOutput::new(1, Vec::new(), Vec::new()),
        error: Some(SandboxError::SandboxUnavailable),
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(fake),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    assert!(matches!(
        run(&executor).await,
        Err(ShellError::SandboxUnavailable { .. })
    ));
}

#[tokio::test]
async fn a_launcher_failure_marker_is_sandbox_unavailable_not_a_command_result() {
    let fake = Arc::new(Fake {
        output: SandboxOutput::new(
            1,
            Vec::new(),
            b"bwrap: Creating new namespace failed: Operation not permitted\n".to_vec(),
        ),
        error: None,
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(fake),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    assert!(matches!(
        run(&executor).await,
        Err(ShellError::SandboxUnavailable { .. })
    ));
}

#[tokio::test]
async fn an_ordinary_exit_is_not_denied() {
    let fake = Arc::new(Fake {
        output: SandboxOutput::new(
            2,
            Vec::new(),
            b"ls: nope: No such file or directory\n".to_vec(),
        ),
        error: None,
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(fake),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    assert!(!run(&executor).await.unwrap().denied);
}

#[test]
fn a_stream_at_the_ceiling_is_marked_truncated_and_inexact() {
    let bytes = vec![b'x'; MAX_CAPTURE_BYTES_PER_STREAM];
    let stream = CapturedStream::from_bounded(bytes, MAX_CAPTURE_BYTES_PER_STREAM);
    assert!(stream.truncated);
    assert!(!stream.bytes_seen_exact);
    assert_eq!(stream.total as usize, MAX_CAPTURE_BYTES_PER_STREAM);
}

#[test]
fn a_bounded_sandbox_capture_reports_a_partial_digest() {
    // p46 §4.6 rules 2 and 5: `bytes_seen_exact = false` requires
    // `digest_partial = true`. Without it the output processor rejects the
    // capture as `CaptureInconsistent` and every sandboxed command fails.
    let stdout = CapturedStream::from_bounded(b"hi".to_vec(), MAX_CAPTURE_BYTES_PER_STREAM);
    let stderr = CapturedStream::from_bounded(Vec::new(), MAX_CAPTURE_BYTES_PER_STREAM);
    let merged = merge_captures(stdout, stderr);
    assert!(!merged.facts.bytes_seen_exact);
    assert!(merged.facts.digest_partial);
}

#[test]
fn an_allow_report_constructs_the_sandbox_executor() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Allow,
        ..SandboxConfig::default()
    };
    let mut dims = full();
    dims.network = DimensionState::Partial;
    dims.sockets = DimensionState::Partial;
    let fake = Arc::new(Fake {
        output: SandboxOutput::new(0, Vec::new(), Vec::new()),
        error: None,
    });
    let result = SandboxExecutor::new(
        report(&config, SandboxBackend::Seatbelt, dims),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(fake),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    );
    assert!(result.is_ok());
}

fn egress_report() -> Arc<ProbeReport> {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Allow,
        ..SandboxConfig::default()
    };
    let mut dims = full();
    dims.network = DimensionState::Partial;
    dims.sockets = DimensionState::Partial;
    report(&config, SandboxBackend::Seatbelt, dims)
}

fn fake_sandbox() -> Arc<dyn Sandbox> {
    Arc::new(Fake {
        output: SandboxOutput::new(0, Vec::new(), Vec::new()),
        error: None,
    })
}

#[test]
fn one_network_egress_audit_per_turn() {
    assert_eq!(
        SandboxAuditKind::NetworkEgressAllowed.as_str(),
        "network_egress_allowed"
    );
    let audit = Arc::new(RecordingAudit::default());
    let sink = Arc::clone(&audit) as Arc<dyn SandboxAuditSink>;
    let notified = Arc::new(AtomicBool::new(false));
    let turn_id = TurnId::new();
    let session_id = SessionId::new();
    let context = || ExecutorAudit {
        turn_id: Some(turn_id),
        session_id,
        profile: None,
        network_egress_notified: Arc::clone(&notified),
        proxy_denied_notified: Arc::new(AtomicBool::new(false)),
    };
    let config = SandboxConfig {
        network_egress: NetworkEgress::Allow,
        ..SandboxConfig::default()
    };
    let report = egress_report();
    let _first = SandboxExecutor::new(
        Arc::clone(&report),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(fake_sandbox()),
        Arc::clone(&sink),
        context(),
    )
    .unwrap();
    let _rebind = SandboxExecutor::new(
        report,
        &config,
        SandboxMode::WorkspaceWrite,
        Some(fake_sandbox()),
        sink,
        context(),
    )
    .unwrap();
    let events = audit.events();
    let egress: Vec<_> = events
        .iter()
        .filter(|event| event.kind == SandboxAuditKind::NetworkEgressAllowed)
        .collect();
    assert_eq!(egress.len(), 1, "exactly one egress record per turn");
    assert_eq!(egress[0].turn_id, Some(turn_id));
    assert_eq!(egress[0].session_id, Some(session_id));
    assert_eq!(egress[0].reasons, vec!["network_egress_allowed".to_owned()]);
    assert_eq!(egress[0].selected, SandboxBackend::Seatbelt);
}

#[test]
fn a_deny_policy_records_no_network_egress_audit() {
    let audit = Arc::new(RecordingAudit::default());
    let config = SandboxConfig::default();
    let _ = SandboxExecutor::new(
        report(&config, SandboxBackend::Bubblewrap, full()),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(fake_sandbox()),
        Arc::clone(&audit) as Arc<dyn SandboxAuditSink>,
        executor_audit(),
    )
    .unwrap();
    assert!(
        audit.events().is_empty(),
        "a deny policy must not emit an egress record"
    );
}

#[test]
fn an_allow_config_with_a_deny_report_records_no_network_egress_audit() {
    // With `shell.exec` outside `require_full_for` the gate never compares the
    // report's egress policy, so only the predicate in `exec.rs` prevents a
    // deny-probed turn from being audited as an allowed one.
    let audit = Arc::new(RecordingAudit::default());
    let config = SandboxConfig {
        network_egress: NetworkEgress::Allow,
        require_full_for: Vec::new(),
        ..SandboxConfig::default()
    };
    let mut report = (*report(&config, SandboxBackend::Seatbelt, full())).clone();
    report.network_egress = NetworkEgress::Deny;
    let result = SandboxExecutor::new(
        Arc::new(report),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(fake_sandbox()),
        Arc::clone(&audit) as Arc<dyn SandboxAuditSink>,
        executor_audit(),
    );
    assert!(result.is_ok(), "the gate permits a non-required tool");
    assert!(
        audit
            .events()
            .iter()
            .all(|event| event.kind != SandboxAuditKind::NetworkEgressAllowed),
        "a deny-probed report must never be audited as egress-allowed"
    );
}

#[test]
fn a_required_backend_that_is_unavailable_refuses_construction() {
    let result = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::None,
            unavailable(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        None,
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    );
    assert!(matches!(result, Err(ShellError::SandboxUnavailable { .. })));
}

#[derive(Default)]
struct RecordingSandbox {
    seen: Mutex<Vec<Option<rsia_extension::ProxyEndpoint>>>,
    seen_env: Mutex<Vec<Vec<(String, String)>>>,
}

impl Sandbox for RecordingSandbox {
    fn execute<'a>(
        &'a self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'a, Result<SandboxOutput, SandboxError>> {
        self.seen.lock().unwrap().push(req.proxy);
        self.seen_env.lock().unwrap().push(req.env.clone());
        Box::pin(async { Ok(SandboxOutput::new(0, Vec::new(), Vec::new())) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Partial
    }
}

struct FakeProxy {
    endpoint: Mutex<rsia_extension::ProxyEndpoint>,
    listening: AtomicBool,
    denials: Mutex<Vec<rsia_core::sandbox::proxy::ProxyDenial>>,
    bridge: Option<std::path::PathBuf>,
}

impl FakeProxy {
    fn new(port: u16) -> Self {
        Self {
            endpoint: Mutex::new(endpoint(port)),
            listening: AtomicBool::new(true),
            denials: Mutex::new(Vec::new()),
            bridge: None,
        }
    }

    fn with_bridge(port: u16, socket: &str) -> Self {
        Self {
            bridge: Some(std::path::PathBuf::from(socket)),
            ..Self::new(port)
        }
    }

    fn deny(&self, targets: &[(&str, u16)]) {
        // The executor asks for denials recorded since the run started, so the
        // pre-seeded fake denial must land after that window opens.
        let at = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(Timestamp::from_millis(0), |elapsed| {
                Timestamp::from_millis(
                    i64::try_from(elapsed.as_millis())
                        .unwrap_or(i64::MAX)
                        .saturating_add(1_000),
                )
            });
        let mut denials = self.denials.lock().unwrap();
        for (host, port) in targets {
            denials.push(rsia_core::sandbox::proxy::ProxyDenial {
                at,
                host: (*host).to_owned(),
                port: *port,
                reason: "blocked-by-allowlist",
            });
        }
    }
}

impl rsia_core::sandbox::proxy::SessionProxy for FakeProxy {
    fn endpoint(&self) -> rsia_extension::ProxyEndpoint {
        *self.endpoint.lock().unwrap()
    }

    fn is_listening(&self) -> bool {
        self.listening.load(Ordering::Acquire)
    }

    fn denials_since(&self, since: Timestamp) -> Vec<rsia_core::sandbox::proxy::ProxyDenial> {
        self.denials
            .lock()
            .unwrap()
            .iter()
            .filter(|denial| denial.at >= since)
            .cloned()
            .collect()
    }

    fn bridge_socket(&self) -> Option<std::path::PathBuf> {
        self.bridge.clone()
    }
}

fn endpoint(port: u16) -> rsia_extension::ProxyEndpoint {
    rsia_extension::ProxyEndpoint::new("127.0.0.1".parse().unwrap(), port)
}

fn proxy_config() -> SandboxConfig {
    use rsia_core::sandbox::NetworkPolicy;
    SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    }
}

fn proxy_dimensions() -> SandboxDimensions {
    SandboxDimensions {
        files: DimensionState::Full,
        network: DimensionState::Partial,
        sockets: DimensionState::Full,
        process: DimensionState::Full,
    }
}

fn executor_with(
    sandbox: Arc<dyn Sandbox>,
    proxy: Arc<dyn rsia_core::sandbox::proxy::SessionProxy>,
    context: ExecutorAudit,
) -> SandboxExecutor {
    executor_with_backend(SandboxBackend::Seatbelt, sandbox, proxy, context)
}

fn executor_with_backend(
    backend: SandboxBackend,
    sandbox: Arc<dyn Sandbox>,
    proxy: Arc<dyn rsia_core::sandbox::proxy::SessionProxy>,
    context: ExecutorAudit,
) -> SandboxExecutor {
    let config = proxy_config();
    SandboxExecutor::new(
        report(&config, backend, proxy_dimensions()),
        &config,
        SandboxMode::WorkspaceWrite,
        Some(sandbox),
        Arc::new(rsia_core::sandbox::NoopAudit),
        context,
    )
    .unwrap()
    .with_proxy(proxy)
}

#[tokio::test]
async fn each_execution_reads_the_current_proxy_endpoint() {
    let sandbox = Arc::new(RecordingSandbox::default());
    let proxy = Arc::new(FakeProxy::new(41000));
    let executor = executor_with(
        Arc::clone(&sandbox) as Arc<dyn Sandbox>,
        proxy.clone(),
        executor_audit(),
    );
    run(&executor).await.unwrap();
    *proxy.endpoint.lock().unwrap() = endpoint(42000);
    run(&executor).await.unwrap();
    assert_eq!(
        sandbox.seen.lock().unwrap().as_slice(),
        &[Some(endpoint(41000)), Some(endpoint(42000))]
    );
}

#[tokio::test]
async fn a_bubblewrap_proxy_execution_hands_the_bridge_socket_to_the_sandbox() {
    let sandbox = Arc::new(RecordingSandbox::default());
    let proxy = Arc::new(FakeProxy::with_bridge(
        41000,
        "/data/tmp/proxy/s/proxy.sock",
    ));
    let executor = executor_with_backend(
        SandboxBackend::Bubblewrap,
        Arc::clone(&sandbox) as Arc<dyn Sandbox>,
        proxy,
        executor_audit(),
    );
    run(&executor).await.unwrap();
    let env = sandbox.seen_env.lock().unwrap();
    assert!(env[0].iter().any(|(key, value)| {
        key == "RSIA_BRIDGE_SOCKET" && value == "/data/tmp/proxy/s/proxy.sock"
    }));
}

#[tokio::test]
async fn a_seatbelt_proxy_execution_never_carries_the_bridge_socket() {
    let sandbox = Arc::new(RecordingSandbox::default());
    let proxy = Arc::new(FakeProxy::with_bridge(
        41000,
        "/data/tmp/proxy/s/proxy.sock",
    ));
    let executor = executor_with_backend(
        SandboxBackend::Seatbelt,
        Arc::clone(&sandbox) as Arc<dyn Sandbox>,
        proxy,
        executor_audit(),
    );
    run(&executor).await.unwrap();
    let env = sandbox.seen_env.lock().unwrap();
    assert!(!env[0].iter().any(|(key, _)| key == "RSIA_BRIDGE_SOCKET"));
}

#[tokio::test]
async fn proxy_denials_mark_the_capture_with_at_most_eight_deduped_hosts() {
    let proxy = Arc::new(FakeProxy::new(41000));
    proxy.deny(&[
        ("a.example", 443),
        ("b.example", 443),
        ("a.example", 443),
        ("c.example", 443),
        ("d.example", 443),
        ("e.example", 443),
        ("f.example", 443),
        ("g.example", 443),
        ("h.example", 443),
        ("i.example", 443),
    ]);
    let executor = executor_with(
        Arc::new(RecordingSandbox::default()),
        proxy.clone(),
        executor_audit(),
    );
    let capture = run(&executor).await.unwrap();
    assert!(capture.denied);
    assert_eq!(
        capture.denial_reason,
        Some(rsia_core::tools::shell::DenialReason::ProxyDenied)
    );
    assert_eq!(capture.denied_hosts.len(), 8);
    assert_eq!(capture.denied_hosts[0], "a.example:443");
    assert_eq!(capture.denied_hosts[1], "b.example:443");
}

#[tokio::test]
async fn proxy_denials_dedupe_and_render_by_host_and_port() {
    let proxy = Arc::new(FakeProxy::new(41000));
    proxy.deny(&[
        ("a.example", 443),
        ("a.example", 22),
        ("a.example", 443),
        ("b.example", 443),
        ("::1", 443),
    ]);
    let executor = executor_with(
        Arc::new(RecordingSandbox::default()),
        proxy.clone(),
        executor_audit(),
    );
    let capture = run(&executor).await.unwrap();
    assert!(capture.denied);
    assert_eq!(
        capture.denied_hosts,
        vec![
            "a.example:443".to_owned(),
            "a.example:22".to_owned(),
            "b.example:443".to_owned(),
            "[::1]:443".to_owned(),
        ]
    );
}

#[tokio::test]
async fn proxy_denials_limit_counts_distinct_host_port_pairs() {
    let proxy = Arc::new(FakeProxy::new(41000));
    proxy.deny(&[
        ("a.example", 80),
        ("a.example", 443),
        ("a.example", 8080),
        ("a.example", 22),
        ("a.example", 21),
        ("a.example", 25),
        ("a.example", 53),
        ("a.example", 110),
        ("a.example", 143),
    ]);
    let executor = executor_with(
        Arc::new(RecordingSandbox::default()),
        proxy.clone(),
        executor_audit(),
    );
    let capture = run(&executor).await.unwrap();
    assert_eq!(capture.denied_hosts.len(), 8);
    assert_eq!(capture.denied_hosts[0], "a.example:80");
    assert_eq!(capture.denied_hosts[7], "a.example:110");
}

#[tokio::test]
async fn a_dead_proxy_is_a_runner_fault_not_a_command_failure() {
    let proxy = Arc::new(FakeProxy::new(41000));
    proxy.listening.store(false, Ordering::Release);
    let executor = executor_with(
        Arc::new(RecordingSandbox::default()),
        proxy,
        executor_audit(),
    );
    let error = run(&executor).await.unwrap_err();
    assert_eq!(error, ShellError::SandboxProxyFailure);
}

#[tokio::test]
async fn proxy_denials_audit_once_per_turn() {
    let audit = Arc::new(RecordingAudit::default());
    let sink = Arc::clone(&audit) as Arc<dyn SandboxAuditSink>;
    let notified = Arc::new(AtomicBool::new(false));
    let notified_denials = Arc::new(AtomicBool::new(false));
    let turn_id = TurnId::new();
    let session_id = SessionId::new();
    let context = || ExecutorAudit {
        turn_id: Some(turn_id),
        session_id,
        profile: None,
        network_egress_notified: Arc::clone(&notified),
        proxy_denied_notified: Arc::clone(&notified_denials),
    };
    let proxy = Arc::new(FakeProxy::new(41000));
    proxy.deny(&[("a.example", 443)]);
    let config = proxy_config();
    let run_once = |_| {
        let proxy = Arc::clone(&proxy);
        let sink = Arc::clone(&sink);
        let config = config.clone();
        let context = context();
        Box::pin(async move {
            let executor = SandboxExecutor::new(
                report(&config, SandboxBackend::Seatbelt, proxy_dimensions()),
                &config,
                SandboxMode::WorkspaceWrite,
                Some(Arc::new(RecordingSandbox::default()) as Arc<dyn Sandbox>),
                sink,
                context,
            )
            .unwrap()
            .with_proxy(proxy);
            run(&executor).await.unwrap();
        }) as std::pin::Pin<Box<dyn std::future::Future<Output = ()>>>
    };
    run_once(()).await;
    run_once(()).await;
    let events = audit.events();
    let denied: Vec<_> = events
        .iter()
        .filter(|event| event.kind == SandboxAuditKind::NetworkProxyDenied)
        .collect();
    assert_eq!(denied.len(), 1);
    assert_eq!(
        denied[0].reasons,
        ["count=1".to_owned(), "a.example:443".to_owned()],
        "the audit names the target as host:port (spec 309.3 §3.2)"
    );
}

const TEST_CAPTURE_CEILING: usize = 4096;

/// Runs one output through `SandboxExecutor`, returning the capture or error.
async fn run_output(
    output: SandboxOutput,
) -> Result<rsia_core::tools::shell::CommandCapture, ShellError> {
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::new(Fake {
            output,
            error: None,
        })),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    run(&executor).await
}

#[tokio::test]
async fn exact_counts_drive_bytes_seen_and_keep_the_window_digest_partial() {
    let window = vec![b'x'; TEST_CAPTURE_CEILING];
    let totals = SandboxCaptureTotals::new(TEST_CAPTURE_CEILING as u64 + 100, 0);
    let capture =
        run_output(SandboxOutput::new(0, window.clone(), Vec::new()).with_capture(totals))
            .await
            .unwrap();
    assert!(capture.stdout.bytes_seen_exact);
    assert!(capture.stdout.truncated);
    assert_eq!(capture.stdout.total, TEST_CAPTURE_CEILING as u64 + 100);
    let merged = merge_captures(capture.stdout, capture.stderr);
    assert_eq!(
        merged.facts.bytes_seen,
        TEST_CAPTURE_CEILING + 100 + STDOUT_HEADER.len() + STDERR_HEADER.len()
    );
    assert!(merged.facts.bytes_seen_exact);
    assert!(merged.facts.capture_truncated);
    assert!(merged.facts.digest_partial);
    let expected = sha256_hex(
        format!(
            "{STDOUT_HEADER}{}{STDERR_HEADER}{}",
            sha256_hex(&window),
            sha256_hex(b"")
        )
        .as_bytes(),
    );
    assert_eq!(merged.facts.digest, expected);
}

#[tokio::test]
async fn a_stream_exactly_at_the_ceiling_is_not_truncated() {
    let window = vec![b'x'; TEST_CAPTURE_CEILING];
    let capture = run_output(
        SandboxOutput::new(0, window, Vec::new())
            .with_capture(SandboxCaptureTotals::new(TEST_CAPTURE_CEILING as u64, 0)),
    )
    .await
    .unwrap();
    assert!(!capture.stdout.truncated);
    assert!(capture.stdout.bytes_seen_exact);
    let merged = merge_captures(capture.stdout, capture.stderr);
    assert!(!merged.facts.capture_truncated);
    assert_eq!(merged.facts.bytes_seen, merged.raw.len());
}

#[tokio::test]
async fn a_sandbox_without_counts_keeps_the_approximate_path() {
    let capture = run_output(SandboxOutput::new(0, b"hi".to_vec(), b"oops".to_vec()))
        .await
        .unwrap();
    assert!(!capture.stdout.bytes_seen_exact);
    assert!(!capture.stdout.truncated);
    assert_eq!(capture.stdout.total, 2);
    let merged = merge_captures(capture.stdout, capture.stderr);
    assert_eq!(
        merged.facts.bytes_seen,
        2 + 4 + STDOUT_HEADER.len() + STDERR_HEADER.len()
    );
    assert!(!merged.facts.bytes_seen_exact);
    assert!(merged.facts.digest_partial);
}

#[tokio::test]
async fn counts_smaller_than_the_window_are_internal_errors() {
    let error = run_output(
        SandboxOutput::new(0, b"seven!!".to_vec(), Vec::new())
            .with_capture(SandboxCaptureTotals::new(3, 0)),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code(), rsia_protocol::ErrorCode::InternalError);
}

struct CountingSandbox {
    inner: SandboxHandle,
    calls: AtomicUsize,
}

impl Sandbox for CountingSandbox {
    fn execute<'a>(
        &'a self,
        req: SandboxRequest,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'a, Result<SandboxOutput, SandboxError>> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.inner.execute(req, ctx)
    }

    fn enforcement(&self) -> SandboxEnforcement {
        self.inner.enforcement()
    }
}

#[tokio::test]
async fn a_fingerprint_mismatch_between_carrier_and_handle_refuses_the_call() {
    let workspace = tempfile::tempdir().unwrap();
    let data_root = tempfile::tempdir().unwrap();
    let call_id = ToolCallId::new();

    let posture_a = WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root.path(), workspace.path()),
        workspace_generation: 1,
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let carrier = ProtectedWritePlan::new(
        posture_a.workspace_generation,
        writable.fingerprint.clone(),
        posture_a.protected.protected_fingerprint(),
        call_id.to_string(),
        vec![ProtectedEntry {
            path: workspace
                .path()
                .join("AGENTS.md")
                .to_string_lossy()
                .into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );

    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: PathBuf::from("/nonexistent/bwrap"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        RuleSet {
            read: vec![],
            write: vec![workspace.path().to_path_buf()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: data_root.path().to_path_buf(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        data_root.path().to_path_buf(),
        NetworkEgress::Deny,
    )
    .with_protected(Some(HandleProtected {
        protected_fingerprint: posture_a.protected.protected_fingerprint(),
        // Deliberately mismatched roots_fingerprint.
        roots_fingerprint: "different-roots-fingerprint".to_owned(),
        workspace_generation: posture_a.workspace_generation,
    }));

    let sandbox = Arc::new(CountingSandbox {
        inner: handle,
        calls: AtomicUsize::new(0),
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::clone(&sandbox) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();

    let err = executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(call_id),
                protected_write: Some(carrier),
            },
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShellError::SandboxUnavailable { .. }),
        "{err:?}"
    );
    assert_eq!(sandbox.calls.load(Ordering::Relaxed), 1);
    // Verify no placeholder was created before refusal.
    assert!(!workspace.path().join("AGENTS.md").exists());
}

#[tokio::test]
async fn a_call_without_a_carrier_on_a_bounded_handle_is_refused() {
    let workspace = tempfile::tempdir().unwrap();
    let data_root = tempfile::tempdir().unwrap();
    let call_id = ToolCallId::new();

    let posture = WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root.path(), workspace.path()),
        workspace_generation: 1,
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );

    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: PathBuf::from("/nonexistent/bwrap"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        RuleSet {
            read: vec![],
            write: vec![workspace.path().to_path_buf()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: data_root.path().to_path_buf(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        data_root.path().to_path_buf(),
        NetworkEgress::Deny,
    )
    .with_protected(Some(HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint.clone(),
        workspace_generation: posture.workspace_generation,
    }));

    let sandbox = Arc::new(CountingSandbox {
        inner: handle,
        calls: AtomicUsize::new(0),
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::clone(&sandbox) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();

    // A bounded handle with no carrier must refuse rather than run unmasked.
    let err = executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(call_id),
                protected_write: None,
            },
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShellError::SandboxUnavailable { .. }),
        "{err:?}"
    );
}

#[tokio::test]
async fn an_approved_reopen_carrier_passes_the_launch_gate() {
    // The daemon flow approves a protected target, freezes the carrier with
    // the reopen, and launches. A carrier with approved entries must pass
    // every fail-closed branch and reach the spawn; only the spawn itself
    // (an absent bwrap here) may fail.
    let workspace = tempfile::tempdir().unwrap();
    let data_root = tempfile::tempdir().unwrap();
    let call_id = ToolCallId::new();

    std::fs::create_dir(workspace.path().join(".git")).unwrap();
    std::fs::write(workspace.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();

    let posture = WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root.path(), workspace.path()),
        workspace_generation: 1,
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let head = std::fs::canonicalize(workspace.path().join(".git/HEAD")).unwrap();
    let approved = vec![rsia_extension::ApprovedPath {
        path: head.to_string_lossy().into_owned(),
        subtree: false,
    }];
    let carrier =
        rsia_core::sandbox::protected_fs::policy::freeze(&posture, &writable, &call_id, &approved)
            .unwrap();
    assert_eq!(carrier.approved.len(), 1);

    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: PathBuf::from("/bin/echo"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        RuleSet {
            read: vec![],
            write: vec![workspace.path().to_path_buf()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: data_root.path().to_path_buf(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        data_root.path().to_path_buf(),
        NetworkEgress::Deny,
    )
    .with_protected(Some(HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint.clone(),
        workspace_generation: posture.workspace_generation,
    }));

    let sandbox = Arc::new(CountingSandbox {
        inner: handle,
        calls: AtomicUsize::new(0),
    });
    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::clone(&sandbox) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();

    let err = executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(call_id),
                protected_write: Some(carrier),
            },
            CancelToken::new(),
        )
        .await
        .expect("an approved carrier must pass the launch gate and spawn");
    // The echo launcher prints the assembled argv: the directory-expansion
    // masks must be present in the spawn.
    let stdout = String::from_utf8_lossy(&err.stdout.tail);
    assert!(
        stdout.contains("--ro-bind"),
        "the directory-expansion masks must be in the spawn argv: {stdout}"
    );
    assert_eq!(sandbox.calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn a_symlink_swapped_after_freeze_is_still_refused_at_launch() {
    let workspace = tempfile::tempdir().unwrap();
    let data_root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let call_id = ToolCallId::new();

    let link = workspace.path().join("sub");
    let target_inside = link.join("AGENTS.md");

    let posture = WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root.path(), workspace.path()),
        workspace_generation: 2,
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    // Freeze succeeds while `sub` does not exist yet.
    let carrier = ProtectedWritePlan::new(
        posture.workspace_generation,
        writable.fingerprint.clone(),
        posture.protected.protected_fingerprint(),
        call_id.to_string(),
        vec![ProtectedEntry {
            path: target_inside.to_string_lossy().into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );

    // Before launch, replace `sub` with a symlink inside the writable root.
    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), &link).unwrap();

    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: PathBuf::from("/nonexistent/bwrap"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        RuleSet {
            read: vec![],
            write: vec![workspace.path().to_path_buf()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: data_root.path().to_path_buf(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        data_root.path().to_path_buf(),
        NetworkEgress::Deny,
    )
    .with_protected(Some(HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint,
        workspace_generation: posture.workspace_generation,
    }));

    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::new(handle) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();

    let err = executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(call_id),
                protected_write: Some(carrier),
            },
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShellError::SandboxUnavailable { .. }),
        "{err:?}"
    );
    assert!(!outside.path().join("AGENTS.md").exists());
}

#[tokio::test]
async fn a_carrier_for_another_call_id_is_refused() {
    let workspace = tempfile::tempdir().unwrap();
    let data_root = tempfile::tempdir().unwrap();
    let call_a = ToolCallId::new();
    let call_b = ToolCallId::new();

    let posture = WorkspaceBoundExecution {
        protected: PolicyPathSet::from_environment(data_root.path(), workspace.path()),
        workspace_generation: 3,
    };
    let writable = EffectiveWritableRoots::resolve(
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        }],
        SandboxMode::WorkspaceWrite,
        &[],
        &[],
        None,
    );
    let carrier = ProtectedWritePlan::new(
        posture.workspace_generation,
        writable.fingerprint.clone(),
        posture.protected.protected_fingerprint(),
        call_a.to_string(),
        vec![ProtectedEntry {
            path: workspace
                .path()
                .join("AGENTS.md")
                .to_string_lossy()
                .into_owned(),
            kind: ProtectedKind::File,
        }],
        vec![],
    );

    let handle = SandboxHandle::for_test(
        SandboxBackend::Bubblewrap,
        Launcher {
            path: PathBuf::from("/nonexistent/bwrap"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        },
        RuleSet {
            read: vec![],
            write: vec![workspace.path().to_path_buf()],
            deny: vec![],
            workspace_roots: Vec::new(),
            temp_root: data_root.path().to_path_buf(),
            mode: SandboxMode::WorkspaceWrite,
            read_scope: rsia_protocol::security::ReadScope::Scoped,
            tool: None,
        },
        data_root.path().to_path_buf(),
        NetworkEgress::Deny,
    )
    .with_protected(Some(HandleProtected {
        protected_fingerprint: posture.protected.protected_fingerprint(),
        roots_fingerprint: writable.fingerprint,
        workspace_generation: posture.workspace_generation,
    }));

    let executor = SandboxExecutor::new(
        report(
            &SandboxConfig::default(),
            SandboxBackend::Bubblewrap,
            full(),
        ),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::new(handle) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();

    let err = executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(call_b),
                protected_write: Some(carrier),
            },
            CancelToken::new(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ShellError::SandboxUnavailable { .. }),
        "{err:?}"
    );
    assert!(!workspace.path().join("AGENTS.md").exists());
}

#[tokio::test]
async fn seatbelt_executor_forwards_protected_write_carrier() {
    let sandbox = Arc::new(CapturingRequestSandbox::default());
    let executor = SandboxExecutor::new(
        report(&SandboxConfig::default(), SandboxBackend::Seatbelt, full()),
        &SandboxConfig::default(),
        SandboxMode::WorkspaceWrite,
        Some(Arc::clone(&sandbox) as Arc<dyn Sandbox>),
        Arc::new(rsia_core::sandbox::NoopAudit),
        executor_audit(),
    )
    .unwrap();
    let carrier = ProtectedWritePlan::new(1, "rf", "pf", "c1", vec![], vec![]);
    executor
        .execute(
            ExecRequest {
                plan: plan(),
                capture_max_bytes: TEST_CAPTURE_CEILING,
                git_author: None,
                client_env: None,
                grace_ms: 2_000,
                identity_registry: None,
                call_id: Some(ToolCallId::new()),
                protected_write: Some(carrier),
            },
            CancelToken::new(),
        )
        .await
        .unwrap();
    let seen = sandbox.0.lock().unwrap();
    assert_eq!(seen.len(), 1);
    // This request-capture test checks forwarding, not backend validation.
    assert_eq!(
        seen[0]
            .protected_write
            .as_ref()
            .map(|plan| plan.call_id.as_str()),
        Some("c1"),
        "Seatbelt must receive the protected_write carrier for backend validation",
    );
}

#[derive(Default)]
struct CapturingRequestSandbox(Mutex<Vec<SandboxRequest>>);

impl Sandbox for CapturingRequestSandbox {
    fn execute<'a>(
        &'a self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'a, Result<SandboxOutput, SandboxError>> {
        self.0.lock().unwrap().push(req);
        Box::pin(async { Ok(SandboxOutput::new(0, Vec::new(), Vec::new())) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Full
    }
}

#[tokio::test]
async fn sandbox_handle_spawn_runs_under_the_launcher() {
    support::sandbox::require_launcher();
    let fixture = support::sandbox::fixture(support::sandbox::platform());
    let session = support::sandbox::session(&fixture, SandboxMode::WorkspaceWrite).await;
    let sandbox = session.sandbox.as_ref().expect("a selected backend");
    let limits = Limits::new(10_000, 4096);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let request = SandboxRequest::new(
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf ok; printf marker > marker.txt".to_owned(),
        ],
        fixture.workspace.display().to_string(),
    );
    let mut process = sandbox
        .spawn(request, &ctx)
        .await
        .expect("the sandbox starts a process");
    let mut stdout = process.take_stdout().expect("a stdout stream");
    let mut out = Vec::new();
    std::io::Read::read_to_end(&mut stdout, &mut out).expect("readable stdout");
    assert_eq!(out, b"ok");
    assert_eq!(process.wait().expect("wait observes the exit"), 0);
    let marker = std::fs::read_to_string(fixture.workspace.join("marker.txt"))
        .expect("the workspace is writable under the launcher");
    assert_eq!(marker, "marker");
}

#[tokio::test]
async fn sandbox_spawn_drops_the_exec_dir_when_the_process_is_gone() {
    support::sandbox::require_launcher();
    let fixture = support::sandbox::fixture(support::sandbox::platform());
    let session = support::sandbox::session(&fixture, SandboxMode::WorkspaceWrite).await;
    let sandbox = session.sandbox.as_ref().expect("a selected backend");
    let limits = Limits::new(10_000, 4096);
    let cancel = CancelToken::new();
    let call_id = ToolCallId::new();
    let ctx = CallCtx::new(None, Some(call_id), &limits, &cancel);
    let request = SandboxRequest::new(
        vec![
            "/bin/sh".to_owned(),
            "-c".to_owned(),
            "printf ok".to_owned(),
        ],
        fixture.workspace.display().to_string(),
    );
    let mut process = sandbox
        .spawn(request, &ctx)
        .await
        .expect("the sandbox starts a process");
    let exec_dir = fixture
        .data
        .join("tmp")
        .join("exec")
        .join(call_id.to_string());
    assert!(
        exec_dir.exists(),
        "the private exec dir exists while the process runs: {}",
        exec_dir.display()
    );
    let _ = process.wait();
    drop(process);
    assert!(
        !exec_dir.exists(),
        "the private exec dir must be removed when the process object drops: {}",
        exec_dir.display()
    );
}
