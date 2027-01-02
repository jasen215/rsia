#![allow(dead_code, unused_imports)]
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use rsia_core::domain::WorkspaceRoot;
use rsia_core::sandbox::{
    AttemptOutcome, BackendPreference, BridgeProbe, BridgeProbeFailure, CandidateBuilder,
    ContainerSignals, DimensionState, NetworkEgress, NetworkPolicy, Platform, PlatformInfo,
    ProxySession, RejectReason, RuleSet, SandboxBackend, SandboxConfig, SandboxPaths,
    SandboxService,
};
use rsia_extension::{
    CallCtx, ProxyEndpoint, Sandbox, SandboxEnforcement, SandboxError, SandboxOutput,
    SandboxRequest, SeamFuture,
};
use rsia_protocol::methods::views::{
    EnforcementView, NetworkEgressView, SandboxBackendView, SandboxPreferenceView,
};
use rsia_protocol::{RootMode, SandboxMode};

/// A fake Bubblewrap launcher that emulates the observable semantics the
/// selftest checks for: the denied canary is refused in the bwrap denial
/// dialect, the process canary finds no `/proc` entry, and everything else
/// executes. The real probe on CI runners fails the process leg (the host
/// `/proc` is reachable through the root bind under bwrap 0.11's userns
/// path), so the cache tests pin the backend with this launcher instead of
/// depending on the host's sandbox.
fn fake_bwrap_launcher(
    root: &std::path::Path,
    fail_marker: Option<&std::path::Path>,
) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = root.join("fake-bwrap");
    let fail_check = fail_marker.map_or_else(String::new, |marker| {
        format!(
            "    if [ -e '{}' ]; then echo \"cat: $1: Operation not permitted\" >&2; exit 1; fi\n",
            marker.display()
        )
    });
    std::fs::write(
        &path,
        format!(
            "#!/bin/sh\n# Emulated bwrap semantics for the selftest's canaries: --version answers\n# with a parseable version, the process canary is isolated, the denied\n# canary is refused in the denial dialect, and the allow canary reads. The\n# payload program (/bin/cat or /bin/kill) is located in the argument list;\n# everything before it is the emulated bwrap flag set.\ncase \"$1\" in\n  --version)\n    echo \"bubblewrap 0.9.0\"\n    exit 0\n    ;;\nesac\ni=0\nprog=\"\"\nprog_idx=0\nfor arg in \"$@\"; do\n  i=$((i + 1))\n  case \"$arg\" in /bin/cat|/bin/kill) prog=\"$arg\"; prog_idx=$i; break;; esac\ndone\n[ -n \"$prog\" ] || exit 1\nshift \"$prog_idx\"\ncase \"$prog\" in\n  /bin/kill)\n    echo \"kill: no such process\" >&2\n    exit 1\n    ;;\n  /bin/cat)\n{fail_check}    target=\"$1\"\n    case \"$target\" in\n      *denied.txt*)\n        echo \"cat: $target: Permission denied\" >&2\n        exit 1\n        ;;\n      /proc/*)\n        echo \"cat: $target: No such file or directory\" >&2\n        exit 1\n        ;;\n      *)\n        exec /bin/cat \"$target\"\n        ;;\n    esac\n    ;;\nesac\n",
        ),
    )
    .expect("write the fake launcher");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).expect("chmod");
    path
}

#[test]
fn the_fake_launcher_reports_proc_as_absent() {
    let root = tempfile::tempdir().unwrap();
    let launcher = fake_bwrap_launcher(root.path(), None);
    let pid = std::process::id();
    for target in [format!("/proc/{pid}/cmdline"), "/proc/1/cmdline".to_owned()] {
        let output = std::process::Command::new(&launcher)
            .args(["--unshare-pid", "/bin/cat", &target])
            .output()
            .expect("run the fake launcher");
        assert!(!output.status.success(), "{target} must not be readable");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains("No such file or directory"),
            "{target}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let visible = root.path().join("visible.txt");
    std::fs::write(&visible, "seen").unwrap();
    let output = std::process::Command::new(&launcher)
        .args(["--unshare-pid", "/bin/cat", visible.to_str().unwrap()])
        .output()
        .expect("run the fake launcher");
    assert!(output.status.success(), "ordinary files must stay readable");
    assert_eq!(String::from_utf8_lossy(&output.stdout), "seen");
}

fn service(root: &std::path::Path) -> SandboxService {
    service_with_launcher(root, fake_bwrap_launcher(root, None))
}

fn service_with_launcher(root: &std::path::Path, launcher: std::path::PathBuf) -> SandboxService {
    SandboxService::for_test_with_launcher(
        SandboxConfig::default(),
        SandboxPaths {
            data_root: root.join("data"),
            socket: root.join("data/run/s.sock"),
        },
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
        launcher,
    )
}

fn workspace(root: &std::path::Path, name: &str) -> Vec<WorkspaceRoot> {
    let path = root.join(name);
    std::fs::create_dir_all(&path).unwrap();
    vec![WorkspaceRoot {
        path,
        mode: RootMode::Rw,
        primary: true,
    }]
}

struct FailingBridge(&'static str);

impl BridgeProbe for FailingBridge {
    fn probe<'a>(&'a self, _timeout_ms: u64) -> SeamFuture<'a, Result<(), BridgeProbeFailure>> {
        Box::pin(async move {
            Err(BridgeProbeFailure {
                step: self.0.to_owned(),
            })
        })
    }
}

#[tokio::test]
async fn a_failed_bridge_preflight_skips_bubblewrap_without_selftest() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let service = SandboxService::for_test(
        config,
        SandboxPaths {
            data_root: root.path().join("data"),
            socket: root.path().join("data/run/s.sock"),
        },
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
    )
    .with_test_bridge(Arc::new(FailingBridge("userns")));
    let session = service
        .prepare_with_proxy(
            &roots,
            SandboxMode::WorkspaceWrite,
            Some(ProxySession {
                endpoint: ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000),
                bridge_socket: None,
            }),
        )
        .await
        .unwrap();
    assert_eq!(session.report.selected, SandboxBackend::None);
    assert_eq!(session.report.enforcement, SandboxEnforcement::Unavailable);
    assert!(session.report.bridge.is_none());
    let bubblewrap = session
        .report
        .attempts
        .iter()
        .find(|attempt| attempt.backend == SandboxBackend::Bubblewrap)
        .expect("the bubblewrap attempt is recorded");
    assert_eq!(bubblewrap.outcome, AttemptOutcome::Skipped);
    assert_eq!(bubblewrap.detail, "proxy_bridge_unavailable: userns");
    assert_eq!(service.probe_count(), 1);
}

#[tokio::test]
async fn the_second_prepare_with_the_same_key_does_not_self_test_again() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    let first = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    let second = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(first.report, second.report);
    assert_eq!(service.probe_count(), 1);
}

#[tokio::test]
async fn invalidate_forces_a_new_probe() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    service.invalidate();
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(service.probe_count(), 2);
}

#[tokio::test]
async fn a_runtime_runner_fault_drops_the_entry_and_the_next_prepare_reprobes() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    service.record_runner_fault();
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(service.probe_count(), 2);
}

#[tokio::test]
async fn changing_the_roots_produces_a_new_probe() {
    let root = tempfile::tempdir().unwrap();
    let one = workspace(root.path(), "one");
    let two = workspace(root.path(), "two");
    let service = service(root.path());
    service
        .prepare(&one, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    service
        .prepare(&two, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(service.probe_count(), 2);
}

#[tokio::test]
async fn the_status_view_falls_back_to_the_cheap_report_and_names_the_coverage() {
    let root = tempfile::tempdir().unwrap();
    let service = service(root.path());
    assert!(service.status_view().is_none());
    service.cheap_probe();
    let view = service.status_view().expect("a cheap report exists");
    assert_eq!(view.reasons.last().unwrap(), "covers_shell_only");
}

#[tokio::test]
async fn a_prepared_report_replaces_the_cheap_one_in_the_status_view() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    service.cheap_probe();
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    let view = service.status_view().expect("a full report exists");
    assert_eq!(
        view.selected,
        SandboxBackendView::Bubblewrap,
        "probe reasons: {:?}",
        view.reasons
    );
    assert_eq!(service.selected_str(), "bubblewrap");
    assert_eq!(service.enforcement_str(), "full");
    assert_eq!(view.reasons.last().unwrap(), "covers_shell_only");
}

#[tokio::test]
async fn a_launcher_that_cannot_execute_is_rejected_and_falls_back_to_none() {
    use rsia_core::sandbox::{AttemptOutcome, SandboxBackend};

    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    // A missing path keeps this deterministic on a host that has bwrap.
    let missing = root.path().join("missing-bwrap");
    let service = SandboxService::for_test_with_launcher(
        SandboxConfig::default(),
        SandboxPaths {
            data_root: root.path().join("data"),
            socket: root.path().join("data/run/s.sock"),
        },
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
        missing,
    );
    let session = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(session.report.selected, SandboxBackend::None);
    assert!(session.report.fallback);
    assert!(session.sandbox.is_none());
    assert!(session.report.attempts.iter().any(|attempt| {
        attempt.outcome == AttemptOutcome::Rejected
            && attempt.detail.contains("sandbox unavailable")
    }));
}

#[tokio::test]
async fn the_injected_environment_service_also_probes_without_a_real_backend() {
    use std::sync::Arc;

    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let env = Arc::new(rsia_core::sandbox::MapEnv::from_pairs(
        root.path().to_path_buf(),
        Vec::new(),
    ));
    let service = SandboxService::for_test_with_env(
        SandboxConfig::default(),
        SandboxPaths {
            data_root: root.path().join("data"),
            socket: root.path().join("data/run/s.sock"),
        },
        PlatformInfo {
            // No host backend is probed in a container; the posture is the
            // container the deployment already placed rsia in.
            platform: Platform::Container,
            kernel: None,
            os: "container".into(),
            container: Some(ContainerSignals::from_parts(
                true,
                Some("0::/docker/test".into()),
            )),
        },
        env,
    );
    let session = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(
        session.report.selected,
        rsia_core::sandbox::SandboxBackend::DockerRuntime
    );
    assert_eq!(
        session.report.enforcement,
        rsia_extension::SandboxEnforcement::Partial
    );
    assert!(session.sandbox.is_none());
    assert_eq!(service.probe_count(), 1);
}

#[tokio::test]
async fn a_container_posture_needs_no_proxy_session() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        ..SandboxConfig::default()
    };
    let service = SandboxService::for_test(
        config,
        SandboxPaths {
            data_root: root.path().join("data"),
            socket: root.path().join("data/run/s.sock"),
        },
        PlatformInfo {
            platform: Platform::Container,
            kernel: None,
            os: "linux".into(),
            container: Some(ContainerSignals::from_parts(
                true,
                Some("0::/docker/test".into()),
            )),
        },
    );
    let session = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(session.report.selected, SandboxBackend::DockerRuntime);
    assert_eq!(
        session.report.dimensions.network,
        DimensionState::Unavailable
    );
    assert!(session.sandbox.is_none());
    assert!(
        session
            .report
            .attempts
            .iter()
            .any(|attempt| attempt.detail.contains("proxy_bridge_deferred"))
    );
    assert_eq!(service.probe_count(), 1);
}

/// A builder that can pause its first build after being armed.
#[derive(Default)]
struct GatedBuilder {
    armed: AtomicBool,
    started: Mutex<Option<tokio::sync::oneshot::Sender<()>>>,
    release: Mutex<Option<std::sync::mpsc::Receiver<()>>>,
}

impl GatedBuilder {
    fn arm(
        &self,
        started: tokio::sync::oneshot::Sender<()>,
        release: std::sync::mpsc::Receiver<()>,
    ) {
        if let Ok(mut slot) = self.started.lock() {
            *slot = Some(started);
        }
        if let Ok(mut slot) = self.release.lock() {
            *slot = Some(release);
        }
        self.armed.store(true, Ordering::SeqCst);
    }

    fn signal_started(&self) {
        if let Ok(mut slot) = self.started.lock()
            && let Some(sender) = slot.take()
        {
            let _ = sender.send(());
        }
    }

    fn wait_for_release(&self) {
        if let Ok(mut slot) = self.release.lock()
            && let Some(receiver) = slot.take()
        {
            let _ = receiver.recv();
        }
    }
}

impl CandidateBuilder for GatedBuilder {
    fn build(
        &self,
        _backend: SandboxBackend,
        _ruleset: &RuleSet,
        _config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason> {
        if self.armed.swap(false, Ordering::SeqCst) {
            self.signal_started();
            self.wait_for_release();
        }
        Ok(Arc::new(TestSandbox))
    }
}

/// A sandbox that answers the three canaries correctly.
///
/// The process canary is platform-specific: on Linux it reads the daemon's
/// `/proc/<pid>/cmdline`, and only ENOENT proves an isolated pid namespace
/// (`selftest::process_verdict`). macOS signals the pid instead, where any
/// failure is proof.
struct TestSandbox;

impl Sandbox for TestSandbox {
    fn execute(
        &self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        let target = req.argv.get(1).cloned().unwrap_or_default();
        let output = if target.contains("allowed") {
            SandboxOutput::new(0, b"canary\n".to_vec(), Vec::new())
        } else if target.starts_with("/proc/") {
            SandboxOutput::new(
                1,
                Vec::new(),
                format!("cat: {target}: No such file or directory").into_bytes(),
            )
        } else {
            SandboxOutput::new(1, Vec::new(), b"Permission denied".to_vec())
        };
        Box::pin(async move { Ok(output) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Full
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_invalidation_during_another_keys_probe_drops_the_stale_entry() {
    for use_runner_fault in [false, true] {
        let root = tempfile::tempdir().unwrap();
        let roots_a = workspace(root.path(), "a");
        let roots_b = workspace(root.path(), "b");
        let builder = Arc::new(GatedBuilder::default());
        let service = Arc::new(
            SandboxService::for_test(
                SandboxConfig::default(),
                SandboxPaths {
                    data_root: root.path().join("data"),
                    socket: root.path().join("data/run/s.sock"),
                },
                PlatformInfo {
                    platform: Platform::Linux,
                    kernel: None,
                    os: "linux".into(),
                    container: None,
                },
            )
            .with_test_builder(builder.clone()),
        );

        let first = service
            .prepare(&roots_a, SandboxMode::WorkspaceWrite)
            .await
            .unwrap();
        assert_eq!(service.probe_count(), 1);

        let (started_tx, started_rx) = tokio::sync::oneshot::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        builder.arm(started_tx, release_rx);

        let in_flight = Arc::clone(&service);
        let b_roots = roots_b.clone();
        let handle = tokio::spawn(async move {
            in_flight
                .prepare(&b_roots, SandboxMode::WorkspaceWrite)
                .await
        });

        started_rx.await.expect("the second probe starts");
        if use_runner_fault {
            service.record_runner_fault();
        } else {
            service.invalidate();
        }
        release_tx.send(()).unwrap();
        let second = handle.await.unwrap().unwrap();
        assert_eq!(second.report.selected, SandboxBackend::Bubblewrap);

        let third = service
            .prepare(&roots_a, SandboxMode::WorkspaceWrite)
            .await
            .unwrap();
        assert_eq!(
            service.probe_count(),
            3,
            "runner_fault={use_runner_fault}: the old key must re-probe"
        );
        assert!(
            !Arc::ptr_eq(&first.report, &third.report),
            "the stale cached session must not be served"
        );
    }
}

/// The daemon puts the service in shared state, so it must be shareable.
#[test]
fn the_service_is_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SandboxService>();
}

/// The policy segment states facts only after a full self-tested probe.
#[tokio::test]
async fn facts_are_absent_before_the_full_probe_and_match_its_report_after() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    service.cheap_probe();
    assert_eq!(
        service.facts(SandboxMode::WorkspaceWrite),
        None,
        "a cheap report cannot prove the enforcement, backend, or egress policy"
    );
    let session = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    let facts = service
        .facts(SandboxMode::WorkspaceWrite)
        .expect("a completed full probe supplies facts");
    assert_eq!(facts.mode, SandboxMode::WorkspaceWrite);
    assert_eq!(facts.enforcement, session.report.enforcement);
    assert_eq!(facts.backend, session.report.selected);
    assert_eq!(facts.network_egress, session.report.network_egress);
}

/// Facts never mix this turn's mode with another mode's probe.
#[tokio::test]
async fn facts_are_tagged_with_the_mode_the_latest_probe_ran_under() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let service = service(root.path());
    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert!(
        service.facts(SandboxMode::WorkspaceWrite).is_some(),
        "the probe ran under workspace_write"
    );
    assert_eq!(
        service.facts(SandboxMode::ReadOnly),
        None,
        "a workspace_write report cannot describe a read_only turn"
    );

    service
        .prepare(&roots, SandboxMode::ReadOnly)
        .await
        .unwrap();
    assert_eq!(
        service.facts(SandboxMode::WorkspaceWrite),
        None,
        "the latest probe now ran under read_only"
    );
    let facts = service
        .facts(SandboxMode::ReadOnly)
        .expect("the read_only probe supplies facts");
    assert_eq!(facts.mode, SandboxMode::ReadOnly);
}

#[tokio::test]
async fn proxy_prepare_without_an_endpoint_fails_closed() {
    use rsia_core::sandbox::{NetworkEgress, NetworkPolicy};

    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let service = SandboxService::for_test(
        config,
        SandboxPaths {
            data_root: root.path().join("data"),
            socket: root.path().join("data/run/s.sock"),
        },
        PlatformInfo {
            platform: Platform::Linux,
            kernel: None,
            os: "linux".into(),
            container: None,
        },
    );
    let error = match service.prepare(&roots, SandboxMode::WorkspaceWrite).await {
        Ok(_) => panic!("a proxy policy without an endpoint must fail closed"),
        Err(error) => error,
    };
    assert!(error.to_string().contains("proxy_unavailable"), "{error}");
    assert_eq!(
        service.probe_count(),
        0,
        "no probe may run without an endpoint"
    );
}

#[tokio::test]
async fn equal_config_reuses_the_service_and_a_distinct_one_gets_its_own_probe() {
    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let base = SandboxConfig::default();
    let proxy = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy {
            allow: vec!["api.example".into()],
            ..NetworkPolicy::default()
        }),
        ..SandboxConfig::default()
    };
    let service = Arc::new(service(root.path()));
    let child = service.for_config(&proxy);
    assert!(Arc::ptr_eq(&service.for_config(&proxy), &child));
    assert!(Arc::ptr_eq(&service.for_config(&base), &service));
    assert_eq!(child.config().network_egress, NetworkEgress::Proxy);

    service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    child
        .prepare_with_proxy(
            &roots,
            SandboxMode::WorkspaceWrite,
            Some(ProxySession {
                endpoint: ProxyEndpoint::new("127.0.0.1".parse().unwrap(), 41000),
                bridge_socket: None,
            }),
        )
        .await
        .unwrap();
    assert_eq!(service.probe_count(), 1);
    assert_eq!(child.probe_count(), 1);

    let child_facts = child
        .facts(SandboxMode::WorkspaceWrite)
        .expect("child facts");
    assert_eq!(child_facts.proxy_hosts, Some(1));
    assert_eq!(
        service
            .facts(SandboxMode::WorkspaceWrite)
            .unwrap()
            .proxy_hosts,
        None
    );
}

#[test]
fn an_unprobed_service_reports_its_requested_policy() {
    let root = tempfile::tempdir().unwrap();
    let config = SandboxConfig {
        backend: BackendPreference::None,
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let child = Arc::new(service(root.path())).for_config(&config);
    let view = child.session_status_view();
    assert_eq!(view.requested, SandboxPreferenceView::None);
    assert_eq!(view.network_egress, Some(NetworkEgressView::Proxy));
    assert!(view.reasons.iter().any(|reason| reason == "not_probed"));
    assert_eq!(
        view.reasons.last().map(String::as_str),
        Some("covers_shell_only")
    );
    assert_eq!(view.enforcement, EnforcementView::Unavailable);
}

#[tokio::test]
async fn an_expired_failed_probe_recovers_on_the_next_prepare() {
    use std::time::Duration;

    let root = tempfile::tempdir().unwrap();
    let roots = workspace(root.path(), "w");
    let fail_marker = root.path().join("fail-selftest");
    std::fs::write(&fail_marker, "fail").unwrap();
    let service = service_with_launcher(
        root.path(),
        fake_bwrap_launcher(root.path(), Some(&fail_marker)),
    )
    .with_test_failed_probe_ttl(Duration::from_millis(1000));

    let first = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(first.report.selected, SandboxBackend::None);
    assert_eq!(service.probe_count(), 1);

    let second = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(second.report.selected, SandboxBackend::None);
    assert_eq!(
        service.probe_count(),
        1,
        "within the TTL the failure is served"
    );

    std::fs::remove_file(&fail_marker).unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;

    let third = service
        .prepare(&roots, SandboxMode::WorkspaceWrite)
        .await
        .unwrap();
    assert_eq!(third.report.selected, SandboxBackend::Bubblewrap);
    assert!(third.sandbox.is_some());
    assert_eq!(service.probe_count(), 2);
}
