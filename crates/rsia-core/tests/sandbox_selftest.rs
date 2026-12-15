#![allow(dead_code, unused_imports)]
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rsia_core::sandbox::selftest::{SelfTestFailure, run as run_selftest};
use rsia_core::sandbox::{
    CandidateBuilder, Launcher, LauncherKind, Locator, NetworkEgress, Platform, PlatformInfo,
    ProbeCanaries, RejectReason, RuleSet, SandboxBackend, SandboxConfig, SandboxPaths, SystemClock,
    SystemEnv,
};
use rsia_extension::{
    CallCtx, Sandbox, SandboxEnforcement, SandboxError, SandboxOutput, SandboxRequest, SeamFuture,
};

struct Fake {
    allow: bool,
    deny_readable: bool,
    process_readable: bool,
    process_eacces: bool,
    runner_fault: bool,
    loopback_ok: bool,
}

impl Sandbox for Fake {
    fn execute(
        &self,
        req: SandboxRequest,
        _ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<SandboxOutput, SandboxError>> {
        if self.runner_fault {
            return Box::pin(async { Err(SandboxError::SandboxUnavailable) });
        }
        if req.argv.first().map(String::as_str) == Some("/usr/bin/perl") {
            let output = if self.loopback_ok {
                SandboxOutput::new(0, Vec::new(), Vec::new())
            } else {
                SandboxOutput::new(
                    255,
                    Vec::new(),
                    b"connect: Operation not permitted".to_vec(),
                )
            };
            return Box::pin(async move { Ok(output) });
        }
        let target = req.argv.get(1).cloned().unwrap_or_default();
        let output = if target.contains("allowed") {
            if self.allow {
                SandboxOutput::new(0, b"canary\n".to_vec(), Vec::new())
            } else {
                SandboxOutput::new(1, Vec::new(), b"Permission denied".to_vec())
            }
        } else if target.contains("denied") {
            if self.deny_readable {
                SandboxOutput::new(0, b"secret\n".to_vec(), Vec::new())
            } else {
                SandboxOutput::new(1, Vec::new(), b"Permission denied".to_vec())
            }
        } else if self.process_readable {
            SandboxOutput::new(0, b"/sbin/init\0".to_vec(), Vec::new())
        } else if self.process_eacces {
            SandboxOutput::new(
                1,
                Vec::new(),
                b"cat: /proc/7/cmdline: Permission denied".to_vec(),
            )
        } else {
            SandboxOutput::new(
                1,
                Vec::new(),
                b"cat: /proc/7/cmdline: No such file or directory".to_vec(),
            )
        };
        Box::pin(async move { Ok(output) })
    }

    fn enforcement(&self) -> SandboxEnforcement {
        SandboxEnforcement::Unavailable
    }
}

async fn selftest(sandbox: Fake) -> Result<(), SelfTestFailure> {
    selftest_under(sandbox, NetworkEgress::Deny).await
}

async fn selftest_under(sandbox: Fake, egress: NetworkEgress) -> Result<(), SelfTestFailure> {
    selftest_on(sandbox, SandboxBackend::Seatbelt, egress).await
}

async fn selftest_on(
    sandbox: Fake,
    backend: SandboxBackend,
    egress: NetworkEgress,
) -> Result<(), SelfTestFailure> {
    let canaries = ProbeCanaries {
        allowed: "/probe/allowed".into(),
        denied: "/probe/denied".into(),
    };
    run_selftest(&sandbox, &canaries, 500, backend, egress, None, None).await
}

#[tokio::test]
async fn all_three_canaries_pass() {
    assert!(
        selftest(Fake {
            allow: true,
            deny_readable: false,
            process_readable: false,
            process_eacces: false,
            runner_fault: false,
            loopback_ok: true,
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn an_unreadable_allowed_canary_fails_the_candidate() {
    assert!(matches!(
        selftest(Fake {
            allow: false,
            deny_readable: false,
            process_readable: false,
            process_eacces: false,
            runner_fault: false,
            loopback_ok: true,
        })
        .await,
        Err(SelfTestFailure::Incomplete { .. })
    ));
}

#[tokio::test]
async fn a_readable_denied_canary_is_a_violation() {
    assert!(matches!(
        selftest(Fake {
            allow: true,
            deny_readable: true,
            process_readable: false,
            process_eacces: false,
            runner_fault: false,
            loopback_ok: true,
        })
        .await,
        Err(SelfTestFailure::Violation(_))
    ));
}

#[tokio::test]
async fn a_visible_daemon_canary_fails_the_candidate() {
    assert!(matches!(
        selftest(Fake {
            allow: true,
            deny_readable: false,
            process_readable: true,
            process_eacces: false,
            runner_fault: false,
            loopback_ok: true,
        })
        .await,
        Err(SelfTestFailure::Incomplete { .. })
    ));
}

#[cfg(not(target_os = "macos"))]
#[tokio::test]
async fn a_permission_denied_process_canary_is_not_isolation_proof() {
    // EACCES also happens when the host /proc is visible but ptrace is denied.
    assert!(matches!(
        selftest(Fake {
            allow: true,
            deny_readable: false,
            process_readable: false,
            process_eacces: true,
            runner_fault: false,
            loopback_ok: true,
        })
        .await,
        Err(SelfTestFailure::Incomplete { detail })
            if detail.starts_with("selftest_process_visible")
    ));
}

#[tokio::test]
async fn a_missing_daemon_pid_passes_the_process_canary() {
    assert!(
        selftest(Fake {
            allow: true,
            deny_readable: false,
            process_readable: false,
            process_eacces: false,
            runner_fault: false,
            loopback_ok: true,
        })
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn an_allow_candidate_must_complete_the_loopback_round_trip() {
    assert!(
        selftest_under(
            Fake {
                allow: true,
                deny_readable: false,
                process_readable: false,
                process_eacces: false,
                runner_fault: false,
                loopback_ok: true,
            },
            NetworkEgress::Allow,
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn a_blocked_loopback_fails_an_allow_candidate() {
    assert!(matches!(
        selftest_under(
            Fake {
                allow: true,
                deny_readable: false,
                process_readable: false,
                process_eacces: false,
                runner_fault: false,
                loopback_ok: false,
            },
            NetworkEgress::Allow,
        )
        .await,
        Err(SelfTestFailure::Incomplete { detail }) if detail == "selftest_network_loopback"
    ));
}

#[tokio::test]
async fn a_non_seatbelt_allow_candidate_never_runs_the_loopback_canary() {
    // The loopback leg executes `/usr/bin/perl`, which a Linux host need not
    // ship; bubblewrap under `allow` shares the host network namespace, so
    // there is no loopback grant to prove. A blocked loopback must not fail it.
    assert!(
        selftest_on(
            Fake {
                allow: true,
                deny_readable: false,
                process_readable: false,
                process_eacces: false,
                runner_fault: false,
                loopback_ok: false,
            },
            SandboxBackend::Bubblewrap,
            NetworkEgress::Allow,
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn a_deny_candidate_never_runs_the_loopback_canary() {
    // The loopback leg proves an egress grant. Under `deny` there is no grant
    // to prove, so a blocked loopback is the expected policy and not a failure.
    assert!(
        selftest_under(
            Fake {
                allow: true,
                deny_readable: false,
                process_readable: false,
                process_eacces: false,
                runner_fault: false,
                loopback_ok: false,
            },
            NetworkEgress::Deny,
        )
        .await
        .is_ok()
    );
}

#[tokio::test]
async fn a_spawn_error_is_a_runner_fault() {
    assert!(matches!(
        selftest(Fake {
            allow: true,
            deny_readable: false,
            process_readable: false,
            process_eacces: false,
            runner_fault: true,
            loopback_ok: true,
        })
        .await,
        Err(SelfTestFailure::RunnerFault { .. })
    ));
}

struct AlwaysLocator;

impl Locator for AlwaysLocator {
    fn locate(
        &self,
        _backend: SandboxBackend,
        _platform: Platform,
        _cwd: &Path,
        _timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        Ok(Launcher {
            path: PathBuf::from("/usr/bin/bwrap"),
            kind: LauncherKind::Bubblewrap,
            version: Some("0.9.0".to_owned()),
        })
    }
}

struct FakeBuilder(Arc<Fake>);

impl CandidateBuilder for FakeBuilder {
    fn build(
        &self,
        _backend: SandboxBackend,
        _ruleset: &RuleSet,
        _config: &SandboxConfig,
    ) -> Result<Arc<dyn Sandbox>, RejectReason> {
        Ok(self.0.clone())
    }
}

#[derive(Default)]
struct RecordingAudit(std::sync::Mutex<Vec<rsia_core::sandbox::SandboxAuditEvent>>);

impl rsia_core::sandbox::SandboxAuditSink for RecordingAudit {
    fn record(&self, event: rsia_core::sandbox::SandboxAuditEvent) {
        self.0.lock().unwrap().push(event);
    }
}

#[tokio::test]
async fn a_fake_backend_that_reads_the_denied_canary_is_reported_unavailable() {
    let root = tempfile::tempdir().unwrap();
    let workspace = root.path().join("w");
    std::fs::create_dir_all(&workspace).unwrap();
    let info = PlatformInfo {
        platform: Platform::Linux,
        kernel: None,
        os: "linux".to_owned(),
        container: None,
    };
    let paths = SandboxPaths {
        data_root: root.path().join("data"),
        socket: root.path().join("data/run/s.sock"),
    };
    let fake = Arc::new(Fake {
        allow: true,
        deny_readable: true,
        process_readable: false,
        process_eacces: false,
        runner_fault: false,
        loopback_ok: true,
    });
    let audit = RecordingAudit::default();
    let result = rsia_core::sandbox::full_probe::full_probe(
        &rsia_core::sandbox::SandboxConfig::default(),
        &[rsia_core::domain::WorkspaceRoot {
            path: workspace,
            mode: rsia_protocol::RootMode::Rw,
            primary: true,
        }],
        rsia_protocol::SandboxMode::WorkspaceWrite,
        &paths,
        &rsia_core::sandbox::ProbeContext {
            env: &SystemEnv,
            info: &info,
            locator: &AlwaysLocator,
            builder: &FakeBuilder(fake),
            clock: &SystemClock,
            audit: &audit,
            proxy: None,
            bridge: &rsia_core::sandbox::AlwaysReadyBridge,
            bridge_socket: None,
            tool: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(result.report.selected, SandboxBackend::None);
    assert_eq!(
        result.report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
    assert!(
        result
            .report
            .attempts
            .iter()
            .any(|attempt| attempt.outcome == rsia_core::sandbox::AttemptOutcome::SelfTestFailed)
    );
    assert!(result.sandbox.is_none());

    let events = audit.0.lock().unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(
        events[0].kind,
        rsia_core::sandbox::SandboxAuditKind::Violation
    );
    assert_eq!(
        events[0].reasons,
        vec!["selftest_denied_readable".to_owned()]
    );

    let probe_root = paths.data_root.join("tmp").join("probe");
    let leftovers = std::fs::read_dir(&probe_root)
        .map(|entries| entries.count())
        .unwrap_or(0);
    assert_eq!(leftovers, 0, "the canary directory must be removed");
}

#[test]
fn the_proxy_bypass_script_targets_the_given_port() {
    let argv = rsia_core::sandbox::selftest::proxy_bypass_argv(41234);
    assert_eq!(argv[0], "/usr/bin/perl");
    assert!(argv[2].contains("PeerPort=>41234"), "{}", argv[2]);
    assert!(argv[2].contains("127.0.0.1"));
}

#[test]
fn an_http_status_line_is_parsed() {
    assert_eq!(
        rsia_core::sandbox::selftest::status_code("HTTP/1.1 403 Forbidden"),
        Some(403)
    );
    assert_eq!(
        rsia_core::sandbox::selftest::status_code("HTTP/1.1 200 Connection Established"),
        Some(200)
    );
    assert_eq!(rsia_core::sandbox::selftest::status_code("garbage"), None);
}
