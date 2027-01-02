#![allow(dead_code, unused_imports)]
use rsia_core::sandbox::classify::Classified;
use rsia_core::sandbox::{
    AttemptOutcome, BackendPreference, ContainerSignals, DimensionState, Launcher, LauncherKind,
    Locator, NetworkEgress, Platform, PlatformFacts, PlatformInfo, RejectReason, SandboxBackend,
    SandboxConfig, SandboxDimension, SandboxDimensions, SystemClock, cheap_report, classify,
};
use std::path::{Path, PathBuf};

struct FixedLocator {
    path: Option<PathBuf>,
    version: Option<String>,
}

struct PanicLocator;

impl Locator for PanicLocator {
    fn locate(
        &self,
        _backend: SandboxBackend,
        _platform: Platform,
        _cwd: &Path,
        _timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        panic!("the probe must reject a platform mismatch before calling the locator");
    }
}

impl Locator for FixedLocator {
    fn locate(
        &self,
        _backend: SandboxBackend,
        _platform: Platform,
        _cwd: &Path,
        _timeout_ms: u64,
    ) -> Result<Launcher, RejectReason> {
        match (&self.path, &self.version) {
            (Some(path), version) => Ok(Launcher {
                path: path.clone(),
                kind: LauncherKind::Bubblewrap,
                version: version.clone(),
            }),
            (None, _) => Err(RejectReason {
                code: "launcher_missing",
                detail: "bwrap not found".to_owned(),
            }),
        }
    }
}

fn info(platform: Platform) -> PlatformInfo {
    PlatformInfo {
        platform,
        kernel: Some("6.1".to_owned()),
        os: "linux".to_owned(),
        container: match platform {
            Platform::Container => Some(ContainerSignals::from_parts(
                true,
                Some("0::/docker/test".to_owned()),
            )),
            Platform::ContainerUnresolved => Some(ContainerSignals::from_parts(
                true,
                Some("0::/user.slice".to_owned()),
            )),
            _ => None,
        },
    }
}

#[test]
fn linux_auto_reports_a_bubblewrap_candidate_without_selecting_it() {
    let locator = FixedLocator {
        path: Some("/usr/bin/bwrap".into()),
        version: Some("0.9.0".to_owned()),
    };
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Linux),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert_eq!(report.attempts[0].backend, SandboxBackend::Bubblewrap);
    assert_eq!(report.attempts[0].outcome, AttemptOutcome::Skipped);
    assert_eq!(report.attempts[0].detail, "selftest_pending");
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
}

#[test]
fn linux_auto_falls_back_to_none_and_reports_it() {
    let locator = FixedLocator {
        path: None,
        version: None,
    };
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Linux),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert!(!report.fallback);
    assert!(
        report
            .attempts
            .iter()
            .any(|attempt| attempt.detail.starts_with("launcher_missing"))
    );
}

#[test]
fn explicit_deferred_backends_never_fall_back() {
    for (name, backend) in [
        (BackendPreference::Landlock, SandboxBackend::Landlock),
        (BackendPreference::Firejail, SandboxBackend::Firejail),
        (BackendPreference::Docker, SandboxBackend::Docker),
    ] {
        let config = SandboxConfig {
            network_egress: NetworkEgress::Deny,
            backend: name,
            ..SandboxConfig::default()
        };
        let locator = FixedLocator {
            path: Some("/usr/bin/bwrap".into()),
            version: Some("0.9.0".to_owned()),
        };
        let report = cheap_report(
            &config,
            &info(Platform::Linux),
            &locator,
            Path::new("/w"),
            &SystemClock,
        );
        assert_eq!(report.selected, SandboxBackend::None);
        assert!(!report.fallback);
        assert!(report.attempts.iter().any(
            |attempt| attempt.backend == backend && attempt.outcome == AttemptOutcome::Deferred
        ));
    }
}

#[test]
fn a_container_reports_the_docker_runtime_posture() {
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Container),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.selected, SandboxBackend::DockerRuntime);
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Partial
    );
    assert_eq!(report.dimensions, SandboxDimensions::docker_runtime(false));
    assert!(!report.fallback);
    assert_eq!(report.attempts.len(), 1);
    assert_eq!(report.attempts[0].outcome, AttemptOutcome::Selected);
    assert!(report.attempts[0].detail.starts_with("docker-runtime: "));
    assert!(report.attempts[0].detail.contains("dockerenv=present"));
}

#[test]
fn explicit_docker_in_a_container_is_the_same_posture_without_fallback() {
    let config = SandboxConfig {
        backend: BackendPreference::Docker,
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::Container),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.requested, BackendPreference::Docker);
    assert_eq!(report.selected, SandboxBackend::DockerRuntime);
    assert!(!report.fallback);
}

#[test]
fn explicit_deferred_backends_in_a_container_stay_deferred() {
    for backend in [BackendPreference::Landlock, BackendPreference::Firejail] {
        let config = SandboxConfig {
            backend,
            ..SandboxConfig::default()
        };
        let report = cheap_report(
            &config,
            &info(Platform::Container),
            &PanicLocator,
            Path::new("/w"),
            &SystemClock,
        );
        assert_eq!(report.selected, SandboxBackend::None);
        assert!(report.attempts.iter().any(|attempt| {
            attempt.outcome == AttemptOutcome::Deferred
                && attempt.detail.starts_with("deferred_to_v0_2")
        }));
    }
}

#[test]
fn an_unresolved_container_fails_closed() {
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::ContainerUnresolved),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
    assert_eq!(
        report.dimensions,
        SandboxDimensions {
            files: DimensionState::Unavailable,
            network: DimensionState::Unavailable,
            sockets: DimensionState::Unavailable,
            process: DimensionState::Unavailable,
        }
    );
    assert!(
        report.attempts[0]
            .detail
            .starts_with("container_unresolved: ")
    );
}

#[test]
fn container_proxy_egress_records_the_deferred_bridge() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::Container),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.dimensions.network, DimensionState::Unavailable);
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Partial
    );
    assert!(report.attempts[0].detail.contains("proxy_bridge_deferred"));
}

#[test]
fn windows_still_reports_windows_deferred() {
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Windows),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert!(
        report
            .attempts
            .iter()
            .any(|attempt| attempt.detail.starts_with("windows_deferred"))
    );
}

#[test]
fn explicit_seatbelt_on_linux_is_rejected_before_the_locator() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        backend: BackendPreference::Seatbelt,
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::Linux),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.attempts.len(), 1);
    assert_eq!(report.attempts[0].backend, SandboxBackend::Seatbelt);
    assert_eq!(report.attempts[0].outcome, AttemptOutcome::Rejected);
    assert!(
        report.attempts[0]
            .detail
            .starts_with("unsupported_platform")
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert!(!report.fallback);
    assert_eq!(
        report.enforcement,
        rsia_extension::SandboxEnforcement::Unavailable
    );
}

#[test]
fn explicit_bubblewrap_on_macos_is_rejected_before_the_locator() {
    let config = SandboxConfig {
        network_egress: NetworkEgress::Deny,
        backend: BackendPreference::Bubblewrap,
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::MacOs),
        &PanicLocator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(report.attempts.len(), 1);
    assert_eq!(report.attempts[0].backend, SandboxBackend::Bubblewrap);
    assert_eq!(report.attempts[0].outcome, AttemptOutcome::Rejected);
    assert!(
        report.attempts[0]
            .detail
            .starts_with("unsupported_platform")
    );
    assert_eq!(report.selected, SandboxBackend::None);
    assert!(!report.fallback);
}

#[test]
fn container_detection_prefers_docker_env() {
    let facts = PlatformFacts {
        os: "linux".to_owned(),
        docker_env: true,
        cgroup: None,
        kernel: None,
    };
    assert_eq!(
        rsia_core::sandbox::detect_platform(&facts).platform,
        Platform::Container
    );
}

#[test]
fn bwrap_userns_failure_is_a_runner_fault() {
    let stderr = b"bwrap: Creating new namespace failed: Operation not permitted\n";
    assert!(matches!(
        classify(SandboxBackend::Bubblewrap, 1, stderr),
        Classified::RunnerFault { .. }
    ));
}

#[test]
fn a_plain_kernel_denial_is_a_denial() {
    let stderr = b"cat: /home/u/.ssh/id_rsa: Permission denied\n";
    assert_eq!(
        classify(SandboxBackend::Bubblewrap, 1, stderr),
        Classified::Denied
    );
}

#[test]
fn an_ordinary_nonzero_exit_is_ordinary() {
    assert_eq!(
        classify(
            SandboxBackend::Bubblewrap,
            2,
            b"ls: nope: No such file or directory\n"
        ),
        Classified::Ordinary
    );
}

#[test]
fn seatbelt_profile_errors_are_runner_faults_and_denials_are_denials() {
    assert!(matches!(
        classify(
            SandboxBackend::Seatbelt,
            65,
            b"sandbox-exec: invalid profile\n"
        ),
        Classified::RunnerFault { .. }
    ));
    assert_eq!(
        classify(
            SandboxBackend::Seatbelt,
            1,
            b"cat: /x: Operation not permitted\n"
        ),
        Classified::Denied
    );
}

#[test]
fn dimension_states_start_unavailable_in_the_cheap_report() {
    let locator = FixedLocator {
        path: Some("/usr/bin/bwrap".into()),
        version: Some("0.9.0".to_owned()),
    };
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Linux),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    assert_eq!(
        report.dimensions,
        rsia_core::sandbox::SandboxDimensions {
            files: DimensionState::Unavailable,
            network: DimensionState::Unavailable,
            sockets: DimensionState::Unavailable,
            process: DimensionState::Unavailable,
        }
    );
    assert_eq!(report.attempts[0].backend, SandboxBackend::Bubblewrap);
}

#[test]
fn every_named_dimension_is_unavailable_in_the_cheap_report() {
    let locator = FixedLocator {
        path: Some("/usr/bin/bwrap".into()),
        version: Some("0.9.0".to_owned()),
    };
    let report = cheap_report(
        &SandboxConfig::default(),
        &info(Platform::Linux),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    for dimension in [
        SandboxDimension::Files,
        SandboxDimension::Network,
        SandboxDimension::Sockets,
        SandboxDimension::Process,
    ] {
        let observed = match dimension {
            SandboxDimension::Files => report.dimensions.files,
            SandboxDimension::Network => report.dimensions.network,
            SandboxDimension::Sockets => report.dimensions.sockets,
            SandboxDimension::Process => report.dimensions.process,
        };
        assert_eq!(observed, DimensionState::Unavailable);
    }
}

#[test]
fn linux_auto_under_proxy_offers_bubblewrap_for_selftest() {
    use rsia_core::sandbox::NetworkPolicy;

    let locator = FixedLocator {
        path: Some("/usr/bin/bwrap".into()),
        version: Some("0.9.0".to_owned()),
    };
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::Linux),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    let bwrap = report
        .attempts
        .iter()
        .find(|attempt| attempt.backend == SandboxBackend::Bubblewrap)
        .unwrap();
    assert_eq!(bwrap.outcome, AttemptOutcome::Skipped);
    assert_eq!(bwrap.detail, "selftest_pending");
}

#[test]
fn macos_auto_under_proxy_still_offers_seatbelt() {
    use rsia_core::sandbox::NetworkPolicy;

    let locator = FixedLocator {
        path: Some("/usr/bin/sandbox-exec".into()),
        version: None,
    };
    let config = SandboxConfig {
        network_egress: NetworkEgress::Proxy,
        policy: Some(NetworkPolicy::default()),
        ..SandboxConfig::default()
    };
    let report = cheap_report(
        &config,
        &info(Platform::MacOs),
        &locator,
        Path::new("/w"),
        &SystemClock,
    );
    let seatbelt = report
        .attempts
        .iter()
        .find(|attempt| attempt.backend == SandboxBackend::Seatbelt)
        .unwrap();
    assert_eq!(seatbelt.outcome, AttemptOutcome::Skipped);
}

#[test]
fn a_seatbelt_execvp_failure_is_a_payload_spawn_not_a_runner_fault() {
    let stderr =
        b"sandbox-exec: execvp() of '/nonexistent-cmd' failed: No such file or directory\n";
    assert_eq!(
        classify(SandboxBackend::Seatbelt, 71, stderr),
        Classified::Spawn {
            detail: "/nonexistent-cmd".to_owned()
        }
    );
}
