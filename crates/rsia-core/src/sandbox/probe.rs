//! The cheap startup probe and report construction (spec 53 §4.1, §3.2).
//!
//! The cheap probe runs at startup, before any workspace roots exist. It
//! resolves the launcher candidates and their versions but performs no
//! self-test, so it selects no launcher backend: every candidate that survives
//! is recorded as `Skipped` with `selftest_pending`, and every dimension is
//! `Unavailable`. The one exception is a container posture (spec 53.1): the
//! deployment already established the boundary and there is nothing to
//! self-test, so it is selected here. The full probe later walks those
//! `Skipped` attempts and selects the first candidate that passes its self-test.

use std::path::Path;

use rsia_extension::SandboxEnforcement;

use super::clock::Clock;
use super::container::{CONTAINER_UNRESOLVED, DOCKER_RUNTIME_POSTURE};
use super::launcher::{Locator, UNSUPPORTED_PLATFORM};
use super::platform::{Platform, PlatformInfo};
use super::{
    AttemptOutcome, BackendPreference, DimensionState, NetworkEgress, ProbeAttempt, ProbeReport,
    SandboxBackend, SandboxConfig, SandboxDimensions,
};

/// Windows backends are deferred to feature 53.1.
pub const WINDOWS_DEFERRED: &str = "windows_deferred";
/// The backend belongs to feature 53.1.
pub const DEFERRED_TO_V0_2: &str = "deferred_to_v0_2";
/// The deployment explicitly asked for no sandbox.
pub const CONFIGURED_NONE: &str = "configured_none";
/// The startup probe deliberately stops before the self-test.
pub const STARTUP_PROBE_ONLY: &str = "startup_probe_only";
/// The bubblewrap proxy bridge that belongs to the deferred container path.
///
/// Feature 139.2 delivers the Linux bridge, so bubblewrap no longer produces
/// this identifier; the container backend (53.1) keeps it for its own probe.
pub const PROXY_BRIDGE_DEFERRED: &str = "proxy_bridge_deferred";
/// The Linux bridge could not be established on this host.
pub const PROXY_BRIDGE_UNAVAILABLE: &str = "proxy_bridge_unavailable";

/// A candidate that survived resolution but is not yet self-tested.
const SELFTEST_PENDING: &str = "selftest_pending";
/// The `Auto` order always ends with the unsandboxed fallback.
const AUTO_NONE: &str = "auto_none";

/// Run the cheap probe and build its report.
///
/// On a host the report's `selected` is [`SandboxBackend::None`], `fallback` is
/// false, and `enforcement` is `Unavailable`: only a full probe can select. A
/// container posture is the exception: its boundary is not rsia's to prove, so
/// it reports `DockerRuntime` directly. `config_hash` and `probed_at` make the
/// report cacheable.
#[must_use]
pub fn cheap_report(
    config: &SandboxConfig,
    info: &PlatformInfo,
    locator: &dyn Locator,
    workspace_cwd: &Path,
    clock: &dyn Clock,
) -> ProbeReport {
    let mut report = ProbeReport {
        requested: config.backend,
        selected: SandboxBackend::None,
        enforcement: SandboxEnforcement::Unavailable,
        dimensions: SandboxDimensions {
            files: DimensionState::Unavailable,
            network: DimensionState::Unavailable,
            sockets: DimensionState::Unavailable,
            process: DimensionState::Unavailable,
        },
        attempts: Vec::new(),
        fallback: false,
        abi: None,
        kernel: info.kernel.clone(),
        platform: info.os.clone(),
        probed_at: clock.now(),
        config_hash: config.hash(),
        network_egress: config.network_egress,
        bridge: None,
    };

    match info.platform {
        Platform::Container => {
            if matches!(
                config.backend,
                BackendPreference::Auto | BackendPreference::Docker
            ) {
                let proxied = config.network_egress == NetworkEgress::Proxy;
                let detail = info.container.as_ref().map_or_else(
                    || format!("{DOCKER_RUNTIME_POSTURE}: signals=not_recorded"),
                    |signals| signals.detail(proxied),
                );
                report.selected = SandboxBackend::DockerRuntime;
                report.dimensions = SandboxDimensions::docker_runtime(proxied);
                report.enforcement = report.dimensions.enforcement();
                report.attempts.push(attempt(
                    SandboxBackend::DockerRuntime,
                    AttemptOutcome::Selected,
                    &detail,
                ));
                return report;
            }
        }
        Platform::ContainerUnresolved => {
            let detail = info.container.as_ref().map_or_else(
                || format!("{CONTAINER_UNRESOLVED}: signals=not_recorded"),
                |signals| signals.detail(false),
            );
            report.attempts.push(attempt(
                SandboxBackend::None,
                AttemptOutcome::Rejected,
                &detail,
            ));
            return report;
        }
        Platform::Windows => {
            report.attempts.push(attempt(
                SandboxBackend::None,
                AttemptOutcome::Deferred,
                WINDOWS_DEFERRED,
            ));
            return report;
        }
        Platform::Linux | Platform::MacOs => {}
    }

    let timeout_ms = config.probe_timeout_ms;
    match config.backend {
        BackendPreference::Landlock => report.attempts.push(attempt(
            SandboxBackend::Landlock,
            AttemptOutcome::Deferred,
            DEFERRED_TO_V0_2,
        )),
        BackendPreference::Firejail => report.attempts.push(attempt(
            SandboxBackend::Firejail,
            AttemptOutcome::Deferred,
            DEFERRED_TO_V0_2,
        )),
        BackendPreference::Docker => report.attempts.push(attempt(
            SandboxBackend::Docker,
            AttemptOutcome::Deferred,
            DEFERRED_TO_V0_2,
        )),
        BackendPreference::None => report.attempts.push(attempt(
            SandboxBackend::None,
            AttemptOutcome::Skipped,
            CONFIGURED_NONE,
        )),
        BackendPreference::Seatbelt => report.attempts.push(explicit_attempt(
            SandboxBackend::Seatbelt,
            info.platform,
            locator,
            workspace_cwd,
            timeout_ms,
        )),
        BackendPreference::Bubblewrap => report.attempts.push(explicit_attempt(
            SandboxBackend::Bubblewrap,
            info.platform,
            locator,
            workspace_cwd,
            timeout_ms,
        )),
        BackendPreference::Auto => {
            if let Some(candidate) = auto_candidate(info.platform) {
                report.attempts.push(locate_attempt(
                    candidate,
                    info.platform,
                    locator,
                    workspace_cwd,
                    timeout_ms,
                ));
            }
            report.attempts.push(attempt(
                SandboxBackend::None,
                AttemptOutcome::Skipped,
                AUTO_NONE,
            ));
        }
    }

    report
}

/// The single candidate `Auto` tries on this platform, if any.
const fn auto_candidate(platform: Platform) -> Option<SandboxBackend> {
    match platform {
        Platform::Linux => Some(SandboxBackend::Bubblewrap),
        Platform::MacOs => Some(SandboxBackend::Seatbelt),
        Platform::Windows | Platform::Container | Platform::ContainerUnresolved => None,
    }
}

/// Handle one explicitly requested launcher backend.
///
/// A backend that does not pair with this platform is rejected here, before
/// the locator runs, so an injected locator cannot select it elsewhere.
fn explicit_attempt(
    backend: SandboxBackend,
    platform: Platform,
    locator: &dyn Locator,
    workspace_cwd: &Path,
    timeout_ms: u64,
) -> ProbeAttempt {
    if !backend_pairs_with(backend, platform) {
        return attempt(backend, AttemptOutcome::Rejected, UNSUPPORTED_PLATFORM);
    }
    locate_attempt(backend, platform, locator, workspace_cwd, timeout_ms)
}

/// Whether a launcher backend belongs on this platform.
const fn backend_pairs_with(backend: SandboxBackend, platform: Platform) -> bool {
    matches!(
        (backend, platform),
        (SandboxBackend::Bubblewrap, Platform::Linux) | (SandboxBackend::Seatbelt, Platform::MacOs)
    )
}

/// Locate one backend; success is a pending self-test, failure is a rejection.
fn locate_attempt(
    backend: SandboxBackend,
    platform: Platform,
    locator: &dyn Locator,
    workspace_cwd: &Path,
    timeout_ms: u64,
) -> ProbeAttempt {
    match locator.locate(backend, platform, workspace_cwd, timeout_ms) {
        Ok(_launcher) => attempt(backend, AttemptOutcome::Skipped, SELFTEST_PENDING),
        Err(reason) => attempt(
            backend,
            AttemptOutcome::Rejected,
            &format!("{}: {}", reason.code, reason.detail),
        ),
    }
}

/// One attempt with cloned detail text.
fn attempt(backend: SandboxBackend, outcome: AttemptOutcome, detail: &str) -> ProbeAttempt {
    ProbeAttempt {
        backend,
        outcome,
        detail: detail.to_owned(),
    }
}
