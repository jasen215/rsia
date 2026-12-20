//! The full self-tested probe (spec 53 §4.1 item 2, §4.3 item 6, §4.4).
//!
//! The cheap probe leaves every surviving candidate `Skipped`. This module
//! walks those attempts in order, builds each candidate against the probe
//! ruleset, and runs the self-test: three canaries, plus the egress legs under
//! `proxy` (a loopback leg on Seatbelt, a bridged leg on bubblewrap). The first
//! pass is selected; a candidate that fails is recorded and the walk continues
//! to the next one.
//! The `Auto` order ends with the unsandboxed `None` fallback, so a host with
//! no working launcher still produces an honest `Unavailable` report.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use rsia_extension::ProxyEndpoint;
use rsia_extension::SandboxEnforcement;
use rsia_protocol::SandboxMode;

use super::audit::{SandboxAuditEvent, SandboxAuditKind, SandboxAuditSink};
use super::backend::{self, CandidateBuilder};
use super::bridge::{BridgeFacts, BridgeProbe};
use super::clock::Clock;
use super::env::EnvView;
use super::launcher::Locator;
use super::platform::PlatformInfo;
use super::probe::{PROXY_BRIDGE_UNAVAILABLE, cheap_report};
use super::ruleset::{ProbeCanaries, ProbeError, RuleSet, SandboxPaths};
use super::selftest::{self, SelfTestFailure};
use super::writable::EffectiveWritableRoots;
use super::{
    AttemptOutcome, BackendPreference, DimensionState, ProbeAttempt, ProbeReport, SandboxBackend,
    SandboxConfig, SandboxDimensions,
};
use crate::domain::WorkspaceRoot;

/// A full probe's output: the report and, when a candidate passed, its sandbox.
pub struct ProbeResult {
    /// The report `security.status` and the tool gate read.
    pub report: Arc<ProbeReport>,
    /// The selected backend's sandbox; absent when `None` was selected.
    pub sandbox: Option<Arc<dyn rsia_extension::Sandbox>>,
}

/// The collaborators one full probe consumes.
///
/// They are grouped so the probe's own inputs stay readable: the configuration,
/// the workspace, and the mode are the data, and this is the host boundary.
pub struct ProbeContext<'a> {
    /// The host environment the ruleset is built from.
    pub env: &'a dyn EnvView,
    /// The platform the probe reports and pairs backends against.
    pub info: &'a PlatformInfo,
    /// Launcher resolution.
    pub locator: &'a dyn Locator,
    /// Candidate construction.
    pub builder: &'a dyn CandidateBuilder,
    /// The time source for `probed_at`.
    pub clock: &'a dyn Clock,
    /// Where high-risk events go.
    pub audit: &'a dyn SandboxAuditSink,
    /// The proxy endpoint the probe must exercise, when egress is `proxy`.
    pub proxy: Option<ProxyEndpoint>,
    /// The bridge preflight the probe runs before offering bubblewrap.
    pub bridge: &'a dyn BridgeProbe,
    /// The host proxy's unix socket the bridge supervisor connects to.
    pub bridge_socket: Option<PathBuf>,
    /// The resolved `rsia` executable the credential client forwards through.
    pub tool: Option<&'a Path>,
}

/// The detail a selected candidate carries.
const SELFTEST_PASSED: &str = "selftest_passed";
/// The detail the unsandboxed fallback carries when selected.
const SELECTED_NONE: &str = "selected_none";

/// Run the cheap probe, then self-test the candidates it left pending.
///
/// The probe ruleset is the real ruleset plus three canary literals under
/// `<data_root>/tmp/probe/<nonce>/`; the canary set is removed on every exit
/// path. A candidate that passes is rebuilt against the base ruleset, so the
/// sandbox a caller receives never carries the probe literals.
///
/// # Errors
///
/// Returns [`ProbeError`] when the base ruleset cannot be built or the canary
/// set cannot be written.
pub async fn full_probe(
    config: &SandboxConfig,
    workspace_roots: &[WorkspaceRoot],
    mode: SandboxMode,
    paths: &SandboxPaths,
    context: &ProbeContext<'_>,
) -> Result<ProbeResult, ProbeError> {
    let writable = EffectiveWritableRoots::resolve(
        workspace_roots,
        mode,
        &config.extra_write_paths,
        &[],
        None,
    );
    full_probe_with_writable(config, workspace_roots, mode, paths, context, &writable).await
}

/// [`full_probe`] against a caller-supplied baseline writable snapshot.
///
/// The snapshot is used for both the probe candidates and the final
/// selected-backend sandbox, so a service that resolved the turn's writable
/// roots once never re-resolves them inside the probe.
///
/// # Errors
///
/// Returns [`ProbeError`] when the base ruleset cannot be built or the canary
/// set cannot be written.
pub async fn full_probe_with_writable(
    config: &SandboxConfig,
    workspace_roots: &[WorkspaceRoot],
    mode: SandboxMode,
    paths: &SandboxPaths,
    context: &ProbeContext<'_>,
    writable: &EffectiveWritableRoots,
) -> Result<ProbeResult, ProbeError> {
    let ProbeContext {
        env,
        info,
        locator,
        builder,
        clock,
        audit,
        proxy,
        bridge,
        bridge_socket: _,
        tool,
    } = *context;
    let bridge_socket = context.bridge_socket.as_deref();
    let cwd = workspace_roots
        .first()
        .map_or_else(|| Path::new("/"), |root| root.path.as_path());
    let mut report = cheap_report(config, info, locator, cwd, clock);

    if !config.extra_write_paths.is_empty() {
        audit.record(event(
            SandboxAuditKind::ExtraWritePath,
            config,
            &report,
            config
                .extra_write_paths
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
        ));
    }

    if !has_concrete_candidate(&report) {
        if has_none_candidate(&report) {
            return Ok(select_none(report, config));
        }
        return Ok(ProbeResult {
            report: Arc::new(report),
            sandbox: None,
        });
    }

    let base = RuleSet::build_with_writable(
        config,
        workspace_roots,
        &[],
        mode,
        paths,
        env,
        tool,
        writable,
    )?;
    let (_canary_dir, canaries) = write_canaries(paths)?;
    let probe_ruleset = base.with_probe_canaries(&canaries);

    for index in 0..report.attempts.len() {
        if report.attempts[index].outcome != AttemptOutcome::Skipped {
            continue;
        }
        let backend = report.attempts[index].backend;
        if backend == SandboxBackend::None {
            return Ok(select_none(report, config));
        }
        if config.network_egress == super::NetworkEgress::Proxy
            && backend == SandboxBackend::Bubblewrap
            && let Err(failure) = bridge.probe(config.probe_timeout_ms).await
        {
            failed(
                &mut report.attempts[index],
                AttemptOutcome::Skipped,
                &format!("{PROXY_BRIDGE_UNAVAILABLE}: {}", failure.step),
            );
            continue;
        }
        let candidate = match builder.build(backend, &probe_ruleset, config) {
            Ok(candidate) => candidate,
            Err(reason) => {
                reject(&mut report.attempts[index], reason.code, &reason.detail);
                continue;
            }
        };
        match selftest::run(
            candidate.as_ref(),
            &canaries,
            config.probe_timeout_ms,
            backend,
            config.network_egress,
            proxy,
            bridge_socket,
        )
        .await
        {
            Ok(()) => {
                report.attempts[index].outcome = AttemptOutcome::Selected;
                report.attempts[index].detail = SELFTEST_PASSED.to_owned();
                report.selected = backend;
                if backend == SandboxBackend::Bubblewrap
                    && config.network_egress == super::NetworkEgress::Proxy
                {
                    report.bridge = Some(BridgeFacts::ready());
                }
                // The row is the backend's measured capability row (§4.2), not
                // a blanket `Full` inferred from the three passed canaries.
                report.dimensions = backend::dimensions_for(backend, config);
                report.enforcement = report.dimensions.enforcement();
                let sandbox =
                    builder
                        .build(backend, &base, config)
                        .map_err(|reason| ProbeError::Io {
                            detail: format!("{}: {}", reason.code, reason.detail),
                        })?;
                return Ok(ProbeResult {
                    report: Arc::new(report),
                    sandbox: Some(sandbox),
                });
            }
            Err(failure) => {
                if let SelfTestFailure::Violation(violation) = &failure {
                    audit.record(event(
                        SandboxAuditKind::Violation,
                        config,
                        &report,
                        vec![violation.detail.clone()],
                    ));
                }
                // A bridged bubblewrap candidate has no other egress path: any
                // failed leg means the bridge is not usable, which the spec
                // records as a skipped candidate rather than a broken backend.
                if backend == SandboxBackend::Bubblewrap
                    && config.network_egress == super::NetworkEgress::Proxy
                {
                    failed(
                        &mut report.attempts[index],
                        AttemptOutcome::Skipped,
                        &format!("{PROXY_BRIDGE_UNAVAILABLE}: {}", failure.detail()),
                    );
                    continue;
                }
                match failure {
                    SelfTestFailure::Violation(violation) => failed(
                        &mut report.attempts[index],
                        AttemptOutcome::SelfTestFailed,
                        &violation.detail,
                    ),
                    SelfTestFailure::Incomplete { detail } => failed(
                        &mut report.attempts[index],
                        AttemptOutcome::SelfTestFailed,
                        &detail,
                    ),
                    SelfTestFailure::RunnerFault { detail } => {
                        failed(
                            &mut report.attempts[index],
                            AttemptOutcome::Rejected,
                            &detail,
                        );
                    }
                }
            }
        }
    }

    Ok(ProbeResult {
        report: Arc::new(report),
        sandbox: None,
    })
}

/// Whether any attempt is a `Skipped` concrete backend.
fn has_concrete_candidate(report: &ProbeReport) -> bool {
    report.attempts.iter().any(|attempt| {
        attempt.backend != SandboxBackend::None && attempt.outcome == AttemptOutcome::Skipped
    })
}

/// Whether the unsandboxed fallback is still pending.
fn has_none_candidate(report: &ProbeReport) -> bool {
    report.attempts.iter().any(|attempt| {
        attempt.backend == SandboxBackend::None && attempt.outcome == AttemptOutcome::Skipped
    })
}

/// Select the unsandboxed fallback and keep the report honest about it.
fn select_none(mut report: ProbeReport, config: &SandboxConfig) -> ProbeResult {
    for attempt in &mut report.attempts {
        if attempt.backend == SandboxBackend::None && attempt.outcome == AttemptOutcome::Skipped {
            attempt.outcome = AttemptOutcome::Selected;
            attempt.detail = SELECTED_NONE.to_owned();
            break;
        }
    }
    report.selected = SandboxBackend::None;
    report.dimensions = SandboxDimensions {
        files: DimensionState::Unavailable,
        network: DimensionState::Unavailable,
        sockets: DimensionState::Unavailable,
        process: DimensionState::Unavailable,
    };
    report.enforcement = SandboxEnforcement::Unavailable;
    report.fallback = config.backend == BackendPreference::Auto;
    ProbeResult {
        report: Arc::new(report),
        sandbox: None,
    }
}

/// Record a failed attempt.
fn failed(attempt: &mut ProbeAttempt, outcome: AttemptOutcome, detail: &str) {
    attempt.outcome = outcome;
    attempt.detail = detail.to_owned();
}

/// Record a build rejection.
fn reject(attempt: &mut ProbeAttempt, code: &str, detail: &str) {
    attempt.outcome = AttemptOutcome::Rejected;
    attempt.detail = format!("{code}: {detail}");
}

/// Build one audit event from the current report.
fn event(
    kind: SandboxAuditKind,
    config: &SandboxConfig,
    report: &ProbeReport,
    reasons: Vec<String>,
) -> SandboxAuditEvent {
    SandboxAuditEvent {
        kind,
        requested: config.backend,
        selected: report.selected,
        reasons,
        turn_id: None,
        session_id: None,
        profile: None,
    }
}

/// The canary directory, removed when it drops.
struct CanaryDir(PathBuf);

impl Drop for CanaryDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A counter that makes each probe's canary directory unique.
static CANARY_NONCE: AtomicU64 = AtomicU64::new(0);

/// Write the canary literals and return the guard and their paths.
fn write_canaries(paths: &SandboxPaths) -> Result<(CanaryDir, ProbeCanaries), ProbeError> {
    let nonce = format!(
        "{}-{}",
        std::process::id(),
        CANARY_NONCE.fetch_add(1, Ordering::Relaxed)
    );
    let dir = paths.data_root.join("tmp").join("probe").join(nonce);
    create_dir_all(&dir)?;
    let guard = CanaryDir(dir.clone());
    let allowed = dir.join("allowed.txt");
    let denied = dir.join("denied.txt");
    write_canary(&allowed, b"canary\n")?;
    write_canary(&denied, b"secret\n")?;

    Ok((guard, ProbeCanaries { allowed, denied }))
}

/// Create a directory, mapping the failure onto [`ProbeError::Io`].
fn create_dir_all(dir: &Path) -> Result<(), ProbeError> {
    std::fs::create_dir_all(dir).map_err(|error| ProbeError::Io {
        detail: format!("{}: {error}", dir.display()),
    })
}

/// Write one canary file, mapping the failure onto [`ProbeError::Io`].
fn write_canary(path: &Path, bytes: &[u8]) -> Result<(), ProbeError> {
    std::fs::write(path, bytes).map_err(|error| ProbeError::Io {
        detail: format!("{}: {error}", path.display()),
    })
}
