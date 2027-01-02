//! The v1 minimal execution surface registry (spec 318 §3.1).
//!
//! The registry is compiled into the binary: `v1_surface_reports` takes only
//! the daemon's already assembled sandbox view and reads no configuration,
//! file, or environment variable, so no agent-writable input can alter it.
//! `validate_v1_registry` pins that compile-time invariant for tests; it has no
//! runtime caller until the v2 dynamic registry (318.2).

use rsia_protocol::methods::views::{
    EnforcementView, SandboxBackendView, SandboxDimensionsView, SandboxStatusView,
};
use rsia_protocol::security::{
    AvailabilityStatus, BackendGuarantee, ExecutionSurfaceId, ExecutionSurfaceReport,
    GuaranteeLevel, RegistrationStatus,
};

use crate::sandbox::status::{NOT_PROBED, SELFTEST_PENDING};
use crate::sandbox::types::SandboxDimension;

/// Why a v1 uncovered row is not covered.
pub const NOT_INTEGRATED_V1_REASON: &str =
    "not integrated in v1; full registration and boundary follow in 318.2/318.3";
/// Display-only reason `fs` is not fully guaranteed.
const FS_LIMITATION: &str = "in-process directory handles and path checks; no OS-level enforcement";
/// Display-only reason `shell` has no sandbox view to report.
const SHELL_STATUS_MISSING: &str = "sandbox status unavailable";
/// Display-only reason `shell` has not been probed yet.
const SHELL_PROBE_MISSING: &str = "no sandbox probe has run yet";
/// Display-only reason `shell` has no usable backend.
const SHELL_UNAVAILABLE: &str = "sandbox backend unavailable";
/// Display-only reason no kernel enforcement point was selected.
const SHELL_NO_KERNEL_POINT: &str = "no OS-kernel enforcement point selected";
/// Display-only reason a container runtime boundary is the deployment's.
/// Doctor's `sandbox_detail` carries the same sentence for `docker_runtime`;
/// the CLI does not depend on `rsia-core`, so keep the two in sync.
const SHELL_DEPLOYMENT_BOUNDARY: &str = "boundary established by the deployment, not rsia";
/// Display-only reason the `shell` surface is in the local operator host
/// posture: the turn runs as the daemon's own user without an OS sandbox
/// (spec 317.2 §3.2). This is a deployment posture, never a failure fallback;
/// the row may only claim `GuaranteeLevel::Declared`, never `Enforced`.
const SHELL_HOST_POSTURE: &str =
    "local operator host posture: commands run as the daemon user without an OS sandbox";
/// The daemon-level v1 surface reports, sorted by `ExecutionSurfaceId`
/// ascending.
///
/// `host_posture` is true for the same-uid local operator connection whose
/// turns run on the `Host` backend (`ExecutionBackend::Host`): the `shell` row
/// then reports `Declared` with the host-posture limitation instead of the
/// sandbox-derived guarantee (spec 317.2 §3.2). The caller passes the same
/// predicate it reports as `execution.backend = "host"`, so the report and the
/// execution view stay one source. Every other caller passes `false`.
#[must_use]
pub fn v1_surface_reports(
    sandbox: Option<&SandboxStatusView>,
    host_posture: bool,
) -> Vec<ExecutionSurfaceReport> {
    let mut reports = Vec::with_capacity(
        ExecutionSurfaceId::V1_REGISTERED.len() + ExecutionSurfaceId::V1_UNCOVERED.len(),
    );
    reports.push(fs_report());
    reports.push(shell_report(sandbox, host_posture));
    for id in ExecutionSurfaceId::V1_UNCOVERED {
        reports.push(ExecutionSurfaceReport {
            id: ExecutionSurfaceId((*id).to_owned()),
            registration: RegistrationStatus::Unregistered,
            availability: AvailabilityStatus::Unavailable,
            guarantee: None,
            uncovered_reason: Some(NOT_INTEGRATED_V1_REASON.to_owned()),
        });
    }
    reports.sort_by(|a, b| a.id.cmp(&b.id));
    reports
}

/// The registry-side registration for an id: `fs`/`shell` are `Registered`;
/// every other id, known-uncovered or unknown, is `Unregistered` (default deny).
#[must_use]
pub fn v1_registration(id: &ExecutionSurfaceId) -> RegistrationStatus {
    if ExecutionSurfaceId::V1_REGISTERED.contains(&id.0.as_str()) {
        RegistrationStatus::Registered
    } else {
        RegistrationStatus::Unregistered
    }
}

fn fs_report() -> ExecutionSurfaceReport {
    let id = ExecutionSurfaceId(ExecutionSurfaceId::FS.to_owned());
    ExecutionSurfaceReport {
        registration: v1_registration(&id),
        id,
        availability: AvailabilityStatus::Available,
        guarantee: Some(BackendGuarantee {
            level: GuaranteeLevel::Probed,
            limitation: Some(FS_LIMITATION.to_owned()),
        }),
        uncovered_reason: None,
    }
}

fn shell_report(sandbox: Option<&SandboxStatusView>, host_posture: bool) -> ExecutionSurfaceReport {
    let (availability, guarantee) = if host_posture {
        // The local operator host posture is a deployment posture, not a
        // failure fallback: the surface is usable, and it guarantees nothing
        // beyond what the host itself does.
        (AvailabilityStatus::Available, declared(SHELL_HOST_POSTURE))
    } else {
        match sandbox {
            None => (
                AvailabilityStatus::Unavailable,
                declared(SHELL_STATUS_MISSING),
            ),
            Some(view) => {
                let availability = shell_availability(view.enforcement);
                (availability, shell_guarantee(view, availability))
            }
        }
    };
    let id = ExecutionSurfaceId(ExecutionSurfaceId::SHELL.to_owned());
    ExecutionSurfaceReport {
        registration: v1_registration(&id),
        id,
        availability,
        guarantee: Some(guarantee),
        uncovered_reason: None,
    }
}

/// A `Declared` guarantee: no enforcement point is claimed, so the row always
/// carries the reason it cannot claim one (spec 318 §3.1).
fn declared(limitation: &str) -> BackendGuarantee {
    BackendGuarantee {
        level: GuaranteeLevel::Declared,
        limitation: Some(limitation.to_owned()),
    }
}

/// The single mapping from the reported sandbox enforcement to the `shell`
/// availability (spec 318 §3.1 same-source rule).
fn shell_availability(enforcement: EnforcementView) -> AvailabilityStatus {
    match enforcement {
        EnforcementView::Full => AvailabilityStatus::Available,
        EnforcementView::Partial => AvailabilityStatus::Partial,
        EnforcementView::Unavailable => AvailabilityStatus::Unavailable,
    }
}

fn shell_guarantee(view: &SandboxStatusView, availability: AvailabilityStatus) -> BackendGuarantee {
    if availability == AvailabilityStatus::Unavailable {
        let limitation = if is_unprobed(view) {
            SHELL_PROBE_MISSING
        } else {
            SHELL_UNAVAILABLE
        };
        return declared(limitation);
    }
    if view.selected == SandboxBackendView::DockerRuntime {
        return declared(SHELL_DEPLOYMENT_BOUNDARY);
    }
    let kernel_point = kernel_enforcement_point(view.selected);
    let gaps = required_dimension_gaps(&view.dimensions);
    if availability == AvailabilityStatus::Available && kernel_point && gaps.is_empty() {
        return BackendGuarantee {
            level: GuaranteeLevel::Enforced,
            limitation: None,
        };
    }
    BackendGuarantee {
        level: GuaranteeLevel::Probed,
        limitation: Some(shell_limitation(kernel_point, &gaps)),
    }
}

/// Whether no probe has classified this configuration yet.
///
/// Mirrors doctor's `is_not_yet_probed`: `selftest_pending` means "not probed
/// yet" only while no `selftest_*` failure identifier is recorded.
fn is_unprobed(view: &SandboxStatusView) -> bool {
    view.reasons.iter().any(|reason| reason == NOT_PROBED)
        || (view.reasons.iter().any(|reason| reason == SELFTEST_PENDING)
            && !view
                .reasons
                .iter()
                .any(|reason| reason != SELFTEST_PENDING && reason.starts_with("selftest_")))
}

fn kernel_enforcement_point(selected: SandboxBackendView) -> bool {
    matches!(
        selected,
        SandboxBackendView::Seatbelt | SandboxBackendView::Bubblewrap
    )
}

/// Same rule as [`crate::sandbox::types::SandboxDimensions::enforcement`]: only
/// the files, network and sockets dimensions participate; `process` never
/// raises the aggregate guarantee.
fn required_dimension_gaps(
    dimensions: &SandboxDimensionsView,
) -> Vec<(&'static str, EnforcementView)> {
    [
        (SandboxDimension::Files.as_str(), dimensions.files),
        (SandboxDimension::Network.as_str(), dimensions.network),
        (SandboxDimension::Sockets.as_str(), dimensions.sockets),
    ]
    .into_iter()
    .filter(|(_, state)| *state != EnforcementView::Full)
    .collect()
}

fn shell_limitation(kernel_point: bool, gaps: &[(&'static str, EnforcementView)]) -> String {
    if !kernel_point {
        return SHELL_NO_KERNEL_POINT.to_owned();
    }
    if gaps.is_empty() {
        "enforcement is partial without a listed dimension gap".to_owned()
    } else {
        let listed: Vec<String> = gaps
            .iter()
            .map(|(name, state)| format!("{name}={}", state.as_str()))
            .collect();
        format!("required dimensions not all full: {}", listed.join(", "))
    }
}

/// Why the v1 minimal registry failed its integrity invariant (spec 318 AC-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryIntegrityError {
    /// The row count does not match the v1 word list.
    RowCount { expected: usize, found: usize },
    /// The 0-based index of the first row that is not strictly after its
    /// predecessor.
    Unsorted { at: usize },
    /// The same id appears twice.
    Duplicate(ExecutionSurfaceId),
    /// A row id is outside the v1 word list.
    UnknownId(ExecutionSurfaceId),
    /// A row's registration does not match the v1 registered set.
    WrongRegistration(ExecutionSurfaceId),
    /// A row is not a legal availability/guarantee combination.
    IllegalCombination(ExecutionSurfaceId),
}

/// Validate the v1 minimal registry invariants (spec 318 AC-3).
///
/// The v1 registry is a compile-time constant, so this check cannot fail at
/// runtime; it pins the invariant and makes a tampered copy fail closed.
///
/// # Errors
///
/// Returns the first violated invariant as [`RegistryIntegrityError`].
pub fn validate_v1_registry(
    reports: &[ExecutionSurfaceReport],
) -> Result<(), RegistryIntegrityError> {
    let expected = ExecutionSurfaceId::V1_REGISTERED.len() + ExecutionSurfaceId::V1_UNCOVERED.len();
    if reports.len() != expected {
        return Err(RegistryIntegrityError::RowCount {
            expected,
            found: reports.len(),
        });
    }
    for (at, pair) in reports.windows(2).enumerate() {
        if pair[0].id > pair[1].id {
            return Err(RegistryIntegrityError::Unsorted { at: at + 1 });
        }
        if pair[0].id == pair[1].id {
            return Err(RegistryIntegrityError::Duplicate(pair[0].id.clone()));
        }
    }
    for report in reports {
        if !report.id.is_v1_known() {
            return Err(RegistryIntegrityError::UnknownId(report.id.clone()));
        }
        if report.registration != v1_registration(&report.id) {
            return Err(RegistryIntegrityError::WrongRegistration(report.id.clone()));
        }
        if !report.combination_is_legal() {
            return Err(RegistryIntegrityError::IllegalCombination(
                report.id.clone(),
            ));
        }
    }
    Ok(())
}
