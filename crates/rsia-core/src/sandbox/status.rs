//! The wire view of a cached probe report (spec 53 §4.5).
//!
//! `rsia-protocol` cannot depend on this crate, so the view types are defined
//! there and this module maps the report onto them. The mapping is deliberately
//! total: every report produces a view, and a deferred backend maps to its
//! reserved wire spelling rather than being dropped.

use rsia_extension::SandboxEnforcement;
use rsia_protocol::Timestamp;
use rsia_protocol::methods::views::{
    BridgeStatusView, EnforcementView, NetworkEgressView, NetworkProxyStatusView,
    SandboxBackendView, SandboxDimensionsView, SandboxPreferenceView, SandboxStatusView,
    ScratchTmpView,
};

use super::types::{
    BackendPreference, DimensionState, ProbeReport, SandboxBackend, SandboxDimensions,
};
use super::{NetworkEgress, SandboxConfig, ScratchTmp};

/// The caveat every status view ends with.
///
/// The OS sandbox covers shell execution only; workspace file tools are
/// constrained by their roots, not by this sandbox, so a reader must never take
/// the sandbox status as workspace-wide isolation.
const COVERS_SHELL_ONLY: &str = "covers_shell_only";

/// The reason identifier for a configuration nothing has probed yet.
pub const NOT_PROBED: &str = "not_probed";

/// The reason identifier for a cheap probe deferred to the next turn.
pub const SELFTEST_PENDING: &str = "selftest_pending";

/// The reason identifier for a view built from an attached session's snapshot.
pub const SESSION_POLICY_SNAPSHOT: &str = "session_policy_snapshot";

/// The reason identifier for the process-default view other sessions inherit.
pub const PROCESS_DEFAULT_POLICY: &str = "process_default_policy";

/// Insert a caller's reason before the trailing [`COVERS_SHELL_ONLY`] caveat.
///
/// Every view this module builds ends with that caveat. A caller adding a
/// reason of its own must keep it last, so it goes through this function
/// instead of indexing `reasons` itself.
pub fn insert_reason(view: &mut SandboxStatusView, reason: impl Into<String>) {
    let at = view.reasons.len().saturating_sub(1);
    view.reasons.insert(at, reason.into());
}

/// The view of a configuration no probe has yet described.
///
/// The requested preference and egress policy are known from the configuration,
/// but nothing is proven, so every capability is `Unavailable` and the view
/// says so. A reader distinguishes this from a probed `None` by the reason.
#[must_use]
pub fn unprobed_view(config: &SandboxConfig, generated_at: Timestamp) -> SandboxStatusView {
    SandboxStatusView {
        requested: preference_view(config.backend),
        selected: SandboxBackendView::None,
        enforcement: EnforcementView::Unavailable,
        dimensions: SandboxDimensionsView {
            files: EnforcementView::Unavailable,
            network: EnforcementView::Unavailable,
            sockets: EnforcementView::Unavailable,
            process: EnforcementView::Unavailable,
        },
        fallback: false,
        reasons: vec![NOT_PROBED.to_owned(), COVERS_SHELL_ONLY.to_owned()],
        abi: None,
        network_egress: Some(egress_view(config.network_egress)),
        network_proxy: None,
        scratch_tmp: Some(scratch_view(config.scratch_tmp)),
        read_scope: Some(config.read_scope),
        probed_at: generated_at,
    }
}

/// Build the wire view of one probe report under `config`.
///
/// The report carries no scratch policy or read scope, so the caller supplies
/// the configuration; every field of the view is then set here.
#[must_use]
pub fn view_of(report: &ProbeReport, config: &SandboxConfig) -> SandboxStatusView {
    let mut reasons = attempt_reasons(report);
    reasons.push(COVERS_SHELL_ONLY.to_owned());
    SandboxStatusView {
        requested: preference_view(report.requested),
        selected: backend_view(report.selected),
        enforcement: enforcement_view(report.enforcement),
        dimensions: dimensions_view(report.dimensions),
        fallback: report.fallback,
        reasons,
        abi: report.abi,
        network_egress: Some(egress_view(report.network_egress)),
        network_proxy: report.bridge.as_ref().map(|bridge| NetworkProxyStatusView {
            listening: false,
            bridge: Some(BridgeStatusView {
                listen: bridge.listen.clone(),
                ready: bridge.ready,
            }),
        }),
        scratch_tmp: Some(scratch_view(config.scratch_tmp)),
        read_scope: Some(config.read_scope),
        probed_at: report.probed_at,
    }
}

/// The wire spelling of the configuration's host scratch policy.
pub(crate) const fn scratch_view(scratch: ScratchTmp) -> ScratchTmpView {
    match scratch {
        ScratchTmp::Deny => ScratchTmpView::Deny,
        ScratchTmp::Allow => ScratchTmpView::Allow,
    }
}

/// The reason identifiers the probe attempts recorded, in probing order.
pub(crate) fn attempt_reasons(report: &ProbeReport) -> Vec<String> {
    report
        .attempts
        .iter()
        .filter(|attempt| !attempt.detail.is_empty())
        .map(|attempt| attempt.detail.clone())
        .collect()
}

const fn preference_view(preference: BackendPreference) -> SandboxPreferenceView {
    match preference {
        BackendPreference::Auto => SandboxPreferenceView::Auto,
        BackendPreference::Landlock => SandboxPreferenceView::Landlock,
        BackendPreference::Bubblewrap => SandboxPreferenceView::Bubblewrap,
        BackendPreference::Firejail => SandboxPreferenceView::Firejail,
        BackendPreference::Seatbelt => SandboxPreferenceView::Seatbelt,
        BackendPreference::Docker => SandboxPreferenceView::Docker,
        BackendPreference::None => SandboxPreferenceView::None,
    }
}

const fn backend_view(backend: SandboxBackend) -> SandboxBackendView {
    match backend {
        SandboxBackend::Landlock => SandboxBackendView::Landlock,
        SandboxBackend::Bubblewrap => SandboxBackendView::Bubblewrap,
        SandboxBackend::Firejail => SandboxBackendView::Firejail,
        SandboxBackend::Seatbelt => SandboxBackendView::Seatbelt,
        SandboxBackend::Docker => SandboxBackendView::Docker,
        SandboxBackend::DockerRuntime => SandboxBackendView::DockerRuntime,
        SandboxBackend::None => SandboxBackendView::None,
    }
}

const fn enforcement_view(enforcement: SandboxEnforcement) -> EnforcementView {
    match enforcement {
        SandboxEnforcement::Full => EnforcementView::Full,
        SandboxEnforcement::Partial => EnforcementView::Partial,
        SandboxEnforcement::Unavailable => EnforcementView::Unavailable,
    }
}

const fn egress_view(egress: NetworkEgress) -> NetworkEgressView {
    match egress {
        NetworkEgress::Deny => NetworkEgressView::Deny,
        NetworkEgress::Allow => NetworkEgressView::Allow,
        NetworkEgress::Proxy => NetworkEgressView::Proxy,
    }
}

const fn dimensions_view(dimensions: SandboxDimensions) -> SandboxDimensionsView {
    SandboxDimensionsView {
        files: dimension_view(dimensions.files),
        network: dimension_view(dimensions.network),
        sockets: dimension_view(dimensions.sockets),
        process: dimension_view(dimensions.process),
    }
}

const fn dimension_view(state: DimensionState) -> EnforcementView {
    match state {
        DimensionState::Full => EnforcementView::Full,
        DimensionState::Partial => EnforcementView::Partial,
        DimensionState::Unavailable => EnforcementView::Unavailable,
    }
}
