//! The `require_full_for` gate (spec 53 §4.5).
//!
//! One pure decision shared by every caller that must fail closed: p52's
//! restricted executor at construction time, and p45's capability layer when
//! it is wired. The gate only reads the probe report and the configuration; it
//! never executes anything and never probes again.

use rsia_protocol::SandboxMode;

use super::backend::dimensions_for;
use super::config::{NetworkEgress, SandboxConfig};
use super::types::{DimensionState, ProbeReport, SandboxBackend};

/// The fixed refusal reason identifier.
pub const SANDBOX_UNAVAILABLE: &str = "sandbox_unavailable";

/// What the gate decided for one tool call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GateOutcome {
    /// The tool is not required to be fully isolated, or the backend is.
    Permitted,
    /// The tool required full isolation, but `danger-full-access` explicitly
    /// allowed the unavailable backend. The caller must audit and warn.
    PermittedUnavailable,
    /// The tool required full isolation and no override applies.
    Refused {
        /// The fixed reason identifier.
        reason: String,
    },
}

/// Decide whether `tool_id` may run under the probed backend.
///
/// A tool outside `config.require_full_for` is always permitted: the gate is a
/// fail-closed check for the tools that need it, not a general capability
/// check. A required tool must have been probed under the current egress
/// policy, must fully isolate the filesystem, and must reach the `network` and
/// `sockets` isolation the selected backend's expected row promises under that
/// policy. `process` visibility is not part of the requirement, so a backend
/// that isolates the filesystem and network but not processes still passes.
///
/// A report and configuration that disagree on the egress policy is never
/// overridden: the report proves nothing about the current policy, so the call
/// is refused and the service must probe again.
#[must_use]
pub fn check(
    report: &ProbeReport,
    config: &SandboxConfig,
    tool_id: &str,
    mode: SandboxMode,
) -> GateOutcome {
    if !config.require_full_for.iter().any(|entry| entry == tool_id) {
        return GateOutcome::Permitted;
    }
    if !config.permits_report(report) {
        return GateOutcome::Refused {
            reason: SANDBOX_UNAVAILABLE.to_owned(),
        };
    }
    if report.dimensions.files != DimensionState::Full {
        return refuse_or_override(config, mode);
    }
    // The expected row is the policy's requirement, not a second measurement:
    // `dimensions_for` derives it from the configured egress policy, while a
    // report that disagrees is one produced under another policy or by a
    // backend whose emitted argv drifted from its capability declaration.
    let expected = dimensions_for(report.selected, config);
    if report.dimensions.network < expected.network || report.dimensions.sockets < expected.sockets
    {
        return refuse_or_override(config, mode);
    }
    // A bridge the probe could not prove is not a measurement to compare: the
    // only honest answer is the same refusal a dimension shortfall gets. Only a
    // bubblewrap selection is bridged, so Seatbelt needs no facts (spec 139.2
    // §3.4).
    if config.network_egress == NetworkEgress::Proxy
        && report.selected == SandboxBackend::Bubblewrap
        && !report.bridge.as_ref().is_some_and(|bridge| bridge.ready)
    {
        return refuse_or_override(config, mode);
    }
    GateOutcome::Permitted
}

/// The `danger-full-access` override, applied only after a real isolation
/// shortfall. An egress mismatch never reaches this path.
fn refuse_or_override(config: &SandboxConfig, mode: SandboxMode) -> GateOutcome {
    if config.allow_unavailable && mode == SandboxMode::DangerFullAccess {
        return GateOutcome::PermittedUnavailable;
    }
    GateOutcome::Refused {
        reason: SANDBOX_UNAVAILABLE.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::{GateOutcome, SANDBOX_UNAVAILABLE, check};
    use crate::sandbox::{
        BackendPreference, BridgeFacts, DimensionState, NetworkEgress, ProbeReport, SandboxBackend,
        SandboxConfig, SandboxDimensions,
    };
    use rsia_protocol::{SandboxMode, Timestamp};

    fn report(config: &SandboxConfig, dimensions: SandboxDimensions) -> ProbeReport {
        ProbeReport {
            requested: BackendPreference::Auto,
            selected: SandboxBackend::Bubblewrap,
            enforcement: dimensions.enforcement(),
            dimensions,
            attempts: Vec::new(),
            fallback: false,
            abi: None,
            kernel: None,
            platform: "linux".to_owned(),
            probed_at: Timestamp::from_millis(0),
            config_hash: config.hash(),
            network_egress: config.network_egress,
            bridge: None,
        }
    }

    fn dimensions(files: DimensionState) -> SandboxDimensions {
        SandboxDimensions {
            files,
            network: DimensionState::Full,
            sockets: DimensionState::Full,
            process: DimensionState::Full,
        }
    }

    #[test]
    fn a_partial_dimension_refuses_a_required_tool() {
        let config = SandboxConfig::default();
        let outcome = check(
            &report(&config, dimensions(DimensionState::Partial)),
            &config,
            "shell.exec",
            SandboxMode::WorkspaceWrite,
        );
        assert_eq!(
            outcome,
            GateOutcome::Refused {
                reason: "sandbox_unavailable".to_owned()
            }
        );
    }

    #[test]
    fn an_allow_report_with_full_files_and_partial_sockets_is_permitted() {
        let mut dims = dimensions(DimensionState::Full);
        dims.network = DimensionState::Partial;
        dims.sockets = DimensionState::Partial;
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        let report = ProbeReport {
            selected: SandboxBackend::Seatbelt,
            network_egress: NetworkEgress::Allow,
            ..report(&config, dims)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Permitted
        );
    }

    #[test]
    fn an_egress_mismatch_refuses_without_override() {
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            allow_unavailable: true,
            ..SandboxConfig::default()
        };
        // The report was produced under the default (deny) policy.
        let report = report(&SandboxConfig::default(), dimensions(DimensionState::Full));
        assert_eq!(
            check(
                &report,
                &config,
                "shell.exec",
                SandboxMode::DangerFullAccess
            ),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
    }

    #[test]
    fn an_allow_report_with_unavailable_sockets_refuses() {
        let mut dims = dimensions(DimensionState::Full);
        dims.network = DimensionState::Partial;
        dims.sockets = DimensionState::Unavailable;
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        let report = ProbeReport {
            selected: SandboxBackend::Seatbelt,
            network_egress: NetworkEgress::Allow,
            ..report(&config, dims)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
    }

    #[test]
    fn allow_never_relaxes_the_files_requirement() {
        let mut dims = dimensions(DimensionState::Partial);
        dims.network = DimensionState::Partial;
        dims.sockets = DimensionState::Partial;
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        let report = ProbeReport {
            selected: SandboxBackend::Seatbelt,
            network_egress: NetworkEgress::Allow,
            ..report(&config, dims)
        };
        assert!(matches!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Refused { .. }
        ));
    }

    #[test]
    fn process_visibility_is_not_required() {
        let mut dims = dimensions(DimensionState::Full);
        dims.process = DimensionState::Unavailable;
        let config = SandboxConfig::default();
        let outcome = check(
            &report(&config, dims),
            &config,
            "shell.exec",
            SandboxMode::WorkspaceWrite,
        );
        assert_eq!(outcome, GateOutcome::Permitted);
    }

    /// The bubblewrap row `proxy` promises: confined egress, not no egress.
    fn proxy_dimensions() -> SandboxDimensions {
        SandboxDimensions {
            files: DimensionState::Full,
            network: DimensionState::Partial,
            sockets: DimensionState::Full,
            process: DimensionState::Full,
        }
    }

    fn proxy_config() -> SandboxConfig {
        SandboxConfig {
            network_egress: NetworkEgress::Proxy,
            ..SandboxConfig::default()
        }
    }

    fn proxy_report(config: &SandboxConfig, bridge: Option<BridgeFacts>) -> ProbeReport {
        ProbeReport {
            network_egress: NetworkEgress::Proxy,
            bridge,
            ..report(config, proxy_dimensions())
        }
    }

    #[test]
    fn a_bridged_proxy_report_is_permitted() {
        let config = proxy_config();
        let report = proxy_report(&config, Some(BridgeFacts::ready()));
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Permitted
        );
    }

    #[test]
    fn a_bubblewrap_proxy_report_without_bridge_facts_refuses() {
        let config = proxy_config();
        let report = proxy_report(&config, None);
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
    }

    #[test]
    fn a_seatbelt_proxy_report_needs_no_bridge() {
        // macOS confines egress in the profile's loopback grant, so there is no
        // bridge to prove and `None` is the honest report.
        let config = proxy_config();
        let report = ProbeReport {
            selected: SandboxBackend::Seatbelt,
            ..proxy_report(&config, None)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Permitted
        );
    }

    #[test]
    fn an_unready_bridge_refuses_and_the_override_warns() {
        let unready = |config: &SandboxConfig| {
            proxy_report(
                config,
                Some(BridgeFacts {
                    listen: "127.0.0.1:3128".to_owned(),
                    ready: false,
                }),
            )
        };
        let config = proxy_config();
        assert_eq!(
            check(
                &unready(&config),
                &config,
                "shell.exec",
                SandboxMode::WorkspaceWrite
            ),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
        // The report must be probed under the overriding configuration for the
        // override to apply at all: `permits_report` compares the hash first.
        let overriding = SandboxConfig {
            allow_unavailable: true,
            ..proxy_config()
        };
        assert_eq!(
            check(
                &unready(&overriding),
                &overriding,
                "shell.exec",
                SandboxMode::DangerFullAccess
            ),
            GateOutcome::PermittedUnavailable
        );
    }

    #[test]
    fn an_unready_bridge_does_not_gate_another_egress_policy() {
        // The facts are only reachable under `proxy`, but a report written by a
        // newer daemon must not refuse a tool under a policy that never bridges.
        let config = SandboxConfig {
            network_egress: NetworkEgress::Allow,
            ..SandboxConfig::default()
        };
        let mut dims = dimensions(DimensionState::Full);
        dims.network = DimensionState::Partial;
        dims.sockets = DimensionState::Partial;
        let report = ProbeReport {
            selected: SandboxBackend::Seatbelt,
            network_egress: NetworkEgress::Allow,
            bridge: Some(BridgeFacts {
                listen: "127.0.0.1:3128".to_owned(),
                ready: false,
            }),
            ..report(&config, dims)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Permitted
        );
    }

    #[test]
    fn a_container_posture_refuses_a_required_tool() {
        let config = SandboxConfig::default();
        let dims = SandboxDimensions::docker_runtime(false);
        let report = ProbeReport {
            selected: SandboxBackend::DockerRuntime,
            ..report(&config, dims)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
    }

    #[test]
    fn a_container_posture_is_only_overridden_by_danger_full_access() {
        let config = SandboxConfig {
            allow_unavailable: true,
            ..SandboxConfig::default()
        };
        let dims = SandboxDimensions::docker_runtime(false);
        let report = ProbeReport {
            selected: SandboxBackend::DockerRuntime,
            ..report(&config, dims)
        };
        assert_eq!(
            check(&report, &config, "shell.exec", SandboxMode::WorkspaceWrite),
            GateOutcome::Refused {
                reason: SANDBOX_UNAVAILABLE.to_owned()
            }
        );
        assert_eq!(
            check(
                &report,
                &config,
                "shell.exec",
                SandboxMode::DangerFullAccess
            ),
            GateOutcome::PermittedUnavailable
        );
    }
}
