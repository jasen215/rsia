//! Why a required sandbox is unavailable (spec 267).
//!
//! The probe already knows which class of failure it hit. This module turns
//! that report into the small, secret-free value the shell refusal can carry:
//! a class, the whitelisted identifiers the probe recorded, and the dimensions
//! that fell short of the selected backend's expected row.

use rsia_protocol::SandboxMode;

use super::SandboxConfig;
use super::backend::dimensions_for;
use super::gate::{self, GateOutcome};
use super::status::attempt_reasons;
use super::types::{
    AttemptOutcome, ProbeReport, SandboxBackend, SandboxDimension, SandboxDimensions,
};

/// The startup probe deliberately stops before its self-test.
const SELFTEST_PENDING: &str = "selftest_pending";
/// The fixed reason a configuration nothing has probed records.
const NOT_PROBED: &str = "not_probed";

/// The identifier prefixes a diagnosis may expose verbatim.
///
/// Anything outside this set becomes `unrecognized`, so a future attempt detail
/// that embeds a path, host name, command, or token cannot leak through.
const SAFE_PREFIXES: &[&str] = &[
    "selftest_",
    "launcher_",
    "rejected",
    "not_probed",
    "container_unresolved",
    "proxy_bridge_",
];

/// The class of one sandbox-unavailable refusal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiagnosisClass {
    /// No probe report exists for this configuration.
    NotProbed,
    /// The startup probe found candidates but has not self-tested them.
    ProbePending,
    /// A full probe ran and no candidate passed.
    ProbeFailed,
    /// A backend was selected but a dimension is short of its expected row.
    DimensionShort,
    /// The gate refused even though the probe-side classes do not apply.
    GateRefused,
}

impl DiagnosisClass {
    /// The fixed `snake_case` spelling used in records and details.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotProbed => "not_probed",
            Self::ProbePending => "probe_pending",
            Self::ProbeFailed => "probe_failed",
            Self::DimensionShort => "dimension_short",
            Self::GateRefused => "gate_refused",
        }
    }
}

/// The probe facts behind one refused `shell.exec` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxUnavailableDiagnosis {
    /// Which probe-side class explains the refusal.
    pub class: DiagnosisClass,
    /// Whitelisted identifiers, never paths, hosts, commands, or tokens.
    pub reasons: Vec<String>,
    /// Dimensions below the selected backend's expected row.
    pub missing: Vec<SandboxDimension>,
}

impl SandboxUnavailableDiagnosis {
    /// The missing dimensions as one comma-joined field value.
    #[must_use]
    pub fn missing_detail(&self) -> String {
        self.missing
            .iter()
            .map(|dimension| dimension.as_str())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// The safe reasons as one comma-joined field value.
    #[must_use]
    pub fn reasons_detail(&self) -> String {
        if self.reasons.is_empty() {
            "no_recorded_reason".to_owned()
        } else {
            self.reasons.join(",")
        }
    }
}

/// Explain why a required sandbox is unavailable.
///
/// The function is pure: it reads only the report and configuration, performs
/// no I/O, and cannot fail.
#[must_use]
pub fn diagnose(
    report: Option<&ProbeReport>,
    config: &SandboxConfig,
    mode: SandboxMode,
) -> SandboxUnavailableDiagnosis {
    let Some(report) = report else {
        return SandboxUnavailableDiagnosis {
            class: DiagnosisClass::NotProbed,
            reasons: vec![NOT_PROBED.to_owned()],
            missing: Vec::new(),
        };
    };

    let pending = report.selected == SandboxBackend::None
        && report
            .attempts
            .iter()
            .any(|attempt| attempt.detail == SELFTEST_PENDING)
        && report.attempts.iter().all(|attempt| {
            !matches!(
                attempt.outcome,
                AttemptOutcome::Rejected | AttemptOutcome::SelfTestFailed
            )
        });
    if pending {
        return SandboxUnavailableDiagnosis {
            class: DiagnosisClass::ProbePending,
            reasons: safe_attempt_reasons(report),
            missing: Vec::new(),
        };
    }

    let failed = report.selected == SandboxBackend::None
        && report.attempts.iter().any(|attempt| {
            matches!(
                attempt.outcome,
                AttemptOutcome::Rejected | AttemptOutcome::SelfTestFailed
            )
        });
    if failed {
        return SandboxUnavailableDiagnosis {
            class: DiagnosisClass::ProbeFailed,
            reasons: safe_attempt_reasons(report),
            missing: Vec::new(),
        };
    }

    let expected = dimensions_for(report.selected, config);
    let missing = missing_dimensions(report.dimensions, expected);
    if !missing.is_empty() {
        return SandboxUnavailableDiagnosis {
            class: DiagnosisClass::DimensionShort,
            reasons: safe_attempt_reasons(report),
            missing,
        };
    }

    // Defensive: this function is called only after a refusal, so reaching here
    // means the gate and the probe-side table disagree. Reading the gate keeps
    // `mode` in the contract and makes the disagreement visible to callers.
    let _ = matches!(
        gate::check(report, config, crate::tools::shell::SHELL_EXEC_ID, mode),
        GateOutcome::Refused { .. }
    );
    SandboxUnavailableDiagnosis {
        class: DiagnosisClass::GateRefused,
        reasons: safe_attempt_reasons(report),
        missing: Vec::new(),
    }
}

/// Dimensions whose measured state is below the selected backend's row.
fn missing_dimensions(
    measured: SandboxDimensions,
    expected: SandboxDimensions,
) -> Vec<SandboxDimension> {
    let mut missing = Vec::new();
    if measured.files < expected.files {
        missing.push(SandboxDimension::Files);
    }
    if measured.network < expected.network {
        missing.push(SandboxDimension::Network);
    }
    if measured.sockets < expected.sockets {
        missing.push(SandboxDimension::Sockets);
    }
    if measured.process < expected.process {
        missing.push(SandboxDimension::Process);
    }
    missing
}

/// The attempts' reasons reduced to whitelisted identifiers.
fn safe_attempt_reasons(report: &ProbeReport) -> Vec<String> {
    attempt_reasons(report)
        .iter()
        .map(|detail| safe_reason(detail))
        .collect()
}

/// Keep a fixed identifier and drop everything after the first separator.
fn safe_reason(detail: &str) -> String {
    let identifier = detail
        .split(|character: char| character == ':' || character.is_whitespace())
        .next()
        .unwrap_or_default();
    if SAFE_PREFIXES
        .iter()
        .any(|prefix| identifier.starts_with(prefix))
    {
        identifier.to_owned()
    } else {
        "unrecognized".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use rsia_protocol::{SandboxMode, Timestamp};

    use super::{DiagnosisClass, diagnose};
    use crate::sandbox::{
        AttemptOutcome, BackendPreference, DimensionState, NetworkEgress, ProbeAttempt,
        ProbeReport, SandboxBackend, SandboxConfig, SandboxDimensions,
    };

    fn attempt(backend: SandboxBackend, outcome: AttemptOutcome, detail: &str) -> ProbeAttempt {
        ProbeAttempt {
            backend,
            outcome,
            detail: detail.to_owned(),
        }
    }

    fn report(
        selected: SandboxBackend,
        attempts: Vec<ProbeAttempt>,
        dimensions: SandboxDimensions,
    ) -> ProbeReport {
        let config = SandboxConfig::default();
        ProbeReport {
            requested: BackendPreference::Auto,
            selected,
            enforcement: dimensions.enforcement(),
            dimensions,
            attempts,
            fallback: false,
            abi: None,
            kernel: None,
            platform: "linux".to_owned(),
            probed_at: Timestamp::from_millis(0),
            config_hash: config.hash(),
            network_egress: NetworkEgress::Deny,
            bridge: None,
        }
    }

    fn mode() -> SandboxMode {
        SandboxMode::WorkspaceWrite
    }

    #[test]
    fn no_report_is_not_probed() {
        let diagnosis = diagnose(None, &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::NotProbed);
        assert_eq!(diagnosis.reasons, ["not_probed"]);
        assert!(diagnosis.missing.is_empty());
    }

    #[test]
    fn a_cheap_report_is_probe_pending() {
        let report = report(
            SandboxBackend::None,
            vec![
                attempt(
                    SandboxBackend::Bubblewrap,
                    AttemptOutcome::Skipped,
                    "selftest_pending",
                ),
                attempt(SandboxBackend::None, AttemptOutcome::Skipped, "auto_none"),
            ],
            SandboxDimensions {
                files: DimensionState::Unavailable,
                network: DimensionState::Unavailable,
                sockets: DimensionState::Unavailable,
                process: DimensionState::Unavailable,
            },
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::ProbePending);
        assert_eq!(diagnosis.reasons, ["selftest_pending", "unrecognized"]);
        assert!(diagnosis.missing.is_empty());
    }

    #[test]
    fn a_rejected_candidate_is_probe_failed() {
        let report = report(
            SandboxBackend::None,
            vec![attempt(
                SandboxBackend::Bubblewrap,
                AttemptOutcome::Rejected,
                "launcher_missing: bwrap was not found",
            )],
            SandboxDimensions {
                files: DimensionState::Unavailable,
                network: DimensionState::Unavailable,
                sockets: DimensionState::Unavailable,
                process: DimensionState::Unavailable,
            },
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::ProbeFailed);
        assert_eq!(diagnosis.reasons, ["launcher_missing"]);
    }

    #[test]
    fn a_failed_self_test_is_probe_failed() {
        let report = report(
            SandboxBackend::None,
            vec![attempt(
                SandboxBackend::Seatbelt,
                AttemptOutcome::SelfTestFailed,
                "selftest_network_isolation",
            )],
            SandboxDimensions {
                files: DimensionState::Unavailable,
                network: DimensionState::Unavailable,
                sockets: DimensionState::Unavailable,
                process: DimensionState::Unavailable,
            },
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::ProbeFailed);
        assert_eq!(diagnosis.reasons, ["selftest_network_isolation"]);
    }

    #[test]
    fn missing_dimensions_are_listed_in_fixed_order() {
        let config = SandboxConfig::default();
        let full = SandboxDimensions::full();
        let cases = [
            (
                SandboxDimensions {
                    files: DimensionState::Partial,
                    ..full
                },
                vec![crate::sandbox::SandboxDimension::Files],
            ),
            (
                SandboxDimensions {
                    network: DimensionState::Partial,
                    ..full
                },
                vec![crate::sandbox::SandboxDimension::Network],
            ),
            (
                SandboxDimensions {
                    sockets: DimensionState::Partial,
                    ..full
                },
                vec![crate::sandbox::SandboxDimension::Sockets],
            ),
            (
                SandboxDimensions {
                    process: DimensionState::Unavailable,
                    ..full
                },
                vec![crate::sandbox::SandboxDimension::Process],
            ),
            (
                SandboxDimensions {
                    files: DimensionState::Partial,
                    network: DimensionState::Partial,
                    sockets: DimensionState::Partial,
                    process: DimensionState::Partial,
                },
                vec![
                    crate::sandbox::SandboxDimension::Files,
                    crate::sandbox::SandboxDimension::Network,
                    crate::sandbox::SandboxDimension::Sockets,
                    crate::sandbox::SandboxDimension::Process,
                ],
            ),
        ];
        for (dimensions, expected) in cases {
            let report = report(SandboxBackend::Bubblewrap, Vec::new(), dimensions);
            let diagnosis = diagnose(Some(&report), &config, mode());
            assert_eq!(diagnosis.class, DiagnosisClass::DimensionShort);
            assert_eq!(diagnosis.missing, expected);
        }
    }

    #[test]
    fn a_full_report_falls_back_to_gate_refused() {
        let report = report(
            SandboxBackend::Bubblewrap,
            Vec::new(),
            SandboxDimensions::full(),
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::GateRefused);
        assert!(diagnosis.missing.is_empty());
    }

    #[test]
    fn paths_and_hostnames_become_unrecognized() {
        let report = report(
            SandboxBackend::None,
            vec![
                attempt(
                    SandboxBackend::Bubblewrap,
                    AttemptOutcome::Rejected,
                    "/Users/me/bwrap",
                ),
                attempt(
                    SandboxBackend::Bubblewrap,
                    AttemptOutcome::Rejected,
                    "my-host.local",
                ),
            ],
            SandboxDimensions::full(),
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.reasons, ["unrecognized", "unrecognized"]);
        let rendered = diagnosis.reasons.join(",");
        assert!(!rendered.contains("/Users"), "{rendered}");
        assert!(!rendered.contains("my-host.local"), "{rendered}");
    }

    #[test]
    fn an_attempt_identifier_is_kept_without_its_detail() {
        let report = report(
            SandboxBackend::None,
            vec![attempt(
                SandboxBackend::Bubblewrap,
                AttemptOutcome::Rejected,
                "launcher_missing: /Users/me/bwrap",
            )],
            SandboxDimensions::full(),
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.reasons, ["launcher_missing"]);
    }

    #[test]
    fn an_empty_failed_report_has_no_reasons() {
        let report = report(
            SandboxBackend::None,
            vec![attempt(
                SandboxBackend::Bubblewrap,
                AttemptOutcome::Rejected,
                "",
            )],
            SandboxDimensions::full(),
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.class, DiagnosisClass::ProbeFailed);
        assert!(diagnosis.reasons.is_empty());
        assert_eq!(diagnosis.reasons_detail(), "no_recorded_reason");
    }

    #[test]
    fn the_missing_detail_is_comma_joined() {
        let report = report(
            SandboxBackend::Bubblewrap,
            Vec::new(),
            SandboxDimensions {
                files: DimensionState::Partial,
                network: DimensionState::Partial,
                sockets: DimensionState::Partial,
                process: DimensionState::Partial,
            },
        );
        let diagnosis = diagnose(Some(&report), &SandboxConfig::default(), mode());
        assert_eq!(diagnosis.missing_detail(), "files,network,sockets,process");
    }
}
