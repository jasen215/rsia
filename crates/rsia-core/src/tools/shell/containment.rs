//! The bounded-only containment downgrade (spec 45.9 §3.5, revising 45.7 and
//! 142).
//!
//! Containment lowers a `Confirm` verdict to `Contained` only when the sandbox
//! bounds both capability axes: file writes enforced, and network egress
//! isolated or allowlisted through the proxy. Beyond the bounded axes,
//! destructive findings and the hardline, path, `wrapper_unverified`,
//! `permission`, and `not_allowed` rules block it.
//!
//! A bare interpreter and an operator or opaque script are the single-axis
//! exceptions (spec 274, spec 52.2 §3.3 R12): when the file axis is enforced,
//! a verdict led by `Operator` or `Interpreter` and free of destructive,
//! exec-vehicle, package, unknown, hardline, path, or blocking findings is
//! contained. A network-led verdict fails the `leading_kind` check; the
//! predicate does not consult `caps.network` itself, so network policy stays
//! independent.
//!
//! Permission changes and allowlist asks are explicit policy and metadata
//! exceptions, not style findings. An unclassified [`RiskKind::Other`] payload
//! is style and audit information like any other. Containment runs before the
//! `WriteApproval::All` lift and before `finish` (spec 142 §4.2, AC-7).

use crate::permissions::RiskKind;

use super::types::{NetworkBoundary, RiskVerdict, SandboxCapabilities};

/// The kind priority the approval metadata uses: the first kind present in a
/// verdict decides (spec 45.2 §3.6). `containable` no longer consults it.
pub(super) const KIND_PRIORITY: [RiskKind; 8] = [
    RiskKind::Network,
    RiskKind::Destructive,
    RiskKind::Operator,
    RiskKind::ExecVehicle,
    RiskKind::Package,
    RiskKind::Interpreter,
    RiskKind::Unknown,
    RiskKind::Other,
];

/// The finding ids that make a verdict uncontainable whatever its kind.
///
/// Keep these in sync with the emitters: `rules.rs` for permission changes,
/// `policy.rs` for `not_allowed` and `wrapper_unverified`, and the
/// `shell.hardline` family across both.
fn blocking_rule(rule_id: &str) -> bool {
    is_hardline(rule_id)
        || rule_id == "shell.risk.wrapper_unverified"
        || rule_id == "shell.risk.permission"
        || rule_id == "shell.risk.not_allowed"
        || rule_id.starts_with("shell.path.")
}

/// Whether a rule id belongs to the hardline family (spec 52.12 §3 rule 1).
#[must_use]
pub(crate) fn is_hardline(rule_id: &str) -> bool {
    rule_id.starts_with("shell.hardline")
}

/// Whether egress reaches only bounded endpoints: fully isolated, or restricted
/// to the loopback proxy allowlist.
#[must_use]
fn network_bounded(caps: &SandboxCapabilities) -> bool {
    matches!(
        caps.network,
        NetworkBoundary::Isolated | NetworkBoundary::Allowlisted
    )
}

/// The one predicate containment, escalate, the safe set, and the denial
/// guidance share (spec 45.9 §3.5): both capability axes bound.
#[must_use]
pub fn bounded(caps: &SandboxCapabilities) -> bool {
    caps.files && network_bounded(caps)
}

/// Whether the sandbox may run this verdict without a prompt.
///
/// The delete channel is never contained here: a `Destructive` finding keeps
/// the prompt unless the target-level safe set in [`super::safe_set`] exempts
/// it (spec 142 §4.2; spec 45.7 §4.2).
#[must_use]
pub fn containable(verdict: &RiskVerdict, caps: &SandboxCapabilities) -> bool {
    bounded(caps)
        && !verdict
            .findings
            .iter()
            .any(|finding| finding.kind == RiskKind::Destructive || blocking_rule(&finding.rule_id))
}

/// Whether the file boundary alone may contain this verdict (spec 274 §2.6,
/// spec 52.2 §3.3 R12).
///
/// A verdict led by `Operator` or `Interpreter` qualifies: `leading_kind`
/// already proves that no higher-priority network, destructive, exec-vehicle,
/// package, or unknown finding is present. A `Network`-led verdict is thus
/// excluded through `leading_kind`, while the predicate itself does not read
/// `caps.network`; the existing proxy, allowlist, and network approval rules
/// decide egress on their own.
#[must_use]
pub fn containable_single_axis(verdict: &RiskVerdict, caps: &SandboxCapabilities) -> bool {
    files_enforced(caps)
        && matches!(
            leading_kind(verdict),
            RiskKind::Operator | RiskKind::Interpreter
        )
        && !verdict.findings.iter().any(|finding| {
            matches!(
                finding.kind,
                RiskKind::Destructive
                    | RiskKind::ExecVehicle
                    | RiskKind::Package
                    | RiskKind::Unknown
            ) || blocking_rule(&finding.rule_id)
        })
}

/// Whether the file write boundary is mechanically enforced.
#[must_use]
pub fn files_enforced(caps: &SandboxCapabilities) -> bool {
    caps.files
}

/// The highest-priority kind any finding carries; `Other` when none.
#[must_use]
pub fn leading_kind(verdict: &RiskVerdict) -> RiskKind {
    KIND_PRIORITY
        .iter()
        .copied()
        .find(|kind| verdict.findings.iter().any(|finding| finding.kind == *kind))
        .unwrap_or(RiskKind::Other)
}

#[cfg(test)]
mod tests {
    use super::is_hardline;

    #[test]
    fn is_hardline_matches_only_the_hardline_prefix() {
        assert!(is_hardline("shell.hardline.system_write"));
        assert!(is_hardline("shell.hardline"));
        assert!(!is_hardline("shell.risk.not_allowed"));
        assert!(!is_hardline("shell.path.read_only_root"));
        assert!(!is_hardline(""));
    }
}
