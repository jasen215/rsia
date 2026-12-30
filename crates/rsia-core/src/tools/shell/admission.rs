//! Concurrent admission for `shell.exec` (spec 52.8 §1.2, §2.1, §3 rule 1).
//!
//! One predicate decides whether a call may share a bounded concurrent
//! segment. It reads only the frozen `plan.verdict` (`level` and each
//! finding's `kind`) and the one parsed `ShellRequest`; it never re-parses the
//! command and never reads `paths`, `destructive_targets` or `policy_writes`.

use crate::permissions::RiskKind;
use crate::tools::policy::{OverlapAdmission, OverlapReason};

use super::tool::session_window;
use super::types::{Plan, RiskLevel, ShellRequest};

/// Whether one `shell.exec` call may join a concurrent segment.
///
/// The criteria are checked in the fixed order C1 to C4 and the first failure
/// decides the reason (spec 52.8 §2.1 rule 1):
///
/// - C1: the call declares `wait_for_previous: true` (a dependency barrier);
/// - C2: the call enters the session semantics explicitly (`escalate`,
///   `yield_ms`, or `pty: true`; `pty: false` stays one-shot per 52.4 §3
///   rule 4 and is not a session entry);
/// - C3: the risk level is not `Safe` (this already implies no write target:
///   a write lifts to `Low` or `Confirm`, and `contain` cannot lower a
///   `Confirm` below `Contained`);
/// - C4: a finding carries `RiskKind::Network` (`RemoteFetch` records the kind
///   without raising the level).
///
/// Sticky shell reuse is an exclusive barrier (spec 52.6 §3 rule 5): with the
/// operator switch on, a call that did not enter session semantics and names
/// no `escalate` may reuse the resident shell, whose cwd must not change
/// between the approval hook and the executor calling `evaluate`.
///
/// Approval is not a criterion here: 44.4 §4.1 only admits a call whose
/// pre-approval returned `NotRequired`.
#[must_use]
pub fn may_overlap(plan: &Plan, request: &ShellRequest, sticky: bool) -> OverlapAdmission {
    if request.wait_for_previous {
        return OverlapAdmission::Barrier(OverlapReason::Dependency);
    }
    // Explicit session entry: 52.1 §3 rule 6 reads `yield_ms` and `pty: true`
    // as the session window, and `pty: false` is the same as no `pty`
    // (52.4 §3 rule 4).
    if request.escalate.is_some()
        || session_window(request.yield_ms, request.pty, request.persist).is_some()
    {
        return OverlapAdmission::Barrier(OverlapReason::Session);
    }
    if sticky {
        return OverlapAdmission::Barrier(OverlapReason::Session);
    }
    if plan.verdict.level != RiskLevel::Safe {
        return OverlapAdmission::Barrier(OverlapReason::NotSafe);
    }
    if plan
        .verdict
        .findings
        .iter()
        .any(|finding| finding.kind == RiskKind::Network)
    {
        return OverlapAdmission::Barrier(OverlapReason::Network);
    }
    OverlapAdmission::Allow
}
