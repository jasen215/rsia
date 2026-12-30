//! The start-boundary snapshot comparison of the session posture guard
//! (spec 52.14 §3 rules 1 and 2).
//!
//! The guard judges policy-level coverage: the mode grade, the execution
//! backend, the file and network capabilities, the read roots, the writable
//! roots (`writable.write_roots()`, never the per-call `write_roots`), and the
//! write-mask roots (`read_only_roots`, judged in the opposite direction).

use std::path::PathBuf;

use crate::process::identity::PersistPosture;
use crate::tools::shell::paths::{canonical_roots, under_any_canonical_root};
use crate::tools::shell::types::CommandPolicy;

/// The serializable start-boundary snapshot of one policy (spec 52.10 §3 rule
/// 7).
///
/// It keeps exactly the fields [`covers`] compares, so a recovered session is
/// judged against the boundary it started under even after a daemon restart.
#[must_use]
pub fn snapshot(policy: &CommandPolicy) -> PersistPosture {
    PersistPosture {
        sandbox_mode: policy.sandbox_mode,
        execution: policy.execution,
        files: policy.capabilities.files,
        network: policy.capabilities.network,
        read_roots: policy.read_roots.clone(),
        write_roots: policy.writable.write_roots(),
        read_only_roots: policy.read_only_roots.clone(),
    }
}

/// Whether `current` still covers every boundary `started` recorded (spec
/// 52.10 §3 rule 9).
///
/// The same comparison as [`covers`], with the start side read from the
/// snapshot.
#[must_use]
pub fn covers_snapshot(started: &PersistPosture, current: &CommandPolicy) -> bool {
    let start_write = canonical_roots(&started.write_roots);
    current.sandbox_mode >= started.sandbox_mode
        && current.execution.rank() >= started.execution.rank()
        && (started.files || !current.capabilities.files)
        && current.capabilities.network >= started.network
        && roots_cover(&started.read_roots, &current.read_roots)
        && roots_cover(&started.write_roots, &current.writable.write_roots())
        && write_masks_cover(
            &start_write,
            &started.read_only_roots,
            &current.read_only_roots,
        )
}

/// Whether the guard refuses this pair (spec 52.10 §3 rule 9).
///
/// An unreadable current policy or a missing start snapshot fails closed, the
/// same as [`refuses`].
#[must_use]
pub fn refuses_snapshot(started: Option<&PersistPosture>, current: Option<&CommandPolicy>) -> bool {
    match (started, current) {
        (Some(started), Some(current)) => !covers_snapshot(started, current),
        _ => true,
    }
}

/// Whether `current` still covers every boundary the session was started with
/// (spec 52.14 §3 rule 2).
///
/// The snapshot and the current policy are never compared by whole-value
/// equality: fields that change per turn (the private temp root, the temp
/// roots) and fields outside the guard (the command-level rules, `read_allow`)
/// do not take part.
#[must_use]
pub fn covers(started: &CommandPolicy, current: &CommandPolicy) -> bool {
    covers_snapshot(&snapshot(started), current)
}

/// Whether the guard refuses this pair (spec 52.14 §3 rule 1).
///
/// An unreadable current policy or a missing start snapshot fails closed: the
/// guard refuses rather than letting the session run under an unjudged
/// boundary.
#[must_use]
pub fn refuses(started: Option<&CommandPolicy>, current: Option<&CommandPolicy>) -> bool {
    match (started, current) {
        (Some(started), Some(current)) => !covers(started, current),
        _ => true,
    }
}

/// Every root in `started` stays covered by some root in `current`
/// (spec 52.14 §3 rule 2). Both sides are canonicalized once here, so the
/// pairwise check needs no further path resolution.
fn roots_cover(started: &[PathBuf], current: &[PathBuf]) -> bool {
    let current = canonical_roots(current);
    canonical_roots(started)
        .iter()
        .all(|root| under_any_canonical_root(root, &current))
}

/// A read-only root the current policy added inside a start writable root is
/// a write mask the running process still ignores, so it is a narrowing
/// (spec 52.14 §3 rule 2, D10). `start_write` is the canonical start writable
/// root set `covers` already resolved.
fn write_masks_cover(
    start_write: &[PathBuf],
    started_ro: &[PathBuf],
    current_ro: &[PathBuf],
) -> bool {
    let current = canonical_roots(current_ro);
    let start_read_only = canonical_roots(started_ro);
    current
        .iter()
        .filter(|root| under_any_canonical_root(root, start_write))
        .all(|root| under_any_canonical_root(root, &start_read_only))
}
