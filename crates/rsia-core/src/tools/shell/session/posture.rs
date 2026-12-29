//! The start-boundary snapshot comparison of the session posture guard
//! (spec 52.14 §3 rules 1 and 2).
//!
//! The guard judges policy-level coverage: the mode grade, the execution
//! backend, the file and network capabilities, the read roots, the writable
//! roots (`writable.write_roots()`, never the per-call `write_roots`), and the
//! write-mask roots (`read_only_roots`, judged in the opposite direction).

use std::path::PathBuf;

use crate::tools::shell::paths::{canonical_roots, under_any_canonical_root};
use crate::tools::shell::types::CommandPolicy;

/// Whether `current` still covers every boundary the session was started with
/// (spec 52.14 §3 rule 2).
///
/// The snapshot and the current policy are never compared by whole-value
/// equality: fields that change per turn (the private temp root, the temp
/// roots) and fields outside the guard (the command-level rules, `read_allow`)
/// do not take part.
#[must_use]
pub fn covers(started: &CommandPolicy, current: &CommandPolicy) -> bool {
    let start_write = canonical_roots(&started.writable.write_roots());
    mode_and_backend_cover(started, current)
        && capabilities_cover(started, current)
        && roots_cover(&started.read_roots, &current.read_roots)
        && roots_cover(
            &started.writable.write_roots(),
            &current.writable.write_roots(),
        )
        && write_masks_cover(
            &start_write,
            &started.read_only_roots,
            &current.read_only_roots,
        )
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

/// The mode grade and the execution backend are never narrower than at start
/// (spec 52.14 §3 rule 2, D6); the backend order is
/// [`ExecutionBackend::rank`](crate::tools::shell::types::ExecutionBackend::rank).
fn mode_and_backend_cover(started: &CommandPolicy, current: &CommandPolicy) -> bool {
    current.sandbox_mode >= started.sandbox_mode
        && current.execution.rank() >= started.execution.rank()
}

/// The file and network boundaries are never narrower than at start
/// (spec 52.14 §3 rule 2, D6).
fn capabilities_cover(started: &CommandPolicy, current: &CommandPolicy) -> bool {
    // `files: false` is wider than `files: true`.
    let files_cover = started.capabilities.files || !current.capabilities.files;
    files_cover && current.capabilities.network >= started.capabilities.network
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
