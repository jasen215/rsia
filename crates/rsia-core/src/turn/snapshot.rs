//! The snapshot append state machine (spec 38 rule 12).
//!
//! One turn may append at most one content snapshot, at most one clear marker,
//! and one extra content snapshot after a compaction changed the summary.

/// What this turn should append for the snapshot channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SnapshotDecision {
    /// Append nothing.
    None,
    /// Append a `User(form=Snapshot)` message holding the candidate.
    AppendContent {
        /// Whether this append is the once-per-turn active-todo refresh.
        dynamic: bool,
    },
    /// Append the fixed clear marker, retracting earlier snapshots.
    AppendClear,
}

/// The inputs to [`plan_snapshot`].
///
/// `last_effective` is the body of the last `source.form=Snapshot` message in
/// the projection, not merely the last one this turn appended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotPlan {
    /// The freshly rendered candidate value.
    pub candidate: String,
    /// The body of the last effective snapshot message, if any.
    pub last_effective: Option<String>,
    /// Whether this turn already appended a content snapshot.
    pub appended_content: bool,
    /// Whether this turn already appended the clear marker.
    pub appended_clear: bool,
    /// Whether a new compaction changed the summary this turn.
    pub compaction_changed: bool,
    /// Whether a content snapshot was appended after that compaction.
    pub appended_after_compaction: bool,
    /// Whether the active todo section changed since the last effective snapshot.
    pub active_todos_changed: bool,
    /// Whether this turn already appended its one dynamic snapshot.
    pub appended_dynamic: bool,
}

/// Decides one snapshot append. The decision table is first-match-wins.
#[must_use]
pub fn plan_snapshot(plan: &SnapshotPlan) -> SnapshotDecision {
    if !plan.candidate.is_empty() {
        if plan.last_effective.as_deref() == Some(plan.candidate.as_str()) {
            return SnapshotDecision::None;
        }
        if !plan.appended_content {
            return SnapshotDecision::AppendContent {
                dynamic: plan.active_todos_changed,
            };
        }
        if plan.compaction_changed && !plan.appended_after_compaction {
            return SnapshotDecision::AppendContent { dynamic: false };
        }
        if plan.active_todos_changed && !plan.appended_dynamic {
            return SnapshotDecision::AppendContent { dynamic: true };
        }
        return SnapshotDecision::None;
    }

    if let Some(last) = plan.last_effective.as_deref()
        && last != super::SNAPSHOT_CLEAR_TEXT
        && !plan.appended_clear
    {
        return SnapshotDecision::AppendClear;
    }
    SnapshotDecision::None
}
