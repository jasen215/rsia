//! Session-scoped goal state (spec 144 §3.1).

use serde::{Deserialize, Serialize};

use crate::GoalId;

/// The known `Custom.kind` of one goal mutation.
pub const GOAL_UPDATED_KIND: &str = "goal.updated";

/// The four states a goal can be in. `cleared` is a mutation, never a state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalStatus {
    Active,
    Paused,
    Blocked,
    Complete,
}

impl GoalStatus {
    /// The frozen wire spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Paused => "paused",
            Self::Blocked => "blocked",
            Self::Complete => "complete",
        }
    }
}

/// One complete goal snapshot, also the `session.goal.get` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Goal {
    pub goal_id: GoalId,
    pub revision: u64,
    pub objective: String,
    pub status: GoalStatus,
    pub max_rounds: u32,
    pub rounds_started: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_budget: Option<u64>,
    pub tokens_used: u64,
    pub created_at: i64,
    pub updated_at: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blocked_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub completion_evidence: Option<String>,
}
