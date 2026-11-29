//! The three goal tools (spec 144 §3.3): `goal_create`, `goal_read`, and
//! `goal_update`.
//!
//! Goal creation and status changes are pure validations. A rejection is a
//! tool-level result, never a turn error, matching the `todo.write` contract.
//! The objective is immutable after creation: changing it means clearing the
//! goal and creating a new one, so `goal_update` deliberately has no objective
//! field.

use rsia_extension::{ToolId, ToolSource, ToolSpec};
use rsia_protocol::{Goal, GoalStatus};
use serde::{Deserialize, Serialize};

use crate::config::GoalConfig;

/// The stable internal id of the creation tool. It never reaches a provider.
pub const GOAL_CREATE_ID: &str = "goal.create";
/// The model-facing wire name of the creation tool.
pub const GOAL_CREATE_NAME: &str = "goal_create";
/// The stable internal id of the read tool. It never reaches a provider.
pub const GOAL_READ_ID: &str = "goal.read";
/// The model-facing wire name of the read tool.
pub const GOAL_READ_NAME: &str = "goal_read";
/// The stable internal id of the update tool. It never reaches a provider.
pub const GOAL_UPDATE_ID: &str = "goal.update";
/// The model-facing wire name of the update tool.
pub const GOAL_UPDATE_NAME: &str = "goal_update";
/// The three goal tool ids, in registration order.
pub const GOAL_TOOL_IDS: [&str; 3] = [GOAL_CREATE_ID, GOAL_READ_ID, GOAL_UPDATE_ID];

/// The longest accepted objective, in Unicode scalar values after trim.
pub const MAX_OBJECTIVE_CHARS: usize = 4000;
/// The tool-result error tag for a rejected write.
pub const GOAL_REJECTED_ERROR: &str = "goal_rejected";
/// The tool-result error tag for a create that conflicts with a live goal.
pub const GOAL_CONFLICT_ERROR: &str = "goal_conflict";

/// Per-call output ceiling for `goal_create` (spec 144 §3.3).
const CREATE_MAX_OUTPUT_BYTES: usize = 4096;
/// Per-call output ceiling for `goal_read` and `goal_update` (spec 144 §3.3).
const READ_UPDATE_MAX_OUTPUT_BYTES: usize = 8192;

/// Facts about the turn that issued the call. They decide which status
/// transitions are structurally legal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct GoalToolFacts {
    /// Whether this turn was opened by a user message.
    pub input_is_user: bool,
    /// Whether this turn was opened by the goal round driver.
    pub goal_round: bool,
}

/// The arguments `goal_create` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalCreateArgs {
    pub objective: String,
    #[serde(default, deserialize_with = "deserialize_max_rounds")]
    pub max_rounds: Option<u32>,
    #[serde(default, deserialize_with = "deserialize_token_budget")]
    pub token_budget: Option<u64>,
}

/// Rejects a `max_rounds` outside 1..=100 during decoding, mirroring the
/// config range so the create path never needs to clamp.
fn deserialize_max_rounds<'de, D>(deserializer: D) -> Result<Option<u32>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<u32>::deserialize(deserializer)?;
    if let Some(rounds) = value
        && !(1..=100).contains(&rounds)
    {
        return Err(serde::de::Error::custom(format!(
            "max_rounds must be between 1 and 100, got {rounds}"
        )));
    }
    Ok(value)
}

/// Rejects a zero `token_budget` during decoding; absent means no budget.
fn deserialize_token_budget<'de, D>(deserializer: D) -> Result<Option<u64>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<u64>::deserialize(deserializer)?;
    if value == Some(0) {
        return Err(serde::de::Error::custom(
            "token_budget must be greater than zero",
        ));
    }
    Ok(value)
}

/// The arguments `goal_update` accepts.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoalUpdateArgs {
    pub status: GoalStatus,
    #[serde(default, deserialize_with = "deserialize_evidence")]
    pub evidence: Option<String>,
    #[serde(default, deserialize_with = "deserialize_blocked_reason")]
    pub blocked_reason: Option<String>,
}

/// The spec's `evidence` cap.
pub const MAX_EVIDENCE_CHARS: usize = 2_000;
/// The spec's `blocked_reason` cap.
pub const MAX_BLOCKED_REASON_CHARS: usize = 500;

/// Rejects `evidence` over [`MAX_EVIDENCE_CHARS`] during decoding, because the
/// v1 schema subset cannot express `maxLength`.
fn deserialize_evidence<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_text(deserializer, MAX_EVIDENCE_CHARS, "evidence")
}

/// Rejects `blocked_reason` over [`MAX_BLOCKED_REASON_CHARS`] during decoding.
fn deserialize_blocked_reason<'de, D>(deserializer: D) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    bounded_text(deserializer, MAX_BLOCKED_REASON_CHARS, "blocked_reason")
}

fn bounded_text<'de, D>(
    deserializer: D,
    max: usize,
    field: &'static str,
) -> Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let value = Option::<String>::deserialize(deserializer)?;
    if let Some(text) = value.as_deref()
        && text.chars().count() > max
    {
        return Err(serde::de::Error::custom(format!(
            "{field} must be at most {max} characters"
        )));
    }
    Ok(value)
}

/// Why a write was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum GoalRejectedReason {
    EmptyObjective,
    ObjectiveTooLong,
    EvidenceRequired,
    BlockedReasonRequired,
    BlockedTooEarly,
    RequiresUserTurn,
    TerminalGoal,
    RoundsExhausted,
    NoGoal,
}

/// The tool result payload for a rejected write.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GoalRejected {
    /// The frozen error tag, [`GOAL_REJECTED_ERROR`].
    pub error: &'static str,
    pub reason: GoalRejectedReason,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remaining: Option<u32>,
}

impl GoalRejected {
    /// Builds a rejection tagged with [`GOAL_REJECTED_ERROR`].
    #[must_use]
    pub const fn new(reason: GoalRejectedReason, remaining: Option<u32>) -> Self {
        Self {
            error: GOAL_REJECTED_ERROR,
            reason,
            remaining,
        }
    }
}

/// The failure of a create: either an existing live goal or a rejection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GoalCreateError {
    /// A non-terminal goal already exists and must be cleared or completed.
    Conflict(Goal),
    /// The arguments were rejected.
    Rejected(GoalRejected),
}

/// The three goal tool specs, in registration order.
#[must_use]
pub fn goal_tool_specs() -> [ToolSpec; 3] {
    [goal_create_spec(), goal_read_spec(), goal_update_spec()]
}

/// The frozen `goal_create` contract.
#[must_use]
pub fn goal_create_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new(GOAL_CREATE_ID).expect("the goal.create id is non-empty"),
        GOAL_CREATE_NAME,
        goal_description(GOAL_CREATE_PREFACE),
        goal_create_schema(),
        ToolSource::Builtin,
    );
    spec.max_output_bytes = CREATE_MAX_OUTPUT_BYTES;
    spec
}

/// The frozen `goal_read` contract.
#[must_use]
pub fn goal_read_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new(GOAL_READ_ID).expect("the goal.read id is non-empty"),
        GOAL_READ_NAME,
        goal_description(GOAL_READ_PREFACE),
        serde_json::json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {}
        }),
        ToolSource::Builtin,
    );
    spec.max_output_bytes = READ_UPDATE_MAX_OUTPUT_BYTES;
    spec
}

/// The frozen `goal_update` contract.
#[must_use]
pub fn goal_update_spec() -> ToolSpec {
    let mut spec = ToolSpec::new(
        ToolId::new(GOAL_UPDATE_ID).expect("the goal.update id is non-empty"),
        GOAL_UPDATE_NAME,
        goal_description(GOAL_UPDATE_PREFACE),
        goal_update_schema(),
        ToolSource::Builtin,
    );
    spec.max_output_bytes = READ_UPDATE_MAX_OUTPUT_BYTES;
    spec
}

fn goal_create_schema() -> serde_json::Value {
    // The v1 schema subset (spec 44 §3.3.1) has no numeric or length bounds,
    // so the documented limits are stated in descriptions and enforced by
    // `validate_create` plus the caller's config resolution.
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["objective"],
        "properties": {
            "objective": {
                "type": "string",
                "description": format!(
                    "The long-running objective, 1 to {MAX_OBJECTIVE_CHARS} characters after trim."
                )
            },
            "max_rounds": {
                "type": "integer",
                "description": "The automatic round limit for this goal, 1 to 100; omit for the configured default."
            },
            "token_budget": {
                "type": "integer",
                "description": "The token budget for this goal, at least 1; omit for no budget."
            }
        }
    })
}

fn goal_update_schema() -> serde_json::Value {
    serde_json::json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status"],
        "properties": {
            "status": {
                "type": "string",
                "enum": ["complete", "blocked", "paused", "active"]
            },
            "evidence": {
                "type": "string",
                "description": "Required, non-blank completion evidence when status is complete; ignored otherwise; at most 2000 characters."
            },
            "blocked_reason": {
                "type": "string",
                "description": "Required, non-blank reason when status is blocked; ignored otherwise; at most 500 characters."
            }
        }
    })
}

/// The sentences every goal tool description carries (spec 144 §3.3.3 rule 7).
const SHARED_RULES: &str = "\
Only create a goal when the user's request is a long-running objective. Do not infer a goal from an ordinary task.\n\
Change the objective only by clearing the goal and creating a new one.\n\
Before marking complete, verify each requirement of the objective against the current state and provide evidence. Weak or indirect evidence does not prove completion.\n\
Mark blocked only when you are genuinely stuck across the configured rounds; do not mark blocked because the work is hard, slow, or uncertain.\n\
Paused and active require a user turn. Never pause or resume on your own initiative; ask the user if unclear.";

const GOAL_CREATE_PREFACE: &str = "\
Create one explicit goal for this session: a long-running objective that the driver keeps pursuing across turns.\n\
A goal is not a todo list and does not replace todo_write. At most one goal exists per session; a create is rejected while an active, paused, or blocked goal exists.";

const GOAL_READ_PREFACE: &str = "\
Read the current goal and its authoritative rounds, budget, and status. It takes no arguments and has no side effects.\n\
Use it to decide whether another round is available and whether marking blocked is legal; the injected goal snapshot is only a round-start snapshot.";

const GOAL_UPDATE_PREFACE: &str = "\
Change only the status of the current goal; the objective cannot be edited.\n\
complete requires non-blank evidence. blocked requires a non-blank reason and is rejected inside a goal round until the configured threshold.\n\
paused and active (resume) are legal only on a user turn. active is rejected for a complete goal or when every round has been used.";

fn goal_description(preface: &str) -> String {
    format!("{preface}\n{SHARED_RULES}")
}

/// Normalizes and validates a create, returning the trimmed objective.
///
/// The order is fixed: trim, empty, length, then the live-goal conflict.
///
/// # Errors
///
/// Returns [`GoalCreateError::Rejected`] for an empty or oversized objective,
/// and [`GoalCreateError::Conflict`] when a non-terminal goal exists.
#[expect(
    clippy::result_large_err,
    reason = "the conflict carries the full goal snapshot so the caller can render it without a second read"
)]
pub fn validate_create(
    existing: Option<&Goal>,
    args: &GoalCreateArgs,
) -> Result<String, GoalCreateError> {
    let objective = args.objective.trim();
    if objective.is_empty() {
        return Err(GoalCreateError::Rejected(GoalRejected::new(
            GoalRejectedReason::EmptyObjective,
            None,
        )));
    }
    if objective.chars().count() > MAX_OBJECTIVE_CHARS {
        return Err(GoalCreateError::Rejected(GoalRejected::new(
            GoalRejectedReason::ObjectiveTooLong,
            None,
        )));
    }
    if let Some(goal) = existing
        && goal.status != GoalStatus::Complete
    {
        return Err(GoalCreateError::Conflict(goal.clone()));
    }
    Ok(objective.to_owned())
}

/// Validates a status change and returns the next goal snapshot.
///
/// The order is fixed (spec 144 §3.3.3 rules 2 to 5): status-specific
/// evidence, terminality, the user-turn requirement, the resume preconditions,
/// then the goal-round blocked threshold.
///
/// # Errors
///
/// Returns the first [`GoalRejected`] in that fixed order.
pub fn validate_update(
    goal: &Goal,
    args: &GoalUpdateArgs,
    facts: GoalToolFacts,
    config: &GoalConfig,
    now: i64,
) -> Result<Goal, GoalRejected> {
    let evidence = match args.status {
        GoalStatus::Complete => {
            let evidence = args.evidence.as_deref().map(str::trim).unwrap_or("");
            if evidence.is_empty() {
                return Err(GoalRejected::new(
                    GoalRejectedReason::EvidenceRequired,
                    None,
                ));
            }
            Some(evidence.to_owned())
        }
        _ => None,
    };

    let blocked_reason = match args.status {
        GoalStatus::Blocked => {
            let reason = args.blocked_reason.as_deref().map(str::trim).unwrap_or("");
            if reason.is_empty() {
                return Err(GoalRejected::new(
                    GoalRejectedReason::BlockedReasonRequired,
                    None,
                ));
            }
            Some(reason.to_owned())
        }
        _ => None,
    };

    if goal.status == GoalStatus::Complete && args.status != GoalStatus::Complete {
        return Err(GoalRejected::new(GoalRejectedReason::TerminalGoal, None));
    }

    if matches!(args.status, GoalStatus::Paused | GoalStatus::Active) && !facts.input_is_user {
        return Err(GoalRejected::new(
            GoalRejectedReason::RequiresUserTurn,
            None,
        ));
    }

    if args.status == GoalStatus::Active && goal.rounds_started >= goal.max_rounds {
        return Err(GoalRejected::new(GoalRejectedReason::RoundsExhausted, None));
    }

    if args.status == GoalStatus::Blocked
        && facts.goal_round
        && goal.rounds_started < config.blocked_after_rounds
    {
        let remaining = config.blocked_after_rounds - goal.rounds_started;
        return Err(GoalRejected::new(
            GoalRejectedReason::BlockedTooEarly,
            Some(remaining),
        ));
    }

    let mut updated = goal.clone();
    updated.status = args.status;
    updated.revision = updated.revision.saturating_add(1);
    updated.updated_at = now;
    match args.status {
        GoalStatus::Complete => {
            updated.completion_evidence = evidence;
            updated.blocked_reason = None;
        }
        GoalStatus::Blocked => {
            updated.blocked_reason = blocked_reason;
            updated.completion_evidence = None;
        }
        GoalStatus::Active => {
            updated.blocked_reason = None;
            updated.completion_evidence = None;
        }
        GoalStatus::Paused => {}
    }
    Ok(updated)
}

/// Serializes a rejection into the tool result body.
#[must_use]
pub fn rejection_json(rejected: &GoalRejected) -> String {
    serde_json::to_string(rejected).expect("GoalRejected is a plain serializable struct")
}

/// Serializes a create conflict, including the current goal snapshot.
#[must_use]
pub fn conflict_json(goal: &Goal) -> String {
    #[derive(Serialize)]
    struct Conflict<'a> {
        error: &'static str,
        current: &'a Goal,
    }
    serde_json::to_string(&Conflict {
        error: GOAL_CONFLICT_ERROR,
        current: goal,
    })
    .expect("GoalConflict is a plain serializable struct")
}

#[cfg(test)]
mod tests {
    use super::{GOAL_TOOL_IDS, goal_tool_specs};

    #[test]
    fn the_three_specs_follow_the_shared_id_table() {
        let specs = goal_tool_specs();
        let ids: Vec<&str> = specs.iter().map(|spec| spec.id.as_str()).collect();
        assert_eq!(ids, GOAL_TOOL_IDS);
    }
}
