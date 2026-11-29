//! The per-turn adapter from one goal tool call to the goal store (spec 144
//! §3.3).
//!
//! A rejected write is a normal tool result with `is_error = true`; only a
//! storage failure becomes a `ToolError`, matching the `todo.write` contract.

use std::sync::Arc;

use rsia_core::tools::goal::{
    GOAL_CREATE_ID, GOAL_READ_ID, GOAL_UPDATE_ID, GoalCreateArgs, GoalToolFacts, GoalUpdateArgs,
    conflict_json, rejection_json,
};
use rsia_extension::{CallCtx, ToolCall, ToolError, ToolResult};
use rsia_protocol::{AgentId, SessionId, TurnContextId};

use crate::goal::store::GoalStore;
use crate::log::DaemonLog;

/// One turn's goal tool adapter.
pub struct GoalTool {
    store: Arc<GoalStore>,
    session_id: SessionId,
    agent_id: AgentId,
    turn_context_id: TurnContextId,
    facts: GoalToolFacts,
    log: Arc<DaemonLog>,
}

impl GoalTool {
    /// A tool bound to one session and one open turn.
    #[must_use]
    pub fn new(
        store: Arc<GoalStore>,
        session_id: SessionId,
        agent_id: AgentId,
        turn_context_id: TurnContextId,
        facts: GoalToolFacts,
        log: Arc<DaemonLog>,
    ) -> Self {
        Self {
            store,
            session_id,
            agent_id,
            turn_context_id,
            facts,
            log,
        }
    }

    /// Runs one goal tool call.
    ///
    /// # Errors
    ///
    /// Returns `InvalidParams` for arguments `serde` cannot decode,
    /// `ToolNotFound` for an id this adapter does not own, and `InternalError`
    /// when the log cannot be read or appended.
    pub fn execute(&self, call: ToolCall, _ctx: &CallCtx<'_>) -> Result<ToolResult, ToolError> {
        let id = call.tool_id.as_str();
        if id == GOAL_CREATE_ID {
            return self.create(call);
        }
        if id == GOAL_READ_ID {
            return self.read(call);
        }
        if id == GOAL_UPDATE_ID {
            return self.update(call);
        }
        Err(ToolError::ToolNotFound)
    }

    /// `goal.create`: validate, append, or report the conflict or rejection.
    fn create(&self, call: ToolCall) -> Result<ToolResult, ToolError> {
        let args: GoalCreateArgs = rsia_core::tools::parse_args(call.args)?;
        let outcome = self.store.create(self.session_id, &args).map_err(|error| {
            self.log.warn(&format!(
                "goal.create storage_error session_id={} error={error}",
                self.session_id
            ));
            ToolError::InternalError
        })?;
        match outcome {
            Ok(goal) => {
                self.log.line(&format!(
                    "goal.create session_id={} goal_id={} revision={} tool_call_id={} turn_context_id={} agent_id={}",
                    self.session_id,
                    goal.goal_id,
                    goal.revision,
                    call.id,
                    self.turn_context_id,
                    self.agent_id
                ));
                goal_result(call.id, &goal)
            }
            Err(rsia_core::tools::goal::GoalCreateError::Conflict(goal)) => {
                Ok(ToolResult::new(call.id, conflict_json(&goal), true))
            }
            Err(rsia_core::tools::goal::GoalCreateError::Rejected(rejected)) => {
                Ok(ToolResult::new(call.id, rejection_json(&rejected), true))
            }
        }
    }

    /// `goal.read`: the current snapshot or `null`.
    fn read(&self, call: ToolCall) -> Result<ToolResult, ToolError> {
        let goal = self.store.current(self.session_id).map_err(|error| {
            self.log.warn(&format!(
                "goal.read storage_error session_id={} error={error}",
                self.session_id
            ));
            ToolError::InternalError
        })?;
        let json = serde_json::to_string(&goal).map_err(|_error| ToolError::InternalError)?;
        Ok(ToolResult::new(call.id, json, false))
    }

    /// `goal.update`: validate the transition, append, or report the rejection.
    fn update(&self, call: ToolCall) -> Result<ToolResult, ToolError> {
        let args: GoalUpdateArgs = rsia_core::tools::parse_args(call.args)?;
        let outcome = self
            .store
            .update(self.session_id, &args, self.facts)
            .map_err(|error| {
                self.log.warn(&format!(
                    "goal.update storage_error session_id={} error={error}",
                    self.session_id
                ));
                ToolError::InternalError
            })?;
        match outcome {
            Ok(goal) => {
                self.log.line(&format!(
                    "goal.update session_id={} goal_id={} revision={} status={} tool_call_id={} turn_context_id={} agent_id={}",
                    self.session_id,
                    goal.goal_id,
                    goal.revision,
                    goal.status.as_str(),
                    call.id,
                    self.turn_context_id,
                    self.agent_id
                ));
                goal_result(call.id, &goal)
            }
            Err(rejected) => Ok(ToolResult::new(call.id, rejection_json(&rejected), true)),
        }
    }
}

/// Serializes a goal snapshot into a successful tool result.
fn goal_result(
    id: rsia_protocol::ToolCallId,
    goal: &rsia_protocol::Goal,
) -> Result<ToolResult, ToolError> {
    let json = serde_json::to_string(goal).map_err(|_error| ToolError::InternalError)?;
    Ok(ToolResult::new(id, json, false))
}
