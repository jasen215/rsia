//! The `shell.session` tool provider (spec 52.1 D8).

use std::sync::Arc;

use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};

use super::error::SessionError;
use super::manager::SessionManager;
use super::render::render_session_outcome;
use super::spec::{SHELL_SESSION_ID, ShellSessionArgs, ValidatedAction, shell_session_spec};
use super::types::SessionOutcome;

/// Owns the `shell.session` manager of one turn.
pub struct ShellSessionProvider {
    manager: Arc<SessionManager>,
}

impl ShellSessionProvider {
    /// Wraps the turn's session manager.
    #[must_use]
    pub fn new(manager: Arc<SessionManager>) -> Self {
        Self { manager }
    }

    /// Runs one `shell.session` call.
    ///
    /// # Errors
    ///
    /// Returns [`ToolError::InvalidParams`] for a malformed argument object,
    /// [`ToolError::Cancelled`] when a wait was cancelled, and
    /// [`ToolError::ToolNotFound`] for another tool's id.
    pub fn run<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<ToolResult, ToolError>> {
        Box::pin(async move { self.dispatch(call, ctx).await })
    }

    async fn dispatch(&self, call: ToolCall, ctx: &CallCtx<'_>) -> Result<ToolResult, ToolError> {
        if call.tool_id.as_str() != SHELL_SESSION_ID {
            return Err(ToolError::ToolNotFound);
        }
        let call_id = call.id;
        let args: ShellSessionArgs = crate::tools::parse_args(call.args)?;
        let action = match args.validate() {
            Ok(action) => action,
            Err(error) => return error.into_result(call_id),
        };
        let max_output_bytes = ctx.limits.max_output_bytes;
        let outcome = match action {
            ValidatedAction::Read { session_id, offset } => self
                .manager
                .read(&session_id, offset, max_output_bytes)
                .map(|(handle, slice)| SessionOutcome::Read { handle, slice }),
            ValidatedAction::Wait {
                session_id,
                timeout_ms,
                idle_ms,
            } => self
                .manager
                .wait(
                    &session_id,
                    timeout_ms,
                    idle_ms,
                    max_output_bytes,
                    ctx.cancel.clone(),
                )
                .await
                .map(|outcome| SessionOutcome::Wait {
                    handle: outcome.handle,
                    slice: outcome.slice,
                    waited_ms: outcome.waited_ms,
                    stop: outcome.stop,
                }),
            ValidatedAction::Kill { session_id } => self
                .manager
                .kill(&session_id)
                .await
                .map(|(handle, group_kill)| SessionOutcome::Kill { handle, group_kill }),
            ValidatedAction::Close { session_id } => {
                self.manager
                    .close(&session_id)
                    .await
                    .map(|(session_id, group_kill)| SessionOutcome::Close {
                        session_id,
                        group_kill,
                    })
            }
            ValidatedAction::List => {
                let (sessions, active, limit) = self.manager.list();
                Ok(SessionOutcome::List {
                    sessions,
                    active,
                    limit,
                })
            }
        };
        match outcome {
            Ok(outcome) => Ok(ToolResult::new(
                call_id,
                render_session_outcome(&outcome),
                false,
            )),
            Err(error) => SessionError::into_result(error, call_id),
        }
    }
}

impl ToolProvider for ShellSessionProvider {
    fn list(&self, _query: &ToolQuery) -> Vec<ToolSpec> {
        vec![shell_session_spec()]
    }

    fn invoke(
        &self,
        call: ToolCall,
        ctx: &CallCtx<'_>,
    ) -> SeamFuture<'_, Result<ToolResult, ToolError>> {
        let limits = *ctx.limits;
        let cancel = ctx.cancel.clone();
        let turn_id = ctx.turn_id;
        let tool_call_id = ctx.tool_call_id;
        Box::pin(async move {
            let ctx = CallCtx::new(turn_id, tool_call_id, &limits, &cancel);
            self.dispatch(call, &ctx).await
        })
    }
}
