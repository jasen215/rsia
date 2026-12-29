//! The `shell.session` tool provider (spec 52.1 D8–D11, spec 52.5 §3 rule 6).

use std::sync::Arc;

use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};
use rsia_protocol::ToolCallId;

use crate::process::lifecycle::GroupKill;
use crate::tools::shell::audit::{
    ApprovalDisclosure, NoopAudit, SessionWriteAudit, ShellAuditEvent, ShellAuditKind,
    ShellAuditSink, session_write_fingerprint,
};
use crate::tools::shell::types::{ExecutionBackend, RiskLevel, ShellOrigin};

use super::error::SessionError;
use super::hook::display_text;
use super::manager::SessionManager;
use super::render::render_session_outcome;
use super::spec::{SHELL_SESSION_ID, ShellSessionArgs, ValidatedAction, shell_session_spec};
use super::types::{SessionHandle, SessionOutcome};

/// Owns the `shell.session` manager of one turn.
pub struct ShellSessionProvider {
    manager: Arc<SessionManager>,
    audit: Arc<dyn ShellAuditSink>,
    origin: ShellOrigin,
    execution: ExecutionBackend,
}

impl ShellSessionProvider {
    /// Wraps the turn's session manager.
    #[must_use]
    pub fn new(manager: Arc<SessionManager>) -> Self {
        Self {
            manager,
            audit: Arc::new(NoopAudit),
            origin: ShellOrigin::Agent,
            execution: ExecutionBackend::Host,
        }
    }

    /// Attaches the turn's audit sink and execution disclosure, so a
    /// successful write records one `SessionWrite` event (spec 52.1 D11).
    #[must_use]
    pub fn with_audit(
        mut self,
        audit: Arc<dyn ShellAuditSink>,
        origin: ShellOrigin,
        execution: ExecutionBackend,
    ) -> Self {
        self.audit = audit;
        self.origin = origin;
        self.execution = execution;
        self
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
            ValidatedAction::Write {
                session_id,
                text,
                keys,
                paste,
                submit,
            } => self
                .write(&call_id, &session_id, text.as_deref(), &keys, paste, submit)
                .map(|(handle, written_bytes)| SessionOutcome::Write {
                    handle,
                    written_bytes,
                }),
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

    /// Writes one `write` action and records its audit event (spec 52.1 D10,
    /// D11; spec 52.5 §3 rule 6).
    ///
    /// A key or paste write sends exactly the payload the precondition froze
    /// before approval; when that payload is missing the write fails closed
    /// instead of sending bytes the approver never saw (spec 52.5 §3 rule 3).
    fn write(
        &self,
        call_id: &ToolCallId,
        session_id: &str,
        text: Option<&str>,
        keys: &[String],
        paste: bool,
        submit: bool,
    ) -> Result<(SessionHandle, u64), SessionError> {
        let written = if keys.is_empty() && !paste {
            self.manager.write(session_id, text.unwrap_or(""), submit)?
        } else {
            match self.manager.take_frozen_write(call_id) {
                Some(frozen) if frozen.session_id == session_id => {
                    self.manager.write_payload(session_id, &frozen.bytes)?
                }
                _ => {
                    return Err(SessionError::Internal {
                        detail: format!(
                            "no approved payload is frozen for the key or paste write to {session_id}"
                        ),
                    });
                }
            }
        };
        self.record_write(session_id, text, keys, paste, submit);
        Ok(written)
    }

    /// Records the one `SessionWrite` audit event of a successful write.
    fn record_write(
        &self,
        session_id: &str,
        text: Option<&str>,
        keys: &[String],
        paste: bool,
        submit: bool,
    ) {
        let write = SessionWriteAudit {
            session: session_id.to_owned(),
            text: text.map(display_text),
            keys: keys.to_vec(),
            paste,
        };
        let fingerprint = session_write_fingerprint(&write, submit);
        self.audit.record(ShellAuditEvent {
            kind: ShellAuditKind::SessionWrite,
            origin: self.origin,
            backend: self.execution,
            isolation: self.execution.isolation().to_owned(),
            approval: ApprovalDisclosure::Approved,
            started: true,
            group_kill: GroupKill::Ok,
            policy_writes: Vec::new(),
            run_id: None,
            authorization: None,
            roots_fingerprint: None,
            generation: None,
            level: RiskLevel::Confirm,
            ruleset: "rsia.shell.session.v1".to_owned(),
            rule_ids: vec!["shell.session.write".to_owned()],
            fingerprint,
            spill: None,
            session_write: Some(write),
        });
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
