//! The `shell.session` tool provider (spec 52.1 D8–D11, spec 52.5 §3 rule 6).

use std::sync::Arc;

use rsia_extension::{
    CallCtx, SeamFuture, ToolCall, ToolError, ToolProvider, ToolQuery, ToolResult, ToolSpec,
};
use rsia_protocol::ToolCallId;

use crate::process::lifecycle::GroupKill;
use crate::sandbox::classify::denied_path_hint;
use crate::tools::shell::audit::{
    ApprovalDisclosure, NoopAudit, SessionWriteAudit, ShellAuditEvent, ShellAuditKind,
    ShellAuditSink, session_write_fingerprint,
};
use crate::tools::shell::tool::{DenialPath, denial_line};
use crate::tools::shell::types::{
    CommandPolicy, ExecutionBackend, RiskLevel, SandboxCapabilities, ShellOrigin,
};

use super::error::SessionError;
use super::handoff::HandoffParents;
use super::hook::display_text;
use super::render::render_session_outcome;
use super::scope::SessionManager;
use super::spec::{SHELL_SESSION_ID, ShellSessionArgs, ValidatedAction, shell_session_spec};
use super::types::{SessionHandle, SessionOutcome, SessionStatus, WaitStop};

/// Owns the `shell.session` manager of one turn.
pub struct ShellSessionProvider {
    manager: Arc<SessionManager>,
    audit: Arc<dyn ShellAuditSink>,
    origin: ShellOrigin,
    execution: ExecutionBackend,
    /// The turn's command policy the posture guard judges against
    /// (spec 52.14 §3 rule 1). `None` is an unreadable policy and fails the
    /// guard closed.
    policy: Option<Arc<CommandPolicy>>,
    /// Resolves the direct parent Session a registered subagent may hand a
    /// session to (spec 52.9 §3 rule 2); `None` refuses every handoff.
    parents: Option<Arc<dyn HandoffParents>>,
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
            policy: None,
            parents: None,
        }
    }

    /// Attaches the turn's command policy, so `read`, `wait`, and `write`
    /// refuse with `session_posture_narrowed` once the policy no longer covers
    /// a session's start boundary (spec 52.14 §3 rule 1).
    #[must_use]
    pub fn with_policy(mut self, policy: Arc<CommandPolicy>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Attaches the parent Session lookup, so a registered subagent can hand
    /// its running sessions off (spec 52.9 §3 rule 2).
    #[must_use]
    pub fn with_parents(mut self, parents: Arc<dyn HandoffParents>) -> Self {
        self.parents = Some(parents);
        self
    }

    /// The posture guard of one guarded action (spec 52.14 §3 rule 1).
    ///
    /// An unknown id keeps the manager's `not_found`; a missing start snapshot
    /// or an unreadable current policy refuses.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::PostureNarrowed`] when the current policy no
    /// longer covers the session's start boundary, and
    /// [`SessionError::NotFound`] for an unknown id.
    fn guard(&self, session_id: &str) -> Result<(), SessionError> {
        if self
            .manager
            .posture_narrowed(session_id, self.policy.as_deref())?
        {
            return Err(SessionError::PostureNarrowed {
                session_id: session_id.to_owned(),
            });
        }
        Ok(())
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
                .guard(&session_id)
                .and_then(|()| self.manager.read(&session_id, offset, max_output_bytes))
                .map(|(handle, slice)| {
                    if !matches!(handle.status, SessionStatus::Running) {
                        // Observing the terminal state suppresses the notice
                        // only once every reader drained (spec 52.7 §3 rule 6).
                        let _ = self.manager.mark_observed_if_drained(&session_id);
                    }
                    SessionOutcome::Read { handle, slice }
                }),
            ValidatedAction::Write {
                session_id,
                text,
                keys,
                paste,
                submit,
            } => {
                if self.manager.is_persist(&session_id) {
                    Err(SessionError::WriteUnavailable { session_id })
                } else {
                    self.guard(&session_id)
                        .and_then(|()| {
                            self.write(&call_id, &session_id, text.as_deref(), &keys, paste, submit)
                        })
                        .map(|(handle, written_bytes)| SessionOutcome::Write {
                            handle,
                            written_bytes,
                        })
                }
            }
            ValidatedAction::Wait {
                session_id,
                timeout_ms,
                idle_ms,
            } => match self.guard(&session_id) {
                Ok(()) => self
                    .manager
                    .wait(
                        &session_id,
                        timeout_ms,
                        idle_ms,
                        max_output_bytes,
                        ctx.cancel.clone(),
                    )
                    .await
                    .map(|outcome| {
                        if matches!(outcome.stop, WaitStop::Exited | WaitStop::Terminated) {
                            // A terminal wait observed the end even before the
                            // readers drain (spec 52.7 §3 rule 6).
                            let _ = self.manager.mark_observed(&session_id);
                        }
                        SessionOutcome::Wait {
                            handle: outcome.handle,
                            slice: outcome.slice,
                            waited_ms: outcome.waited_ms,
                            stop: outcome.stop,
                        }
                    }),
                Err(error) => Err(error),
            },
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
            ValidatedAction::Reside { session_id, ttl_ms } => self
                .guard(&session_id)
                .and_then(|()| self.manager.reside(&session_id, ttl_ms))
                .map(|outcome| SessionOutcome::Reside {
                    handle: outcome.handle,
                    expires_at_ms: outcome.expires_at_ms,
                }),
            ValidatedAction::Handoff { session_id, data } => self
                .handoff(&session_id, &data)
                .map(|()| SessionOutcome::Handoff { session_id }),
        };
        match outcome {
            Ok(outcome) => {
                let denial = self.denial_of(&outcome).await;
                Ok(ToolResult::new(
                    call_id,
                    render_session_outcome(&outcome, denial.as_deref()),
                    false,
                ))
            }
            Err(error) => SessionError::into_result(error, call_id),
        }
    }

    /// The denied block a finished `read` or `wait` appends (spec 52.14 §3
    /// rule 3).
    ///
    /// Only a session whose process already left `Running` is judged: the
    /// denial facts and the path hint come from the one-shot view, and the
    /// boundaries from the frozen start snapshot. Diagnostics never change
    /// authorization and never fail the call.
    async fn denial_of(&self, outcome: &SessionOutcome) -> Option<String> {
        let handle = match outcome {
            SessionOutcome::Read { handle, .. } | SessionOutcome::Wait { handle, .. } => handle,
            _ => return None,
        };
        if matches!(handle.status, SessionStatus::Running) {
            return None;
        }
        let view = self.manager.denial_view(&handle.id).await.ok()?;
        if !view.denials.denied {
            return None;
        }
        let capabilities = self
            .manager
            .start_capabilities(&handle.id)
            .ok()
            .flatten()
            .unwrap_or_else(SandboxCapabilities::unavailable);
        let hint = denied_path_hint(&view.stderr_tail);
        denial_line(
            view.denials.denied,
            view.denials.denial_reason,
            hint.as_deref(),
            &capabilities,
            DenialPath::Session,
        )
    }

    /// Hands one running session owned by this turn's Session to its parent
    /// Session (spec 52.9 §3 rules 2, 4, 5 and 6).
    ///
    /// The parent is resolved outside the registry lock; a caller that is not
    /// a registered subagent or has no active parent Session is refused with
    /// `forbidden`. The handoff neither consults the posture guard nor asks
    /// for approval: it only moves ownership.
    ///
    /// # Errors
    ///
    /// Returns [`SessionError::Forbidden`] when the caller may not hand off,
    /// [`SessionError::NotFound`] for an unknown, closed, evicted, or other
    /// owner's id, [`SessionError::InvalidParams`] when the session exited,
    /// and [`SessionError::ParentSessionLimit`] when the parent is full.
    fn handoff(&self, session_id: &str, data: &str) -> Result<(), SessionError> {
        let parent = self
            .parents
            .as_ref()
            .and_then(|parents| parents.handoff_parent(self.manager.owner()))
            .ok_or(SessionError::Forbidden)?;
        self.manager.handoff(&parent, session_id, data)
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
            policy_baseline_gen: None,
            level: RiskLevel::Confirm,
            ruleset: "rsia.shell.session.v1".to_owned(),
            rule_ids: vec!["shell.session.write".to_owned()],
            fingerprint,
            spill: None,
            session_write: Some(write),
            session_lifecycle: None,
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
