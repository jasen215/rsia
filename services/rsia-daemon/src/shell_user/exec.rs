//! The two user shell methods and the run task behind them (spec 147 §4.3).

use std::sync::Arc;

use rsia_core::tools::shell::{ExecutionBackend, UserShellOutcome, execute_user_shell};
use rsia_extension::CancelToken;
use rsia_protocol::{
    ErrorCode, ErrorObject, EventId, NotificationEnvelope, SessionId, ShellUserCancelParams,
    ShellUserCancelView, ShellUserExecParams, ShellUserExecView, UserShellRunId,
};
use serde_json::{Value, json};

use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::shell_user::runs::UserShellRuns;
use crate::turn::TurnRuntime;
use crate::turn::session_shell_config;

/// The exact conflict sentence a second concurrent run returns.
pub const ALREADY_RUNNING: &str = "a user shell command is already running";

/// `shell.user_exec`.
pub struct UserShellExecHandler {
    runtime: Arc<TurnRuntime>,
}

impl UserShellExecHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for UserShellExecHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ShellUserExecParams = serde_json::from_value(params)
                .map_err(|_| ErrorObject::from_code(ErrorCode::InvalidParams, "invalid params"))?;
            let session = params.session_id;
            check_attachment(conn, session)?;

            let run_id = UserShellRunId::new();
            let cancel = CancelToken::new();
            if !conn.user_shell_runs().reserve(run_id, cancel.clone()) {
                return Err(ErrorObject::from_code(
                    ErrorCode::Conflict_,
                    ALREADY_RUNNING,
                ));
            }

            let slot = Arc::clone(conn.user_shell_runs());
            let runtime = Arc::clone(&self.runtime);
            let conn_id = conn.id;
            let command = params.command;
            let handle = tokio::spawn(async move {
                run_and_notify(runtime, slot, conn_id, session, run_id, command, cancel).await;
            });
            conn.user_shell_runs().attach(run_id, handle);

            serde_json::to_value(ShellUserExecView { run_id }).map_err(|_| {
                ErrorObject::from_code(ErrorCode::InternalError, "shell.user_exec encode")
            })
        })
    }
}

/// `shell.user_cancel`.
pub struct UserShellCancelHandler {
    _runtime: Arc<TurnRuntime>,
}

impl UserShellCancelHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { _runtime: runtime }
    }
}

impl Handler for UserShellCancelHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: ShellUserCancelParams = serde_json::from_value(params)
                .map_err(|_| ErrorObject::from_code(ErrorCode::InvalidParams, "invalid params"))?;
            check_attachment(conn, params.session_id)?;
            if !conn.user_shell_runs().cancel(params.run_id) {
                return Err(ErrorObject::from_code(
                    ErrorCode::NotFound_,
                    "no such user shell run",
                ));
            }
            serde_json::to_value(ShellUserCancelView { cancelled: true }).map_err(|_| {
                ErrorObject::from_code(ErrorCode::InternalError, "shell.user_cancel encode")
            })
        })
    }
}

/// Refuses a run whose session is not the connection's bound session.
fn check_attachment(conn: &ConnectionContext, session: SessionId) -> Result<(), ErrorObject> {
    if !conn.is_local_operator() {
        return Err(ErrorObject::from_code(
            ErrorCode::Forbidden,
            "user shell is local-only",
        ));
    }
    let Some(active) = conn.active_session() else {
        return Err(ErrorObject::from_code(
            ErrorCode::NotFound_,
            "no active session",
        ));
    };
    if active != session {
        return Err(ErrorObject::from_code(
            ErrorCode::Conflict_,
            "the connection is attached to a different session",
        ));
    }
    Ok(())
}

/// Runs one command to completion and reports it to the originating connection.
async fn run_and_notify(
    runtime: Arc<TurnRuntime>,
    slot: Arc<UserShellRuns>,
    conn_id: u64,
    session: SessionId,
    run_id: UserShellRunId,
    command: String,
    cancel: CancelToken,
) {
    let outcome = match session_shell_config(&runtime, session, run_id).await {
        Ok(shell) => {
            let mode = shell.config.policy.sandbox_mode;
            execute_user_shell(&shell.config, mode, &command, cancel).await
        }
        Err(failure) => UserShellOutcome::failed(
            failure.mode,
            failure.cwd,
            ExecutionBackend::Host,
            failure.code,
        ),
    };
    // The connection shut the run down while it was in flight; the slot is
    // already gone, so this task must neither log a finish nor notify.
    if !slot.finish(run_id) {
        return;
    }
    let exit = outcome
        .exit_code
        .map_or_else(|| "-".to_owned(), |code| code.to_string());
    runtime.log.line(&format!(
        "shell.audit kind=Finished turn=- origin=user_shell run={run_id} backend={} isolation={} started={} group_kill={} cwd={} exit={exit} duration_ms={}",
        outcome.backend.as_str(),
        outcome.isolation,
        outcome.started,
        outcome.group_kill.as_str(),
        outcome.cwd,
        outcome.duration_ms,
    ));
    let payload = json!({
        "session_id": session.to_string(),
        "run_id": run_id.to_string(),
        "exit_code": outcome.exit_code,
        "duration_ms": outcome.duration_ms,
        "cwd": outcome.cwd,
        "sandbox": outcome.sandbox.as_str(),
        "output_tail": outcome.output_tail,
        "truncated": outcome.truncated,
        "cancelled": outcome.cancelled,
        "denial": outcome.denial,
        "error": outcome.error,
        "backend": outcome.backend.as_str(),
        "isolation": outcome.isolation,
        "group_kill": outcome.group_kill.as_str(),
        "started": outcome.started,
    });
    let notice = NotificationEnvelope::daemon(
        "shell.user_finished",
        runtime.protocol_version.to_string(),
        EventId::new(),
        runtime.clock.now(),
        payload,
    )
    .to_notification();
    if !runtime.connections.send(conn_id, notice) {
        runtime
            .log
            .warn(&format!("shell.user_finished undelivered run={run_id}"));
    }
}

#[cfg(test)]
mod tests {
    use super::ALREADY_RUNNING;

    #[test]
    fn the_conflict_sentence_is_byte_exact() {
        assert_eq!(ALREADY_RUNNING, "a user shell command is already running");
    }
}
