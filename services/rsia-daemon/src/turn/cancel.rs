//! `turn.cancel` and `session.cancel`: reach an in-flight turn's abort cell
//! through the active-turn registry (p39).
//!
//! Both handlers are pure control: they raise the cancellation cause on the
//! matching [`AbortCell`] and return an [`Ack`]. They never read the session
//! log, never append an event, and never report a turn's absence as an error,
//! because a cancel of an unknown or already-finished turn is an accepted
//! no-op the client can safely replay.

use std::sync::Arc;

use rsia_core::tools::policy::CancelCause;
use rsia_protocol::{Ack, ErrorCode, ErrorObject, SessionIdParams, TurnCancelParams};
use rsia_storage::session_status;
use serde_json::Value;

use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::turn::runtime::TurnRuntime;
use crate::workspace_lease::WorkspaceLeases;

/// `turn.cancel`: cancel one turn by its id.
pub struct TurnCancelHandler {
    runtime: Arc<TurnRuntime>,
}

impl TurnCancelHandler {
    /// A handler over one process's turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }

    /// The whole method body.
    async fn cancel(&self, params: Value) -> Result<Value, ErrorObject> {
        let params: TurnCancelParams =
            serde_json::from_value(params).map_err(|_| super::invalid_params())?;
        let active = self.runtime.active.cancel_turn(params.turn_id);
        self.runtime
            .approvals
            .broker()
            .cancel_turn(params.turn_id, CancelCause::Cancelled);
        self.runtime.log.line(&format!(
            "turn.cancel turn={} active={active}",
            params.turn_id
        ));
        ack_value()
    }
}

impl Handler for TurnCancelHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(self.cancel(params))
    }
}

/// `session.cancel`: cancel the live turn for one session.
pub struct SessionCancelHandler {
    runtime: Arc<TurnRuntime>,
    leases: Arc<WorkspaceLeases>,
}

impl SessionCancelHandler {
    /// A handler over one process's turn runtime and workspace leases.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>, leases: Arc<WorkspaceLeases>) -> Self {
        Self { runtime, leases }
    }

    /// The whole method body.
    async fn cancel(&self, params: Value) -> Result<Value, ErrorObject> {
        let params: SessionIdParams =
            serde_json::from_value(params).map_err(|_| super::invalid_params())?;
        match session_status(&self.runtime.index, params.session_id) {
            Ok(Some(_)) => {}
            Ok(None) => {
                return Err(
                    ErrorObject::from_code(ErrorCode::NotFound_, "session not found").with_details(
                        serde_json::json!({
                            "session_id": params.session_id.to_string()
                        }),
                    ),
                );
            }
            Err(error) => {
                self.runtime
                    .log
                    .line(&format!("session.cancel session status failed: {error}"));
                return Err(super::internal());
            }
        }
        let active = self.runtime.active.cancel_session(params.session_id);
        self.runtime
            .approvals
            .broker()
            .cancel_session(params.session_id, CancelCause::Cancelled);
        self.runtime.log.line(&format!(
            "session.cancel session={} active={active}",
            params.session_id
        ));
        match self.leases.release_session(params.session_id) {
            Ok(released) => self.runtime.log.line(&format!(
                "session.cancel session={} lease_released={released}",
                params.session_id
            )),
            Err(error) => self.runtime.log.line(&format!(
                "session.cancel session={} lease_release_failed={error}",
                params.session_id
            )),
        }
        ack_value()
    }
}

impl Handler for SessionCancelHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(self.cancel(params))
    }
}

/// The accepted ack both handlers return.
fn ack_value() -> Result<Value, ErrorObject> {
    serde_json::to_value(Ack {
        accepted: true,
        idempotent_replay: false,
    })
    .map_err(|_| super::internal())
}
