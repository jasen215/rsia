//! `session.goal.get` and `session.goal.clear` (spec 144 §3.2).
//!
//! Both handlers read the published `[goal]` table first: a deployment that
//! does not enable the round driver never exposes a goal, even when the log
//! still carries the events a previous deployment wrote. The projection itself
//! belongs to [`GoalStore`], so a get always reprojects the event log rather
//! than serving a cached snapshot.

use std::sync::Arc;

use rsia_protocol::{Ack, ErrorObject, SessionIdParams};
use serde_json::Value;

use crate::handlers::{decode_params as decode, encode};
use crate::router::{ConnectionContext, Handler, HandlerFuture, RequestMeta};
use crate::turn::TurnRuntime;

/// `session.goal.get`: the current goal snapshot, or JSON `null`.
pub struct SessionGoalGetHandler {
    runtime: Arc<TurnRuntime>,
}

impl SessionGoalGetHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }

    /// Read the goal, or `None` when the deployment disables the driver.
    fn read(&self, params: SessionIdParams) -> Result<Option<rsia_protocol::Goal>, ErrorObject> {
        let enabled = self
            .runtime
            .config
            .snapshot()
            .0
            .deployment
            .goal_config()
            .enabled;
        if !enabled {
            return Ok(None);
        }
        self.runtime
            .goal
            .current(params.session_id)
            .map_err(|error| {
                self.runtime.log.warn(&format!(
                    "goal.get_failed session={} error={error}",
                    params.session_id
                ));
                crate::handlers::opaque_internal()
            })
    }
}

impl Handler for SessionGoalGetHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SessionIdParams = decode(params)?;
            encode(self.read(params)?)
        })
    }
}

/// `session.goal.clear`: drop the session's goal, writing at most one event.
pub struct SessionGoalClearHandler {
    runtime: Arc<TurnRuntime>,
}

impl SessionGoalClearHandler {
    /// A handler over the process turn runtime.
    #[must_use]
    pub fn new(runtime: Arc<TurnRuntime>) -> Self {
        Self { runtime }
    }
}

impl Handler for SessionGoalClearHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        _conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SessionIdParams = decode(params)?;
            let enabled = self
                .runtime
                .config
                .snapshot()
                .0
                .deployment
                .goal_config()
                .enabled;
            // A disabled deployment leaves the log untouched; a clear with no
            // goal is already cleared, so `GoalStore::clear` writes nothing.
            if enabled {
                self.runtime
                    .goal
                    .clear(params.session_id)
                    .map_err(|error| {
                        self.runtime.log.warn(&format!(
                            "goal.clear_failed session={} error={error}",
                            params.session_id
                        ));
                        crate::handlers::opaque_internal()
                    })?;
            }
            encode(Ack {
                accepted: true,
                idempotent_replay: false,
            })
        })
    }
}
