//! `security.estop` and `security.resume` (spec 58 §4).
//!
//! Both methods are thin: the [`EstopService`] owns the document and its
//! serialized read-modify-write, and this layer owns the parts a client sees —
//! the scope default, the actor, audit records, the `security.state_changed`
//! broadcast, and the cancellation of work the new state covers.

use std::collections::HashSet;
use std::sync::Arc;

use rsia_core::tools::policy::CancelCause;
use rsia_core::turn::{Clock as _, SystemClock};
use rsia_protocol::{
    Ack, ErrorCode, ErrorObject, EstopScope, EventId, LogSource, NotificationEnvelope,
    SecurityEstopParams, SecurityResumeParams, SessionId, Timestamp,
};
use rsia_storage::LogRecord;
use serde_json::Value;

use crate::handlers::{decode_params, encode, internal};
use crate::router::{ConnectionContext, DaemonShared, Handler, HandlerFuture, RequestMeta};

/// The category the engagement audit record carries.
pub const ENGAGED_CATEGORY: &str = "security.estop_engaged";

/// The category the resume audit record carries.
pub const RESUMED_CATEGORY: &str = "security.estop_resumed";

/// The owners whose resident sessions an estop terminates (spec 52.7 §3 rule
/// 5): `None` covers every owner for a global stop or an agent scope the index
/// cannot resolve (fail closed).
fn resident_owner_filter(
    index: &rsia_storage::SqliteIndex,
    scope: &EstopScope,
) -> Option<HashSet<SessionId>> {
    match scope {
        EstopScope::Global => None,
        EstopScope::Session(session) => Some(std::iter::once(*session).collect()),
        EstopScope::Agent(agent) => {
            let sessions = index.session_ids().ok()?;
            let mut owners = HashSet::new();
            for session in sessions {
                if let Ok(Some(binding)) = index.session_binding(session)
                    && binding.agent_id.as_ref() == Some(agent)
                {
                    owners.insert(session);
                }
            }
            Some(owners)
        }
    }
}

/// `security.estop`: persist the stop, then cancel what it covers.
pub struct SecurityEstopHandler {
    shared: Arc<DaemonShared>,
}

impl SecurityEstopHandler {
    /// A handler over the given process state.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }

    /// Cancel the approvals the stop covers.
    ///
    /// Grants are revoked wholesale even for a scoped stop, because this is
    /// the path that actually stops the daemon: a grant the user stopped must
    /// not come back when the scope is lifted (spec 142 §3.5). The turn gate
    /// narrows the revocation to the session it knows, since it cannot
    /// enumerate the others.
    fn cancel_covered(&self, scope: &EstopScope) {
        let Some(turn) = self.shared.turn.as_ref() else {
            return;
        };
        turn.permissions.clear_session_grants(None);
        let sessions = turn.active.raise_scope(scope);
        let broker = turn.approvals.broker();
        match scope {
            EstopScope::Global => broker.cancel_all(CancelCause::Estop),
            EstopScope::Session(session) => broker.cancel_session(*session, CancelCause::Estop),
            EstopScope::Agent(_) => {
                for session in sessions {
                    broker.cancel_session(session, CancelCause::Estop);
                }
            }
        }
    }
}

/// Broadcast `security.state_changed`.
///
/// Both methods emit the same payload, so the field list lives here once and
/// `scope` is always the serialized enum rather than a hand-written string.
fn announce(shared: &DaemonShared, engaged: bool, scope: &EstopScope, reason: &str) {
    let mut payload = serde_json::json!({
        "engaged": engaged,
        "reason": reason,
        "area": "estop",
    });
    payload["scope"] = serde_json::to_value(scope).unwrap_or(Value::Null);
    shared.connections.broadcast(
        NotificationEnvelope::daemon(
            "security.state_changed",
            crate::config::DAEMON_PROTOCOL_VERSION.to_string(),
            EventId::new(),
            SystemClock.now(),
            payload,
        )
        .to_notification(),
    );
}

impl Handler for SecurityEstopHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            let params: SecurityEstopParams = decode_params(params)?;
            let scope = params.scope.unwrap_or(EstopScope::Global);
            let actor = format!("connection:{}", conn.id);
            // The scope may name a session or agent that does not exist: the
            // document is written anyway, because a stop is not a lookup and a
            // later matching session must still see it.
            let estop = Arc::clone(&self.shared.estop);
            let engage_scope = scope.clone();
            let engage_reason = params.reason.clone();
            let engage_actor = actor.clone();
            let engage = tokio::task::spawn_blocking(move || {
                estop.engage_state(&engage_scope, &engage_reason, &engage_actor)
            });
            let outcome = engage
                .await
                .map_err(|error| internal(&self.shared.log, "security.estop join", error))?
                .map_err(|error| internal(&self.shared.log, "security.estop write", error))?;
            if outcome.changed {
                let at = outcome.state.engaged_at;
                audit(
                    &self.shared,
                    ENGAGED_CATEGORY,
                    "engaged_at",
                    &scope,
                    &params.reason,
                    &actor,
                    at,
                );
                announce(&self.shared, true, &scope, &params.reason);
                self.cancel_covered(&scope);
                // Resident process sessions end with the stop too (spec 52.7
                // §3 rule 5); run it off the response path like the host reap,
                // including the owner lookup.
                if let Some(turn) = self.shared.turn.as_ref() {
                    let sessions = Arc::clone(&turn.shell_sessions);
                    let log = Arc::clone(&self.shared.log);
                    let index = Arc::clone(&self.shared.index);
                    let scope = scope.clone();
                    tokio::spawn(async move {
                        let owners = resident_owner_filter(&index, &scope);
                        sessions
                            .shutdown_resident(
                                rsia_core::tools::shell::session::ResidentShutdown::Estop,
                                owners.as_ref(),
                                &log,
                            )
                            .await;
                        sessions.estop_records(owners.as_ref(), &log).await;
                    });
                }
                // The host reap waits for TERM and KILL grace per orphan. Do
                // it after the covered work is cancelled and without holding
                // the response.
                let estop = Arc::clone(&self.shared.estop);
                let log = Arc::clone(&self.shared.log);
                tokio::spawn(async move {
                    if let Ok(Some(report)) =
                        tokio::task::spawn_blocking(move || estop.reap()).await
                    {
                        if let Some(detail) = &report.error {
                            log.warn(&format!("host.reap_unverified detail={detail}"));
                        } else {
                            log.info(&format!(
                                "host.reap reaped={} skipped={} unverified={}",
                                report.reaped, report.skipped, report.unverified
                            ));
                        }
                    }
                });
            }
            encode(Ack {
                accepted: true,
                idempotent_replay: !outcome.changed,
            })
        })
    }
}

/// `security.resume`: clear the current entry and report whether it changed.
pub struct SecurityResumeHandler {
    shared: Arc<DaemonShared>,
}

impl SecurityResumeHandler {
    /// A handler over the given process state.
    pub fn new(shared: Arc<DaemonShared>) -> Self {
        Self { shared }
    }
}

impl Handler for SecurityResumeHandler {
    fn handle<'a>(
        &'a self,
        params: Value,
        _meta: &'a RequestMeta,
        conn: &'a ConnectionContext,
    ) -> HandlerFuture<'a> {
        Box::pin(async move {
            // `scope` and `otp` are accepted by the catalog and unused here:
            // the stored stop is one row, so a resume clears it whole, and the
            // OTP verifier belongs to feature 92. A document that requires an
            // OTP is refused by the service rather than silently resumed.
            let params: SecurityResumeParams = decode_params(params)?;
            let actor = format!("connection:{}", conn.id);
            let outcome = match self.shared.estop.resume(&params.reason, &actor) {
                Ok(outcome) => outcome,
                Err(crate::estop::ResumeError::OtpRequired) => {
                    return Err(ErrorObject::from_code(
                        ErrorCode::NotImplemented,
                        "otp verification is not implemented",
                    ));
                }
                Err(crate::estop::ResumeError::Storage(error)) => {
                    return Err(internal(&self.shared.log, "security.resume write", error));
                }
            };
            if outcome.changed {
                let at = outcome.state.engaged_at;
                audit(
                    &self.shared,
                    RESUMED_CATEGORY,
                    "resumed_at",
                    &EstopScope::Global,
                    &params.reason,
                    &actor,
                    at,
                );
                announce(&self.shared, false, &EstopScope::Global, &params.reason);
            }
            encode(Ack {
                accepted: true,
                idempotent_replay: !outcome.changed,
            })
        })
    }
}

/// Write the audit record for one stop or resume.
///
/// The detail is a structured record rather than a text line so an operator
/// can query by category and read the fields back; the reason is operator
/// text and is not scrubbed, because it never carries a credential.
fn audit(
    shared: &DaemonShared,
    category: &str,
    stamp_field: &'static str,
    scope: &EstopScope,
    reason: &str,
    actor: &str,
    at: Option<Timestamp>,
) {
    let scope_text = match scope {
        EstopScope::Global => "global".to_owned(),
        EstopScope::Session(session) => format!("session:{session}"),
        EstopScope::Agent(agent) => format!("agent:{agent}"),
    };
    shared.log.line(&format!(
        "{category} scope={scope_text} reason={reason} actor={actor}"
    ));
    let mut record = LogRecord::new(
        crate::log::LogLevel::Info,
        LogSource::Kernel,
        category,
        format!("{category} scope={scope_text}"),
    )
    .field("scope", serde_json::to_value(scope).unwrap_or(Value::Null))
    .field("reason", reason.to_owned())
    .field("actor", actor.to_owned());
    if let Some(at) = at {
        record = record.field(stamp_field, at.as_millis());
    }
    shared.log.record(record);
}
