//! The emergency stop state and its persistence (spec 58).
//!
//! The stored document is the single `estop` row of
//! `runtime_security_state`. A missing row means "not engaged"; a row that
//! cannot be read or decoded is treated as an engaged global stop so a
//! corrupt state never lets work continue.
//!
//! Reads never take a lock: the row is the source of truth and every request
//! re-reads it. Writes take one process-wide mutex so the read-modify-write
//! (engage, upgrade, resume) is serialized against another write.

pub mod handlers;

use std::sync::{Arc, Mutex};

use rsia_core::StorageError;
use rsia_core::process::identity::{IdentityRegistry, ReapReport};
use rsia_core::turn::{AbortCause, AbortCell, Clock};
use rsia_protocol::{AgentId, EstopScope, SecurityStatusView, SessionId, Timestamp};
use rsia_storage::SqliteIndex;
use serde::{Deserialize, Serialize};

use crate::sync::lock;

/// The `runtime_security_state` key holding the emergency stop document.
pub const ESTOP_KEY: &str = "estop";

/// The reason reported when the stored document cannot be used.
pub const UNREADABLE_REASON: &str = "security state unreadable";

/// The persisted emergency stop document.
///
/// Every optional member is omitted rather than serialized as `null`, and a
/// document written by an older binary (which had no `engaged_by` or
/// `resume_requires_otp`) still decodes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EstopState {
    /// Whether the stop is engaged.
    pub engaged: bool,
    /// The scope, defaulting to global when the document omits it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<EstopScope>,
    /// Why the stop was engaged or resumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Who engaged or resumed it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engaged_by: Option<String>,
    /// When it was engaged or resumed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub engaged_at: Option<Timestamp>,
    /// Whether a resume needs an OTP. The verification path belongs to
    /// feature 92; v0.2 refuses a resume while this is set.
    #[serde(default)]
    pub resume_requires_otp: bool,
}

impl EstopState {
    /// The default document of a process that never stopped anything.
    #[must_use]
    pub fn disengaged() -> Self {
        Self {
            engaged: false,
            scope: None,
            reason: None,
            engaged_by: None,
            engaged_at: None,
            resume_requires_otp: false,
        }
    }

    /// The effective scope, defaulting to global.
    #[must_use]
    pub fn scope(&self) -> EstopScope {
        self.scope.clone().unwrap_or(EstopScope::Global)
    }

    /// The `security.status` projection of this document.
    ///
    /// The sub-views stay empty: the handler fills sandbox, MCP, and
    /// permissions from the live process.
    #[must_use]
    pub fn status_view(&self) -> SecurityStatusView {
        let engaged = self.engaged;
        SecurityStatusView {
            host_ssh: None,
            engaged,
            scope: self.scope(),
            since: engaged.then_some(self.engaged_at).flatten(),
            reason: engaged.then(|| self.reason.clone()).flatten(),
            execution: None,
            sandbox: None,
            mcp: None,
            permissions: None,
            policy: None,
            policy_epoch: None,
            evaluator_version: None,
            policy_integrity: None,
            surfaces: None,
            posture: None,
        }
    }
}

/// One read of the stored document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EstopSnapshot {
    /// The decoded state, or the fail-closed global state.
    pub state: EstopState,
    /// Why the stored row could not be used, when it could not.
    pub degraded: Option<String>,
}

/// The in-flight emergency stop service.
pub struct EstopService {
    index: Arc<SqliteIndex>,
    clock: Arc<dyn Clock>,
    writes: Mutex<()>,
    reaper: Option<Arc<dyn HostProcessReaper>>,
}

/// The host-process reaper an engaging stop runs.
pub trait HostProcessReaper: Send + Sync {
    /// Terminates every recorded host process it can verify.
    fn reap_recorded(&self) -> ReapReport;
}

impl HostProcessReaper for IdentityRegistry {
    fn reap_recorded(&self) -> ReapReport {
        IdentityRegistry::reap_recorded(self)
    }
}

/// Read the stored document, failing closed when it cannot be used.
#[must_use]
pub fn snapshot(index: &SqliteIndex) -> EstopSnapshot {
    match index.runtime_state(ESTOP_KEY) {
        Ok(None) => EstopSnapshot {
            state: EstopState::disengaged(),
            degraded: None,
        },
        Ok(Some(value)) => match serde_json::from_value::<EstopState>(value) {
            Ok(state) => EstopSnapshot {
                state,
                degraded: None,
            },
            Err(error) => unreadable(error),
        },
        Err(error) => unreadable(error),
    }
}

/// The fail-closed snapshot of a row that cannot be read or decoded.
fn unreadable(detail: impl std::fmt::Display) -> EstopSnapshot {
    EstopSnapshot {
        state: EstopState {
            engaged: true,
            scope: Some(EstopScope::Global),
            reason: Some(UNREADABLE_REASON.to_owned()),
            engaged_by: None,
            engaged_at: None,
            resume_requires_otp: false,
        },
        degraded: Some(detail.to_string()),
    }
}

/// Whether `state` stops work in the given session and agent.
///
/// A global stop matches everything. A scoped stop matches only its own
/// Session or Agent. `target` is `None` when the caller knows neither (the
/// pre-session gate), which therefore sees only a global stop; a caller that
/// knows one of the two knows both, so the pair is all-or-nothing.
#[must_use]
pub fn blocks(state: &EstopState, target: Option<(SessionId, AgentId)>) -> bool {
    if !state.engaged {
        return false;
    }
    match (state.scope(), target) {
        (EstopScope::Global, _) => true,
        (EstopScope::Session(session), Some((live, _))) => session == live,
        (EstopScope::Agent(agent), Some((_, live))) => agent == live,
        (EstopScope::Session(_) | EstopScope::Agent(_), None) => false,
    }
}

/// Raise [`AbortCause::Estop`] on `cell` when the stored stop covers `session`.
///
/// The accept path calls this right after registering the cell: a stop that
/// landed between the gate read and the registration is invisible to
/// `ActiveTurnRegistry::raise_scope`, which only sees registered turns.
pub(crate) fn abort_if_blocked(
    index: &SqliteIndex,
    session: SessionId,
    agent: &AgentId,
    cell: &AbortCell,
) {
    let snapshot = snapshot(index);
    if blocks(&snapshot.state, Some((session, agent.clone()))) {
        cell.raise(AbortCause::Estop);
    }
}

/// Persist `state` as the single `estop` row.
fn write(index: &SqliteIndex, state: &EstopState, at: Timestamp) -> Result<(), StorageError> {
    let value = serde_json::to_value(state).map_err(|error| StorageError::Database {
        detail: format!("estop document: {error}"),
    })?;
    index.set_runtime_state(ESTOP_KEY, &value, at.as_millis())
}

impl EstopService {
    /// A service over `index`, stamping writes with `clock`.
    #[must_use]
    pub fn new(index: Arc<SqliteIndex>, clock: Arc<dyn Clock>) -> Self {
        Self {
            index,
            clock,
            writes: Mutex::new(()),
            reaper: None,
        }
    }

    /// Attach the host-process reaper engage runs.
    #[must_use]
    pub fn with_reaper(mut self, reaper: Arc<dyn HostProcessReaper>) -> Self {
        self.reaper = Some(reaper);
        self
    }

    /// The current stored state.
    #[must_use]
    pub fn snapshot(&self) -> EstopSnapshot {
        snapshot(&self.index)
    }

    /// Engage or upgrade the stop.
    ///
    /// Already engaged with a non-global scope, only a global request writes:
    /// it upgrades the entry and keeps its OTP requirement. Every other
    /// repeat returns the current state unchanged.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the new document cannot be written; the
    /// previous document is then unchanged.
    pub fn engage(
        &self,
        scope: &EstopScope,
        reason: &str,
        actor: &str,
    ) -> Result<EngageOutcome, StorageError> {
        let mut outcome = self.engage_state(scope, reason, actor)?;
        if outcome.changed {
            outcome.reaped = self.reap();
        }
        Ok(outcome)
    }

    /// Persist the stop without the blocking host-process reap.
    ///
    /// The handler cancels covered work and then reaps off the async worker,
    /// so the emergency stop does not wait for the TERM and KILL grace.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the new document cannot be written.
    pub fn engage_state(
        &self,
        scope: &EstopScope,
        reason: &str,
        actor: &str,
    ) -> Result<EngageOutcome, StorageError> {
        let _guard = lock(&self.writes);
        let current = snapshot(&self.index);
        if current.state.engaged {
            let upgrade = matches!(scope, EstopScope::Global)
                && !matches!(current.state.scope(), EstopScope::Global);
            if !upgrade {
                return Ok(EngageOutcome {
                    state: current.state,
                    changed: false,
                    reaped: None,
                });
            }
        }
        let at = self.clock.now();
        let state = EstopState {
            engaged: true,
            scope: Some(scope.clone()),
            reason: Some(reason.to_owned()),
            engaged_by: Some(actor.to_owned()),
            engaged_at: Some(at),
            resume_requires_otp: current.state.resume_requires_otp,
        };
        write(&self.index, &state, at)?;
        Ok(EngageOutcome {
            state,
            changed: true,
            reaped: None,
        })
    }

    /// Terminate every recorded host process this daemon can still verify.
    #[must_use]
    pub fn reap(&self) -> Option<ReapReport> {
        self.reaper.as_ref().map(|reaper| reaper.reap_recorded())
    }

    /// Clear the current entry.
    ///
    /// A document that requires an OTP is refused because v0.2 has no
    /// verifier; feature 92 replaces this branch.
    ///
    /// # Errors
    ///
    /// Returns [`ResumeError::OtpRequired`] when the document requires an OTP,
    /// or [`ResumeError::Storage`] when the cleared document cannot be written.
    pub fn resume(&self, reason: &str, actor: &str) -> Result<ResumeOutcome, ResumeError> {
        let _guard = lock(&self.writes);
        let current = snapshot(&self.index);
        if !current.state.engaged {
            return Ok(ResumeOutcome {
                state: EstopState::disengaged(),
                changed: false,
            });
        }
        if current.state.resume_requires_otp {
            return Err(ResumeError::OtpRequired);
        }
        let at = self.clock.now();
        let state = EstopState {
            engaged: false,
            scope: None,
            reason: Some(reason.to_owned()),
            engaged_by: Some(actor.to_owned()),
            engaged_at: Some(at),
            resume_requires_otp: false,
        };
        write(&self.index, &state, at).map_err(ResumeError::Storage)?;
        Ok(ResumeOutcome {
            state,
            changed: true,
        })
    }
}

/// What one engage request did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngageOutcome {
    /// The state after the request.
    pub state: EstopState,
    /// Whether the document changed. A repeated local stop is `false`.
    pub changed: bool,
    /// What the host-process reap observed, when one ran.
    pub reaped: Option<ReapReport>,
}

/// What one resume request did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResumeOutcome {
    /// The state after the request.
    pub state: EstopState,
    /// Whether the document changed. A resume while disengaged is `false`.
    pub changed: bool,
}

/// Why a resume was refused.
#[derive(Debug)]
pub enum ResumeError {
    /// The document could not be written.
    Storage(StorageError),
    /// The document requires an OTP and v0.2 has no verifier.
    OtpRequired,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn service() -> (Arc<SqliteIndex>, EstopService) {
        let index = Arc::new(SqliteIndex::open_in_memory().unwrap());
        let service = EstopService::new(Arc::clone(&index), Arc::new(rsia_core::turn::SystemClock));
        (index, service)
    }

    #[test]
    fn a_legacy_estop_row_reads_every_new_field_as_empty() {
        let state: EstopState = serde_json::from_value(serde_json::json!({
            "engaged": true, "scope": "global", "reason": "operator",
            "engaged_at": 1793232000000_i64
        }))
        .unwrap();
        assert!(state.engaged);
        assert_eq!(state.engaged_by, None);
        assert!(!state.resume_requires_otp);
        assert_eq!(state.scope(), EstopScope::Global);
    }

    #[test]
    fn an_unreadable_row_fails_closed_to_a_global_stop() {
        let index = SqliteIndex::open_in_memory().unwrap();
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES ('estop', 'not json')",
                [],
            )
            .unwrap();
        });
        let snap = snapshot(&index);
        assert!(snap.state.engaged);
        assert_eq!(snap.state.scope(), EstopScope::Global);
        assert_eq!(snap.state.reason.as_deref(), Some(UNREADABLE_REASON));
        assert!(snap.degraded.is_some());
    }

    #[test]
    fn a_missing_row_is_not_engaged() {
        let index = SqliteIndex::open_in_memory().unwrap();
        let snap = snapshot(&index);
        assert!(!snap.state.engaged);
        assert!(snap.degraded.is_none());
    }

    #[test]
    fn scope_matching_covers_global_session_and_agent() {
        let session = SessionId::new();
        let other = SessionId::new();
        let agent = AgentId::parse("agent-a").unwrap();
        let other_agent = AgentId::parse("agent-b").unwrap();
        let mut state = EstopState::disengaged();
        state.engaged = true;
        state.scope = Some(EstopScope::Global);
        assert!(blocks(&state, Some((session, agent.clone()))));
        assert!(
            blocks(&state, None),
            "a global stop covers an unknown target"
        );
        state.scope = Some(EstopScope::Session(session));
        assert!(blocks(&state, Some((session, agent.clone()))));
        assert!(!blocks(&state, Some((other, agent.clone()))));
        assert!(!blocks(&state, None), "a scoped stop needs the target");
        state.scope = Some(EstopScope::Agent(agent.clone()));
        assert!(blocks(&state, Some((session, agent))));
        assert!(!blocks(&state, Some((session, other_agent))));
    }

    #[test]
    fn a_local_stop_is_idempotent_and_a_global_stop_upgrades_it() {
        let (_index, service) = service();
        let session = SessionId::new();
        let other = SessionId::new();
        let first = service
            .engage(&EstopScope::Session(session), "operator", "connection:1")
            .unwrap();
        assert!(first.changed);
        assert_eq!(first.state.scope(), EstopScope::Session(session));
        let engaged_at = first.state.engaged_at;

        let second = service
            .engage(&EstopScope::Session(other), "repeat", "connection:2")
            .unwrap();
        assert!(!second.changed);
        assert_eq!(second.state.scope(), EstopScope::Session(session));
        assert_eq!(second.state.engaged_at, engaged_at);

        let upgrade = service
            .engage(&EstopScope::Global, "upgrade", "connection:3")
            .unwrap();
        assert!(upgrade.changed);
        assert_eq!(upgrade.state.scope(), EstopScope::Global);
        assert_eq!(
            service.snapshot().state.engaged_by.as_deref(),
            Some("connection:3")
        );
    }

    #[test]
    fn resume_clears_the_entry_and_an_otp_row_refuses_it() {
        let (index, service) = service();
        service
            .engage(&EstopScope::Global, "operator", "connection:1")
            .unwrap();
        let resumed = service.resume("operator", "connection:1").unwrap();
        assert!(resumed.changed);
        assert!(!resumed.state.engaged);
        let repeated = service.resume("operator", "connection:1").unwrap();
        assert!(!repeated.changed);

        service
            .engage(&EstopScope::Global, "operator", "connection:1")
            .unwrap();
        index
            .set_runtime_state(
                ESTOP_KEY,
                &serde_json::json!({
                    "engaged": true,
                    "scope": "global",
                    "reason": "operator",
                    "engaged_at": 1,
                    "resume_requires_otp": true
                }),
                1,
            )
            .unwrap();
        assert!(matches!(
            service.resume("operator", "connection:1"),
            Err(ResumeError::OtpRequired)
        ));
        assert!(service.snapshot().state.engaged);
    }
}
