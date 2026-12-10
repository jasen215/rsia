//! The sandbox audit seam (spec 53 §4.4, §4.5).
//!
//! Three sandbox events are high-risk enough to leave a record: a self-test
//! violation, an unavailable sandbox explicitly allowed for a turn, and the
//! use of `extra_write_paths`. Every event carries what was requested, what was
//! selected, and the fixed reason identifiers, plus the turn and session ids
//! when the caller has them.

use rsia_protocol::{SessionId, TurnId};

use super::{BackendPreference, SandboxBackend};
use crate::config::SecurityProfile;

/// What kind of high-risk sandbox event happened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxAuditKind {
    /// A self-test proved that a candidate does not isolate what it claims.
    Violation,
    /// An unavailable sandbox was allowed for a `danger-full-access` turn.
    AllowUnavailable,
    /// `extra_write_paths` widened the writable set.
    ExtraWritePath,
    /// The policy permits network egress, recorded once per turn.
    NetworkEgressAllowed,
    /// The session proxy started.
    NetworkProxyStarted,
    /// The session proxy stopped.
    NetworkProxyStopped,
    /// The session proxy refused targets, recorded once per turn.
    NetworkProxyDenied,
}

impl SandboxAuditKind {
    /// The fixed `snake_case` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Violation => "violation",
            Self::AllowUnavailable => "allow_unavailable",
            Self::ExtraWritePath => "extra_write_path",
            Self::NetworkEgressAllowed => "network_egress_allowed",
            Self::NetworkProxyStarted => "network_proxy_started",
            Self::NetworkProxyStopped => "network_proxy_stopped",
            Self::NetworkProxyDenied => "network_proxy_denied",
        }
    }
}

/// One audit record. Never carries a secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxAuditEvent {
    /// What happened.
    pub kind: SandboxAuditKind,
    /// The backend the deployment asked for.
    pub requested: BackendPreference,
    /// The backend the probe selected, if any.
    pub selected: SandboxBackend,
    /// The fixed reason identifiers that led here.
    pub reasons: Vec<String>,
    /// The turn this event belongs to, when it is inside one.
    pub turn_id: Option<TurnId>,
    /// The session this event belongs to, when known.
    pub session_id: Option<SessionId>,
    /// The security profile the turn ran under, when known.
    pub profile: Option<SecurityProfile>,
}

/// Where sandbox audit events go.
pub trait SandboxAuditSink: Send + Sync {
    /// Record one event. Implementations must not block or panic.
    fn record(&self, event: SandboxAuditEvent);
}

/// A sink that discards every event.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAudit;

impl SandboxAuditSink for NoopAudit {
    fn record(&self, _event: SandboxAuditEvent) {}
}
