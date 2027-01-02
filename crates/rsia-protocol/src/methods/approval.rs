//! Frozen approval notification payloads (spec 45 rules 10, 13-15).
//!
//! `approval.requested` and `approval.decided` are session-scoped
//! notifications. For a tool approval the wire makes `tool_id` and
//! `tool_call_id` optional, but spec 45 tightens both to required, which
//! [`ApprovalRequestedPayload::validate`] enforces.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::security::{ApprovalPrompt, ExecutionSurfaceId, PolicyEpoch, RequestDigest, SnapshotId};
use crate::{
    ApprovalDecision, ApprovalId, ApprovalKind, DomainError, ErrorCode, SessionId, TaskId,
    Timestamp, ToolCallId, TurnId,
};

/// Who answered an approval: a user over the wire, or the system on teardown.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalDecidedBy {
    User,
    System,
}

/// The operation category shown on an approval surface (spec 45.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalAction {
    ReadFile,
    WriteFile,
    RunCommand,
    CallTool,
    /// One sandbox network target release.
    Network,
    /// An action this client does not know; keeps the target renderable.
    #[serde(other)]
    Other,
}

impl ApprovalAction {
    /// The stable wire name of this action.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ReadFile => "read_file",
            Self::WriteFile => "write_file",
            Self::RunCommand => "run_command",
            Self::CallTool => "call_tool",
            Self::Network => "network",
            Self::Other => "other",
        }
    }
}

/// What operation an approval asks for, and on which target (spec 45.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDisplayView {
    pub action: ApprovalAction,
    pub target: String,
}

impl ApprovalDisplayView {
    /// The single human-readable line the approval surfaces render.
    pub fn line(&self) -> String {
        format!("{} {}", self.action.as_str(), self.target)
    }

    /// The fixed private-network warning for this display, when it is a
    /// network approval of an askable-private target (spec 45.6 §3.5).
    #[must_use]
    pub fn private_network_warning(&self) -> Option<String> {
        (self.action == ApprovalAction::Network)
            .then(|| private_network_warning(&self.target))
            .flatten()
    }
}

/// The fixed sentence every private-network target adds after the host.
pub const PRIVATE_NETWORK_WARNING: &str = "is a private-network address (this machine's loopback or the local LAN). \
     Approving allows this session to reach ALL TCP ports on that host through the proxy. \
     Deny if you did not expect this.";

/// The warning line for one network target, when that target is askable-private.
///
/// The askable set is one predicate shared with the proxy decision in
/// `rsia_core::sandbox::proxy`.
#[must_use]
pub fn private_network_warning(target: &str) -> Option<String> {
    is_askable_private_host(target).then(|| format!("{target} {PRIVATE_NETWORK_WARNING}"))
}

fn is_askable_private_host(host: &str) -> bool {
    match host.parse::<IpAddr>() {
        Ok(ip) => is_askable_private_ip(ip),
        Err(_) => host.eq_ignore_ascii_case("localhost"),
    }
}

/// Whether `ip` is an address the ask mode may put to an approver.
///
/// Loopback and the RFC1918 ranges are askable, including IPv4-mapped IPv6
/// forms. Metadata and link-local, CGNAT, ULA, and `0.0.0.0/8` are not.
#[must_use]
pub fn is_askable_private_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private(),
        IpAddr::V6(ip) => ip.to_ipv4_mapped().map_or_else(
            || ip.is_loopback(),
            |mapped| mapped.is_loopback() || mapped.is_private(),
        ),
    }
}

/// The payload of `approval.requested`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalRequestedPayload {
    pub approval_id: ApprovalId,
    pub kind: ApprovalKind,
    pub turn_id: TurnId,
    /// A human-readable, secret-free summary; never the raw arguments.
    pub summary: String,
    /// The absolute deadline; `now + approval_timeout_ms` capped by the turn.
    pub deadline: Timestamp,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_call_id: Option<ToolCallId>,
    /// The child session that asked, when it differs from the routed root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_session_id: Option<SessionId>,
    /// The delegation task of that child, derived from its session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_id: Option<TaskId>,
    /// The rules the approval UI may offer to persist.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suggestions: Vec<crate::methods::permissions::ApprovalSuggestionView>,
    /// Whether a persistent rule may let this call run without a prompt.
    ///
    /// The current producer always sets this; `None` is only produced by
    /// older producers and means the same as `false`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember: Option<bool>,
    /// Whether a session grant may let matching calls run without a prompt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub can_remember_session: Option<bool>,
    /// The operation type and target for the approval surface (spec 45.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<ApprovalDisplayView>,
    /// Which executor would run the approved call (spec 268 §6.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<ApprovalExecutionView>,
    /// The digest of the frozen request bundle this prompt asks about
    /// (spec 316.2 §3.2.2). Absent when no prompt projection ran.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<RequestDigest>,
    /// The policy snapshot the prompt was frozen against.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot_id: Option<SnapshotId>,
    /// The policy epoch of that snapshot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_epoch: Option<PolicyEpoch>,
    /// The execution surface that asks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<ExecutionSurfaceId>,
}

/// The executor an approval would unlock, without its configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalExecutionView {
    /// `host` or `process`.
    pub backend: String,
    /// `none`, or the isolation the process backend provides.
    pub isolation: String,
    /// The uid the call runs as, when the backend names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<u32>,
    /// The gid the call runs as, when the backend names one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gid: Option<u32>,
}

impl ApprovalRequestedPayload {
    /// Project the frozen prompt's identity onto this payload (spec 316.2
    /// §3.2.2).
    ///
    /// Only the four identity fields move: the bundle, the display data and
    /// the deadline stay where they already are, so a payload that never meets
    /// a prompt keeps exactly the bytes older clients read.
    pub fn apply_prompt(&mut self, prompt: &ApprovalPrompt) {
        self.request_digest = Some(prompt.request_digest.clone());
        self.snapshot_id = Some(prompt.snapshot_id);
        self.policy_epoch = Some(prompt.policy_epoch);
        self.surface = Some(prompt.surface.clone());
    }

    /// Re-check the spec-45 tightening: a tool approval carries both ids.
    pub fn validate(&self) -> Result<(), DomainError> {
        if self.kind == ApprovalKind::Tool
            && (self.tool_id.is_none() || self.tool_call_id.is_none())
        {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "a tool approval requires both tool_id and tool_call_id",
            ));
        }
        if self.kind == ApprovalKind::Network
            && (self.tool_id.is_some() || self.tool_call_id.is_some())
        {
            return Err(DomainError::new(
                ErrorCode::Validation_,
                "a network approval carries no tool ids",
            ));
        }
        Ok(())
    }
}

/// Why an approval reached a terminal state without a user answer
/// (spec 316.2 §3.2.4).
///
/// The daemon writes one of the fixed line names below, but the type accepts
/// any text: a newer daemon's reason must still render on an older client
/// instead of failing to decode the whole notification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ApprovalTerminalReason(std::borrow::Cow<'static, str>);

impl ApprovalTerminalReason {
    /// The user denied the prompt.
    pub const DENIED: Self = Self(std::borrow::Cow::Borrowed("denied"));
    /// The approval deadline passed with no answer.
    pub const TIMEOUT: Self = Self(std::borrow::Cow::Borrowed("timeout"));
    /// The turn, session or caller went away.
    pub const CANCELLED: Self = Self(std::borrow::Cow::Borrowed("cancelled"));
    /// No approver surface was reachable.
    pub const NO_APPROVER: Self = Self(std::borrow::Cow::Borrowed("no_approver"));
    /// The approval route failed before the prompt reached anyone.
    pub const ROUTE_FAILED: Self = Self(std::borrow::Cow::Borrowed("route_failed"));
    /// The pending queue was full.
    pub const TOO_MANY_PENDING: Self = Self(std::borrow::Cow::Borrowed("too_many_pending"));
    /// The emergency stop cancelled the prompt.
    pub const ESTOP: Self = Self(std::borrow::Cow::Borrowed("estop"));
    /// A concurrent answer or a stale policy epoch won.
    pub const CONFLICT: Self = Self(std::borrow::Cow::Borrowed("conflict"));

    /// A reason named by the caller.
    pub fn new(text: impl Into<String>) -> Self {
        Self(std::borrow::Cow::Owned(text.into()))
    }

    /// The wire text, which is also the audit word.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The payload of `approval.decided`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprovalDecidedPayload {
    pub approval_id: ApprovalId,
    pub decision: ApprovalDecision,
    pub decided_by: ApprovalDecidedBy,
    /// Set when the approval ended without a user answer (spec 316.2 §3.2.4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub terminal_reason: Option<ApprovalTerminalReason>,
}
