//! Approval routing, pending-table, and response-ownership types (spec 45 §3,
//! rule 13).

use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use rsia_extension::ToolId;
use rsia_protocol::{
    AgentId, ApprovalDecidedPayload, ApprovalDecision, ApprovalDisplayView, ApprovalGrantScope,
    ApprovalId, ApprovalKind, ApprovalRequestedPayload, BotId, ChannelId, PeerId, SessionId,
    TargetKind, ThreadId, Timestamp, ToolCallId, TurnId,
};

use super::super::cache::ApprovalKey;
use super::super::types::{ApprovalDenyReason, ApprovalRequestMeta, ApprovalRoute};
use crate::permissions::{OneShotRoot, SessionMemoryKey};

/// One delivery target an approval notification is routed to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalTarget {
    /// A client connection that holds the approval capability.
    Client { connection_id: u64 },
    /// The channel conversation that originated the turn.
    Channel {
        channel_id: ChannelId,
        bot_id: BotId,
        target_kind: TargetKind,
        target_id: PeerId,
        thread_id: Option<ThreadId>,
    },
}

/// The journal anchor an approval notification is attached to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalNotice {
    pub session_id: SessionId,
    pub seq: u64,
    pub created_at: Timestamp,
}

/// Why routing an approval notification failed (spec 45 rule 14).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteError {
    NoApprover,
    SendFailed,
}

/// The seam that delivers `approval.requested` / `approval.decided`.
pub trait ApprovalSender: Send + Sync {
    /// Sends an `approval.requested` payload along `route`, anchored at
    /// `notice`.
    ///
    /// # Errors
    ///
    /// Returns [`RouteError::NoApprover`] when the route has no reachable
    /// approver and [`RouteError::SendFailed`] when delivery fails.
    fn send_requested(
        &self,
        notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError>;

    /// Sends an `approval.decided` payload along `route`, anchored at
    /// `notice`.
    fn send_decided(
        &self,
        notice: ApprovalNotice,
        route: &ApprovalRoute,
        payload: &ApprovalDecidedPayload,
    );
}

/// The frozen audit facts one pending approval keeps for its history (spec
/// 45.8 §3.2/§3.3).
///
/// Every field is secret-free: the key is a digest, `host` is a hostname, and
/// `targets` are model-declared escalation roots.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalHistoryFacts {
    /// The session that asked for this approval.
    pub session_id: SessionId,
    /// The normalized exact-argument key, when one was computed.
    pub key: Option<ApprovalKey>,
    /// The hook verdict's finding ids.
    pub rule_ids: Vec<String>,
    /// The network host this approval asks about (spec 45.5).
    pub host: Option<String>,
    /// The authority port of the network target; `Some` exactly when `host`
    /// is (spec 309.3 §3.1).
    pub port: Option<u16>,
    /// The model-declared escalation roots (spec 45.7).
    pub targets: Vec<String>,
}

impl ApprovalHistoryFacts {
    /// No key, rules, host, or targets.
    #[must_use]
    pub fn new(session_id: SessionId) -> Self {
        Self {
            session_id,
            key: None,
            rule_ids: Vec::new(),
            host: None,
            port: None,
            targets: Vec::new(),
        }
    }

    /// One network target's host and port, and nothing else (spec 309.3
    /// §3.1): the only constructor a network approval uses, so the audit line,
    /// the terminal event, and the channel answer all carry the same
    /// `(host, port)`.
    #[must_use]
    pub fn network(session_id: SessionId, host: &str, port: u16) -> Self {
        Self {
            host: Some(host.to_owned()),
            port: Some(port),
            ..Self::new(session_id)
        }
    }
}

/// The frozen prompt and policy facts one approval carries (spec 316.2
/// §3.2.2).
///
/// The gate attaches it when the policy pipeline is active; `None` means no
/// prompt was frozen, and the answer then follows the legacy path without a
/// permit or a digest-bound grant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalFreeze {
    /// The human-facing projection of the pending approval.
    pub prompt: rsia_protocol::security::ApprovalPrompt,
    /// The digest of the policy that asked.
    pub policy_digest: rsia_protocol::security::PolicyDigest,
    /// Whether every rule that produced this ask is grantable.
    pub grantable: bool,
}

/// The frozen inputs for one pending approval (spec 45 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    /// The id the caller minted; the broker publishes exactly this id.
    pub approval_id: ApprovalId,
    /// The secret-free facts the audit line and session event carry.
    pub history: ApprovalHistoryFacts,
    pub session_id: SessionId,
    /// The delegation root whose approvers answer this request.
    pub root_session: SessionId,
    pub agent_id: AgentId,
    pub turn_id: TurnId,
    /// What kind of approval this is (spec 45.5 §3.1).
    pub kind: ApprovalKind,
    /// The tool that asked; `None` for a network approval.
    pub tool_id: Option<ToolId>,
    /// The tool call that asked; `None` for a network approval.
    pub tool_call_id: Option<ToolCallId>,
    pub summary: String,
    pub approval_timeout_ms: u64,
    pub turn_deadline: Option<Timestamp>,
    pub notice: ApprovalNotice,
    /// Where the notification goes (spec 45 §3). The gate fills it from the
    /// frozen policy; the broker stores it and hands it to the sender.
    pub route: ApprovalRoute,
    /// The rule suggestions and rememberability the hook published (spec
    /// 45.2 §3.6). The gate fills it; the broker copies it onto the wire.
    pub meta: ApprovalRequestMeta,
    /// What the approval surfaces render, derived from the frozen facts
    /// (spec 45.4 §3). Present only when the call actually prompts.
    pub display: Option<ApprovalDisplayView>,
    /// The turn's frozen cwd, so a session grant is scoped to where it was
    /// made (spec 142 §3.5).
    pub cwd: PathBuf,
    /// The shell-side git session-memory key the approver's `s` records
    /// instead of a matcher (spec 314.1 §3.2). `None` for every other
    /// approval.
    pub session_key: Option<SessionMemoryKey>,
    /// The executor this decision unlocks (spec 268 §6.1-§6.2).
    pub execution: Option<rsia_protocol::ApprovalExecutionView>,
    /// The frozen prompt the gate attached, when the policy pipeline asked
    /// (spec 316.2 §3.2.2). `None` keeps the legacy payload bytes.
    pub approval: Option<ApprovalFreeze>,
}

/// The answer an approver (or the system) finally reaches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ApprovalOutcome {
    /// The call may run, with the grant the approver attached.
    Allowed {
        grant: ApprovalGrant,
    },
    Denied(ApprovalDenyReason),
    Estop,
    Conflict,
}

/// One resolved approval: the frozen outcome plus the sanitized reason a
/// human attached to a deny (spec 304 §3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalResolution {
    outcome: ApprovalOutcome,
    user_reason: Option<String>,
}

impl ApprovalResolution {
    /// A resolution with no human reason.
    #[must_use]
    pub fn plain(outcome: ApprovalOutcome) -> Self {
        Self {
            outcome,
            user_reason: None,
        }
    }

    /// The frozen outcome.
    #[must_use]
    pub fn outcome(&self) -> &ApprovalOutcome {
        &self.outcome
    }

    /// The sanitized reason a human attached to a deny, when any.
    #[must_use]
    pub fn user_reason(&self) -> Option<&str> {
        self.user_reason.as_deref()
    }

    /// Splits the resolution into the frozen outcome and the sanitized reason.
    #[must_use]
    pub fn into_parts(self) -> (ApprovalOutcome, Option<String>) {
        (self.outcome, self.user_reason)
    }

    /// A user denial with the already-sanitized reason; only the broker builds
    /// one (spec 304 §3.1).
    #[must_use]
    pub(crate) fn denied(user_reason: Option<String>) -> Self {
        Self {
            outcome: ApprovalOutcome::Denied(ApprovalDenyReason::Denied),
            user_reason,
        }
    }
}

/// What an `Allow` answer grants beyond this one call (spec 45.2 §3.5).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApprovalGrant {
    /// The approver asked to persist the offered rule.
    pub remember: bool,
    /// The approver asked to release matching work for the rest of the
    /// session (spec 45.5 §3.3). Only a network approval sets it.
    pub session: bool,
    /// The roots `o` mounted for exactly this invocation.
    pub one_shot: Vec<OneShotRoot>,
    /// The scope this answer was given at (spec 305 §2.1 item 5). An internal
    /// fact only: `permission.request` reports it as the tool result status.
    pub scope: ApprovalGrantScope,
}

/// The identity of the connection answering an approval.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Responder {
    pub session_id: SessionId,
    pub agent_id: AgentId,
}

/// Why an `approval.respond` was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RespondError {
    NotFound,
}

/// The successful result of an `approval.respond`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Responded {
    pub decision: ApprovalDecision,
    pub remember: bool,
}

/// Why a `register` call was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegisterError {
    Conflict,
}

/// Why a batch of pending approvals is being cancelled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelCause {
    Cancelled,
    Estop,
}

/// The handle a caller uses to answer a registered approval.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingRegistration {
    pub approval_id: ApprovalId,
}

/// A resolve-once cell holding an approval's final outcome, with a waker list
/// so the async wait can park on it.
pub(crate) struct DecisionCell {
    state: Mutex<DecisionState>,
}

struct DecisionState {
    resolution: Option<ApprovalResolution>,
    next_slot: u64,
    wakers: Vec<(u64, Waker)>,
}

impl DecisionCell {
    /// An unresolved cell.
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(DecisionState {
                resolution: None,
                next_slot: 0,
                wakers: Vec::new(),
            }),
        }
    }

    /// Resolves the cell once and wakes every registered waiter. A second call
    /// is a no-op, preserving the first resolution.
    pub(crate) fn resolve(&self, resolution: ApprovalResolution) {
        let wakers = {
            let mut state = self.state.lock().expect("decision cell poisoned");
            if state.resolution.is_some() {
                return;
            }
            state.resolution = Some(resolution);
            std::mem::take(&mut state.wakers)
        };
        for (_, waker) in wakers {
            waker.wake();
        }
    }

    /// A future resolving once the cell holds an outcome.
    pub(crate) fn wait(self: &Arc<Self>) -> DecisionWait {
        DecisionWait {
            cell: Arc::clone(self),
            slot: None,
        }
    }
}

/// The future returned by [`DecisionCell::wait`], owning a waker registration
/// slot so a dropped waiter leaves no stale waker behind.
pub(crate) struct DecisionWait {
    cell: Arc<DecisionCell>,
    slot: Option<u64>,
}

impl Future for DecisionWait {
    type Output = ApprovalResolution;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ApprovalResolution> {
        let this = self.get_mut();
        let mut state = this.cell.state.lock().expect("decision cell poisoned");
        if let Some(resolution) = state.resolution.clone() {
            return Poll::Ready(resolution);
        }
        let slot = match this.slot {
            Some(slot) => slot,
            None => {
                let slot = state.next_slot;
                state.next_slot += 1;
                this.slot = Some(slot);
                slot
            }
        };
        if let Some(entry) = state.wakers.iter_mut().find(|(id, _)| *id == slot) {
            entry.1 = cx.waker().clone();
        } else {
            state.wakers.push((slot, cx.waker().clone()));
        }
        Poll::Pending
    }
}

impl Drop for DecisionWait {
    fn drop(&mut self) {
        if let Some(slot) = self.slot {
            let mut state = self.cell.state.lock().expect("decision cell poisoned");
            state.wakers.retain(|(id, _)| *id != slot);
        }
    }
}
