//! The approval broker: pending ownership, response semantics, and teardown
//! (spec 45 §3, rules 13-15).

use std::collections::BTreeMap;
use std::future::{Future, ready};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use rsia_extension::{CancelFuture, SeamFuture, ToolId};
use rsia_protocol::{
    ApprovalDecidedBy, ApprovalDecidedPayload, ApprovalDecision, ApprovalDisplayView,
    ApprovalGrantScope, ApprovalId, ApprovalKind, ApprovalRequestedPayload, ApprovalSuggestionView,
    ApprovalTerminalReason, PathAccess as WirePathAccess, PermissionMatcherView,
    PermissionScope as WirePermissionScope, SessionId, TaskId, Timestamp, TurnId, UlidId,
};

use crate::permissions::{PathAccess, PermissionMatcher, PermissionScope, SessionMemoryKey};
use crate::turn::{AbortCause, AbortCell};

use super::super::cache::ApprovalKey;
use super::super::clock::{PolicyClock, deadline_for};
use super::super::display::sanitize;
use super::super::types::{
    ApprovalDenyReason, ApprovalRequestMeta, ApprovalRoute, ApprovalSuggestion,
    MAX_PENDING_APPROVALS_PER_SESSION,
};
use super::router::ApprovalRouter;
use super::types::{
    ApprovalFreeze, ApprovalGrant, ApprovalHistoryFacts, ApprovalOutcome, ApprovalRequest,
    ApprovalResolution, ApprovalSender, CancelCause, DecisionCell, DecisionWait,
    PendingRegistration, RegisterError, RespondError, Responded, Responder, RouteError,
};

/// One pending approval, owned by the session and agent that asked for it.
struct Pending {
    request: ApprovalRequest,
    cell: Arc<DecisionCell>,
    /// When the waiting turn ended before the approver answered. The entry
    /// stays for one handoff window so the answer is not lost.
    abandoned_at: Option<Instant>,
}

/// One pending approval an answer has claimed (spec 316.2 §3.2.3).
///
/// A claim is a move: the entry has left the pending table, no decision is
/// resolved and no event is sent until [`ApprovalBroker::finish`] is called
/// with the claim.
pub struct Claimed {
    request: ApprovalRequest,
    cell: Arc<DecisionCell>,
    abandoned_at: Option<Instant>,
}

impl std::fmt::Debug for Claimed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Claimed")
            .field("approval_id", &self.request.approval_id)
            .field("abandoned", &self.abandoned_at.is_some())
            .finish_non_exhaustive()
    }
}

impl Claimed {
    /// The id the answer names.
    #[must_use]
    pub fn approval_id(&self) -> ApprovalId {
        self.request.approval_id
    }

    /// The rule suggestions and rememberability frozen at registration.
    #[must_use]
    pub fn meta(&self) -> &ApprovalRequestMeta {
        &self.request.meta
    }

    /// The secret-free audit facts frozen at registration.
    #[must_use]
    pub fn history(&self) -> &ApprovalHistoryFacts {
        &self.request.history
    }

    /// What kind of approval this is.
    #[must_use]
    pub fn kind(&self) -> rsia_protocol::ApprovalKind {
        self.request.kind
    }

    /// The turn's frozen cwd.
    #[must_use]
    pub fn cwd(&self) -> &std::path::Path {
        &self.request.cwd
    }

    /// The shell-side git session-memory key, when the approval carries one.
    #[must_use]
    pub fn session_key(&self) -> Option<&SessionMemoryKey> {
        self.request.session_key.as_ref()
    }

    /// The frozen prompt, when the policy pipeline attached one.
    #[must_use]
    pub fn approval(&self) -> Option<&ApprovalFreeze> {
        self.request.approval.as_ref()
    }

    /// Whether the waiting turn already ended before this answer arrived.
    #[must_use]
    pub fn abandoned(&self) -> bool {
        self.abandoned_at.is_some()
    }

    /// The session that asked.
    #[must_use]
    pub fn session_id(&self) -> SessionId {
        self.request.session_id
    }

    /// The agent that asked, which names the subject a grant is written for.
    #[must_use]
    pub fn agent_id(&self) -> rsia_protocol::AgentId {
        self.request.agent_id.clone()
    }

    /// The absolute deadline the approval was published with, computed the
    /// same way the wait computed it (spec 45 §3).
    #[must_use]
    pub fn deadline(&self, now: rsia_protocol::Timestamp) -> rsia_protocol::Timestamp {
        deadline_for(
            now,
            self.request.approval_timeout_ms,
            self.request.turn_deadline,
        )
    }
}

/// Why a claim was refused (spec 316.2 §3.2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimError {
    /// No pending entry carries this id: it was answered, or never existed.
    NotFound,
    /// The entry is still pending but belongs to another session or agent.
    NotOwned,
}

/// How long an answer to an ended turn stays available to the next turn.
const FOLLOWUP_TTL: Duration = Duration::from_secs(30);

/// One decision that arrived after its turn ended.
struct Followup {
    resolution: ApprovalResolution,
    expires_at: Instant,
}

/// The read-only view of one pending approval a UI renders (spec 60.0 §4.3).
///
/// It names what the user must decide and never exposes the decision cell or
/// the frozen route.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingApprovalView {
    /// The id `approval.respond` takes.
    pub approval_id: ApprovalId,
    /// The tool that asked; `None` for a network approval.
    pub tool_id: Option<ToolId>,
    /// The human-readable request summary.
    pub summary: String,
    /// The rules the approval UI may offer to persist.
    pub suggestions: Vec<ApprovalSuggestion>,
    /// Whether a persistent rule may let this approval run without a prompt.
    pub can_remember: bool,
    /// Whether a session grant may let matching calls run without a prompt.
    pub can_remember_session: bool,
    /// What the approval surface renders, derived before the prompt.
    pub display: Option<ApprovalDisplayView>,
}

/// The broker that owns every in-flight approval and routes its answers.
pub struct ApprovalBroker {
    router: Arc<ApprovalRouter>,
    sender: Arc<dyn ApprovalSender>,
    pending: Mutex<BTreeMap<ApprovalId, Pending>>,
    followups: Mutex<BTreeMap<(SessionId, String), Followup>>,
}

impl ApprovalBroker {
    /// A broker routing through `router` and delivering via `sender`.
    #[must_use]
    pub fn new(router: Arc<ApprovalRouter>, sender: Arc<dyn ApprovalSender>) -> Self {
        Self {
            router,
            sender,
            pending: Mutex::new(BTreeMap::new()),
            followups: Mutex::new(BTreeMap::new()),
        }
    }

    /// The router this broker routes through.
    #[must_use]
    pub fn router(&self) -> &ApprovalRouter {
        self.router.as_ref()
    }

    /// Registers a pending approval, storing the frozen route the request
    /// carries.
    ///
    /// # Errors
    ///
    /// Returns [`RegisterError::Conflict`] when the session already holds
    /// [`MAX_PENDING_APPROVALS_PER_SESSION`] pending approvals (spec 45 rule 13).
    pub fn register(&self, request: ApprovalRequest) -> Result<PendingRegistration, RegisterError> {
        self.register_entry(request)
            .map(|(approval_id, _)| PendingRegistration { approval_id })
    }

    /// Registers a pending approval, returning its id and decision cell for the
    /// async wait.
    fn register_entry(
        &self,
        request: ApprovalRequest,
    ) -> Result<(ApprovalId, Arc<DecisionCell>), RegisterError> {
        let approval_id = request.approval_id;
        let cell = Arc::new(DecisionCell::new());
        let mut pending = self.pending.lock().expect("approval broker poisoned");
        pending.retain(|_, entry| match entry.abandoned_at {
            None => true,
            Some(at) => at.elapsed() < FOLLOWUP_TTL,
        });
        let held = pending
            .values()
            .filter(|entry| {
                entry.request.session_id == request.session_id && entry.abandoned_at.is_none()
            })
            .count();
        if held >= MAX_PENDING_APPROVALS_PER_SESSION {
            return Err(RegisterError::Conflict);
        }
        pending.insert(
            approval_id,
            Pending {
                request,
                cell: cell.clone(),
                abandoned_at: None,
            },
        );
        Ok((approval_id, cell))
    }

    /// Records the first answer to `approval_id`.
    ///
    /// # Errors
    ///
    /// Returns [`RespondError::NotFound`] when the id is unknown or the
    /// responder is neither the requesting session nor its delegation root, or
    /// does not match the agent that asked (spec 45 rule 13).
    pub fn respond(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        remember: bool,
    ) -> Result<Responded, RespondError> {
        self.respond_grant(
            responder,
            approval_id,
            decision,
            ApprovalGrant {
                remember,
                session: false,
                one_shot: Vec::new(),
                scope: ApprovalGrantScope::Once,
            },
        )
    }

    /// Records the first answer with the full grant the approver attached.
    ///
    /// A one-shot grant survives only the call that is waiting on this answer.
    ///
    /// # Errors
    ///
    /// Returns [`RespondError::NotFound`] under the same ownership rules as
    /// [`ApprovalBroker::respond`].
    pub fn respond_grant(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
    ) -> Result<Responded, RespondError> {
        self.respond_grant_with(
            responder,
            approval_id,
            decision,
            grant,
            ApprovalDenyReason::Denied,
            None,
        )
    }

    /// Records the first answer with an explicit denial reason.
    ///
    /// Used when an `allow` cannot proceed because the required mount is
    /// missing; the call then fails closed as `ApprovalDenied{route_failed}`.
    ///
    /// # Errors
    ///
    /// Returns [`RespondError::NotFound`] under the same ownership rules as
    /// [`ApprovalBroker::respond`].
    pub fn respond_denied(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
        reason: ApprovalDenyReason,
    ) -> Result<Responded, RespondError> {
        self.respond_grant_with(
            responder,
            approval_id,
            ApprovalDecision::Deny,
            ApprovalGrant::default(),
            reason,
            None,
        )
    }

    /// Records the first answer as a user denial with an optional free-text
    /// reason, sanitized here so every caller is safe (spec 304 §3).
    ///
    /// # Errors
    ///
    /// Returns [`RespondError::NotFound`] under the same ownership rules as
    /// [`ApprovalBroker::respond`].
    pub fn respond_deny_with_reason(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
        user_reason: Option<String>,
    ) -> Result<Responded, RespondError> {
        let user_reason = user_reason.as_deref().and_then(sanitize);
        self.respond_grant_with(
            responder,
            approval_id,
            ApprovalDecision::Deny,
            ApprovalGrant::default(),
            ApprovalDenyReason::Denied,
            user_reason,
        )
    }

    fn respond_grant_with(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
        deny_reason: ApprovalDenyReason,
        user_reason: Option<String>,
    ) -> Result<Responded, RespondError> {
        let claimed = self
            .claim(responder, approval_id)
            .map_err(|_| RespondError::NotFound)?;
        Ok(self.finish(claimed, decision, grant, deny_reason, user_reason))
    }

    /// Claims one pending approval for `responder` (spec 316.2 §3.2.3).
    ///
    /// The ownership check and the removal happen under one lock. Nothing is
    /// resolved and no event is sent: the caller settles the entry with
    /// [`ApprovalBroker::finish`] once its grant is committed, so a failed
    /// commit never leaves a half-answered approval in the pending table.
    ///
    /// # Errors
    ///
    /// Returns [`ClaimError::NotFound`] when no pending entry carries the id,
    /// and [`ClaimError::NotOwned`] when the entry belongs to another session
    /// or agent (spec 45 rule 13).
    pub fn claim(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
    ) -> Result<Claimed, ClaimError> {
        let mut pending = self.pending.lock().expect("approval broker poisoned");
        let Some(entry) = pending.get(&approval_id) else {
            return Err(ClaimError::NotFound);
        };
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        if !owned {
            return Err(ClaimError::NotOwned);
        }
        let Some(entry) = pending.remove(&approval_id) else {
            return Err(ClaimError::NotFound);
        };
        Ok(Claimed {
            request: entry.request,
            cell: entry.cell,
            abandoned_at: entry.abandoned_at,
        })
    }

    /// Settles a claimed approval: resolves its wait (or records the followup
    /// when the turn already ended) and sends exactly one `approval.decided`
    /// (spec 316.2 §3.2.3).
    ///
    /// The free-text denial reason is sanitized here, so every caller is safe
    /// (spec 304 §3).
    pub fn finish(
        &self,
        claimed: Claimed,
        decision: ApprovalDecision,
        grant: ApprovalGrant,
        deny_reason: ApprovalDenyReason,
        user_reason: Option<String>,
    ) -> Responded {
        let approval_id = claimed.request.approval_id;
        let remember = grant.remember;
        let user_reason = user_reason.as_deref().and_then(sanitize);
        let resolution = match decision {
            ApprovalDecision::Allow => {
                ApprovalResolution::plain(ApprovalOutcome::Allowed { grant })
            }
            ApprovalDecision::Deny if deny_reason == ApprovalDenyReason::Denied => {
                ApprovalResolution::denied(user_reason)
            }
            ApprovalDecision::Deny => {
                ApprovalResolution::plain(ApprovalOutcome::Denied(deny_reason))
            }
        };
        let terminal_reason = terminal_reason_of(&resolution);
        if claimed.abandoned_at.is_some() {
            self.record_followup(&claimed.request, resolution);
        } else {
            claimed.cell.resolve(resolution);
        }

        let payload = ApprovalDecidedPayload {
            approval_id,
            decision,
            decided_by: ApprovalDecidedBy::User,
            terminal_reason,
        };
        self.sender
            .send_decided(claimed.request.notice, &claimed.request.route, &payload);
        Responded { decision, remember }
    }

    /// Stores one decision for the next turn, when the key permits it.
    fn record_followup(&self, request: &ApprovalRequest, resolution: ApprovalResolution) {
        let Some(key) = request.history.key else {
            return;
        };
        let mut followups = self.followups.lock().expect("approval followups poisoned");
        followups.retain(|_, entry| entry.expires_at > Instant::now());
        followups.insert(
            (request.session_id, key.hex()),
            Followup {
                resolution,
                expires_at: Instant::now() + FOLLOWUP_TTL,
            },
        );
    }

    /// Takes the decision an ended turn left for `(session, key)`, once.
    #[must_use]
    pub fn take_followup(
        &self,
        session: SessionId,
        key: ApprovalKey,
    ) -> Option<ApprovalResolution> {
        let mut followups = self.followups.lock().expect("approval followups poisoned");
        followups.retain(|_, entry| entry.expires_at > Instant::now());
        followups
            .remove(&(session, key.hex()))
            .map(|entry| entry.resolution)
    }

    /// Marks a pending entry as abandoned by its turn without deciding it.
    fn abandon_wait(&self, approval_id: ApprovalId) {
        let mut pending = self.pending.lock().expect("approval broker poisoned");
        if let Some(entry) = pending.get_mut(&approval_id) {
            entry.abandoned_at = Some(Instant::now());
        }
    }

    /// Marks every pending approval of `turn_id` as ended without a decision.
    ///
    /// An answer that arrives within the handoff window is kept for the next
    /// matching call instead of being dropped (spec 268 §6.3).
    pub fn end_turn(&self, turn_id: TurnId) {
        let mut pending = self.pending.lock().expect("approval broker poisoned");
        for entry in pending.values_mut() {
            if entry.request.turn_id == turn_id {
                entry.abandoned_at = Some(Instant::now());
            }
        }
    }

    /// The frozen metadata for one pending approval, when `responder` owns it.
    ///
    /// The response handler uses it to validate `scope` and to build the rule
    /// and one-shot grant before it commits the answer.
    #[must_use]
    pub fn pending_meta(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
    ) -> Option<ApprovalRequestMeta> {
        let pending = self.pending.lock().expect("approval broker poisoned");
        let entry = pending.get(&approval_id)?;
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        owned.then(|| entry.request.meta.clone())
    }

    /// The frozen audit facts for one pending approval, when `responder` owns it.
    #[must_use]
    pub fn pending_history(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
    ) -> Option<ApprovalHistoryFacts> {
        let pending = self.pending.lock().expect("approval broker poisoned");
        let entry = pending.get(&approval_id)?;
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        owned.then(|| {
            let mut history = entry.request.history.clone();
            history.session_id = entry.request.session_id;
            history
        })
    }

    /// The kind of one pending approval, when `responder` owns it.
    #[must_use]
    pub fn pending_kind(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
    ) -> Option<ApprovalKind> {
        let pending = self.pending.lock().expect("approval broker poisoned");
        let entry = pending.get(&approval_id)?;
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        owned.then_some(entry.request.kind)
    }

    /// The frozen cwd of one pending approval, when `responder` owns it.
    ///
    /// The response handler uses it to scope a session grant to the place the
    /// approval was asked.
    #[must_use]
    pub fn pending_cwd(&self, responder: Responder, approval_id: ApprovalId) -> Option<PathBuf> {
        let pending = self.pending.lock().expect("approval broker poisoned");
        let entry = pending.get(&approval_id)?;
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        owned.then(|| entry.request.cwd.clone())
    }

    /// The session-memory key of one pending approval, when `responder` owns
    /// it (spec 314.1 §3.2).
    ///
    /// The response handler records the narrow decision the approver chose
    /// instead of a matcher-based grant.
    #[must_use]
    pub fn pending_session_key(
        &self,
        responder: Responder,
        approval_id: ApprovalId,
    ) -> Option<SessionMemoryKey> {
        let pending = self.pending.lock().expect("approval broker poisoned");
        let entry = pending.get(&approval_id)?;
        let owned = (entry.request.session_id == responder.session_id
            || entry.request.root_session == responder.session_id)
            && entry.request.agent_id == responder.agent_id;
        owned.then(|| entry.request.session_key.clone()).flatten()
    }

    /// Registers, routes, and waits for one approval (spec 45 §3, rules 11-15).
    ///
    /// The returned future resolves with the final [`ApprovalOutcome`]: an
    /// approver's answer, a deadline or abort refusal, or a synchronous
    /// refusal when there is no approver, the timeout is zero, the pending
    /// table is full, or delivery fails.
    pub fn request<'a>(
        &'a self,
        request: ApprovalRequest,
        clock: &'a dyn PolicyClock,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ApprovalResolution> {
        // The client-approver check is route-specific: a channel route answers
        // through the channel bridge, so it never depends on an attached
        // client. A connection route still refuses without a live approver,
        // and a configured or unavailable route has no delivery seam and fails
        // closed.
        let route_unavailable = match &request.route {
            ApprovalRoute::Connection => !self.router.has_approver(request.session_id),
            ApprovalRoute::Channel { .. } => false,
            ApprovalRoute::Configured { .. } | ApprovalRoute::Unavailable => true,
        };
        if route_unavailable {
            return Box::pin(ready(ApprovalResolution::plain(ApprovalOutcome::Denied(
                ApprovalDenyReason::NoApprover,
            ))));
        }
        if request.approval_timeout_ms == 0 {
            return Box::pin(ready(ApprovalResolution::plain(ApprovalOutcome::Denied(
                ApprovalDenyReason::Timeout,
            ))));
        }

        let deadline = deadline_for(
            clock.now(),
            request.approval_timeout_ms,
            request.turn_deadline,
        );
        let turn_deadline = request.turn_deadline;
        let (approval_id, cell) = match self.register_entry(request.clone()) {
            Ok(registered) => registered,
            Err(RegisterError::Conflict) => {
                return Box::pin(ready(ApprovalResolution::plain(ApprovalOutcome::Conflict)));
            }
        };

        let origin = (request.session_id != request.root_session).then_some(request.session_id);
        let can_remember_session = request.meta.session_rememberable;
        let mut payload = ApprovalRequestedPayload {
            approval_id,
            kind: request.kind,
            turn_id: request.turn_id,
            summary: request.summary,
            deadline,
            tool_id: request.tool_id.as_ref().map(|id| id.as_str().to_owned()),
            tool_call_id: request.tool_call_id,
            origin_session_id: origin,
            task_id: origin.map(|session| TaskId::from_ulid(session.into_inner())),
            suggestions: request
                .meta
                .suggestions
                .iter()
                .map(suggestion_view)
                .collect(),
            // Every approval states whether a rule may be persisted, so a
            // client can treat a missing field as "not rememberable" without
            // guessing (spec 198).
            can_remember: Some(request.meta.rememberable),
            can_remember_session: can_remember_session.then_some(true),
            display: request.display.clone(),
            execution: request.execution.clone(),
            request_digest: None,
            snapshot_id: None,
            policy_epoch: None,
            surface: None,
        };
        // A frozen prompt carries the request identity; without one the four
        // fields stay absent and the payload bytes stay what older clients
        // read (spec 316.2 §3.2.2).
        if let Some(freeze) = &request.approval {
            payload.apply_prompt(&freeze.prompt);
        }
        if let Err(error) = self
            .sender
            .send_requested(request.notice, &request.route, &payload)
        {
            self.remove_pending(approval_id);
            // A route with no reachable approver is a different outcome from a
            // delivery that failed: the caller tells the peer to approve on the
            // computer only in the first case.
            let reason = match error {
                RouteError::NoApprover => ApprovalDenyReason::NoApprover,
                RouteError::SendFailed => ApprovalDenyReason::RouteFailed,
            };
            return Box::pin(ready(ApprovalResolution::plain(ApprovalOutcome::Denied(
                reason,
            ))));
        }

        Box::pin(RequestFuture {
            broker: self,
            approval_id,
            decision: cell.wait(),
            sleep: clock.sleep_until(deadline),
            abort,
            cancel: abort.cancelled(),
            deadline,
            turn_deadline,
        })
    }

    /// Cancels every pending approval requested by `session` or delegated to
    /// it as a root, with `cause`.
    pub fn cancel_session(&self, session: SessionId, cause: CancelCause) {
        let ids = self.matching_ids(|entry| {
            entry.request.session_id == session || entry.request.root_session == session
        });
        self.cancel_ids(ids, cause);
    }

    /// Cancels every pending approval for `turn_id` with `cause`.
    pub fn cancel_turn(&self, turn_id: TurnId, cause: CancelCause) {
        let ids = self.matching_ids(|entry| entry.request.turn_id == turn_id);
        self.cancel_ids(ids, cause);
    }

    /// Cancels every pending approval in every session with `cause`.
    pub fn cancel_all(&self, cause: CancelCause) {
        let ids = self.matching_ids(|_| true);
        self.cancel_ids(ids, cause);
    }

    /// How many approvals are still pending for `session`.
    #[must_use]
    pub fn pending_count(&self, session: SessionId) -> usize {
        self.pending
            .lock()
            .expect("approval broker poisoned")
            .values()
            .filter(|entry| entry.request.session_id == session && entry.abandoned_at.is_none())
            .count()
    }

    /// The pending approvals of `session`, ascending by [`ApprovalId`].
    ///
    /// This is a read-only projection for `session.ui_page`: it carries no
    /// decision cell and no frozen route, so a caller cannot resolve an
    /// approval through it.
    #[must_use]
    pub fn pending_views(&self, session: SessionId) -> Vec<PendingApprovalView> {
        self.pending
            .lock()
            .expect("approval broker poisoned")
            .iter()
            .filter(|(_, entry)| {
                entry.request.session_id == session && entry.abandoned_at.is_none()
            })
            .map(|(approval_id, entry)| PendingApprovalView {
                approval_id: *approval_id,
                tool_id: entry.request.tool_id.clone(),
                summary: entry.request.summary.clone(),
                suggestions: entry.request.meta.suggestions.clone(),
                can_remember: entry.request.meta.rememberable,
                can_remember_session: entry.request.meta.session_rememberable,
                display: entry.request.display.clone(),
            })
            .collect()
    }

    /// Collects the ids whose pending entry satisfies `matches`.
    fn matching_ids<F>(&self, matches: F) -> Vec<ApprovalId>
    where
        F: Fn(&Pending) -> bool,
    {
        self.pending
            .lock()
            .expect("approval broker poisoned")
            .iter()
            .filter(|(_, entry)| matches(entry))
            .map(|(id, _)| *id)
            .collect()
    }

    /// Removes and tears down the given ids: resolve each cell and emit a
    /// system deny along the frozen route.
    fn cancel_ids(&self, ids: Vec<ApprovalId>, cause: CancelCause) {
        for approval_id in ids {
            let outcome = match cause {
                CancelCause::Estop => ApprovalOutcome::Estop,
                CancelCause::Cancelled => ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled),
            };
            self.finish_wait(approval_id, ApprovalResolution::plain(outcome));
        }
    }

    /// Drops a pending entry without emitting a decided event (a route failure).
    fn remove_pending(&self, approval_id: ApprovalId) {
        self.pending
            .lock()
            .expect("approval broker poisoned")
            .remove(&approval_id);
    }

    /// Removes one pending entry, resolves its cell, and emits a system deny.
    fn finish_wait(&self, approval_id: ApprovalId, resolution: ApprovalResolution) {
        let entry = self
            .pending
            .lock()
            .expect("approval broker poisoned")
            .remove(&approval_id);
        if let Some(entry) = entry {
            let terminal_reason = terminal_reason_of(&resolution);
            entry.cell.resolve(resolution);
            let payload = ApprovalDecidedPayload {
                approval_id,
                decision: ApprovalDecision::Deny,
                decided_by: ApprovalDecidedBy::System,
                terminal_reason,
            };
            self.sender
                .send_decided(entry.request.notice, &entry.request.route, &payload);
        }
    }
}

/// The async tail of [`ApprovalBroker::request`], racing the decision, the
/// deadline, and the abort cell to first completion.
struct RequestFuture<'a> {
    broker: &'a ApprovalBroker,
    approval_id: ApprovalId,
    decision: DecisionWait,
    sleep: SeamFuture<'a, ()>,
    abort: &'a AbortCell,
    cancel: CancelFuture<'a>,
    deadline: Timestamp,
    turn_deadline: Option<Timestamp>,
}

impl Future for RequestFuture<'_> {
    type Output = ApprovalResolution;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<ApprovalResolution> {
        let this = self.get_mut();

        if let Poll::Ready(resolution) = Pin::new(&mut this.decision).poll(cx) {
            return Poll::Ready(resolution);
        }
        if let Poll::Ready(()) = this.sleep.as_mut().poll(cx) {
            let outcome = if this.turn_deadline.is_some_and(|turn| turn <= this.deadline) {
                ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled)
            } else {
                ApprovalOutcome::Denied(ApprovalDenyReason::Timeout)
            };
            let abandoned = matches!(
                &outcome,
                ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled)
            );
            let resolution = ApprovalResolution::plain(outcome);
            if abandoned {
                this.broker.abandon_wait(this.approval_id);
            } else {
                this.broker
                    .finish_wait(this.approval_id, resolution.clone());
            }
            return Poll::Ready(resolution);
        }
        if let Poll::Ready(()) = Pin::new(&mut this.cancel).poll(cx) {
            let outcome = match this.abort.cause() {
                Some(AbortCause::Estop) => ApprovalOutcome::Estop,
                _ => ApprovalOutcome::Denied(ApprovalDenyReason::Cancelled),
            };
            let estop = matches!(&outcome, ApprovalOutcome::Estop);
            let resolution = ApprovalResolution::plain(outcome);
            if estop {
                this.broker
                    .finish_wait(this.approval_id, resolution.clone());
            } else {
                this.broker.abandon_wait(this.approval_id);
            }
            return Poll::Ready(resolution);
        }

        Poll::Pending
    }
}

/// The terminal word one resolution carries on `approval.decided`
/// (spec 316.2 §3.2.4).
///
/// An allow carries none: the approver answered. A denial carries the line name
/// of its reason, so a system-ended approval and a user denial stay
/// distinguishable on the wire.
fn terminal_reason_of(resolution: &ApprovalResolution) -> Option<ApprovalTerminalReason> {
    match resolution.outcome() {
        ApprovalOutcome::Allowed { .. } => None,
        ApprovalOutcome::Denied(reason) => Some(ApprovalTerminalReason::new(reason.as_str())),
        ApprovalOutcome::Estop => Some(ApprovalTerminalReason::ESTOP),
        ApprovalOutcome::Conflict => Some(ApprovalTerminalReason::CONFLICT),
    }
}

/// Maps one core suggestion onto the protocol view without leaking serde into
/// the pure rule model.
fn suggestion_view(suggestion: &ApprovalSuggestion) -> ApprovalSuggestionView {
    ApprovalSuggestionView {
        scope: match suggestion.scope {
            PermissionScope::Project => WirePermissionScope::Project,
            PermissionScope::User => WirePermissionScope::User,
        },
        matcher: match &suggestion.matcher {
            PermissionMatcher::Tool { tool_id } => PermissionMatcherView::Tool {
                tool_id: tool_id.as_str().to_owned(),
            },
            PermissionMatcher::CommandPrefix { argv } => {
                PermissionMatcherView::CommandPrefix { argv: argv.clone() }
            }
            PermissionMatcher::Path { path, access } => PermissionMatcherView::Path {
                path: path.to_string_lossy().into_owned(),
                access: match access {
                    PathAccess::Read => WirePathAccess::Read,
                    PathAccess::Write => WirePathAccess::Write,
                },
            },
        },
        summary: suggestion.summary.clone(),
    }
}
