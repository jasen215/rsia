//! The execution layer that switches candidates before the first delta
//! (p124 §4).
//!
//! [`RoutingProvider`] is one `Provider` the turn loop calls, backed by the
//! frozen [`RoutePlan`]. It walks the plan in order, skips what cannot be
//! attempted, and switches to the next candidate only when the previous one
//! failed before any model-visible delta. One `route.attempt` event records
//! each outcome; [`RouteState::take_decision`] yields the single
//! `route.decision` event a later loop writes.
//!
//! Credentials travel only inside `CompletionRequest`: the payloads here name
//! a `(provider_id, model)` pair and never a secret.

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rsia_core::turn::{AbortCause, AbortCell, Clock, Meter, SessionMeter, exceeded_dimension};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, CredentialHandle, DeltaSink, Limits, Provider,
    ProviderError, ProviderFailure, ProviderId, RetryFailure, SeamFuture, SinkClosed,
    ToolCallDelta,
};
use rsia_protocol::{
    Budget, CandidateRef, ErrorCode, ROUTE_ATTEMPT_KIND, ROUTE_DECISION_KIND, RouteAttemptOutcome,
    RouteAttemptPayload, RouteDecisionPayload, RouteEntry, RouteFailure, RoutePlan, RouteSkip,
    SessionEvent, SessionId, Timestamp, TurnId, TurnUsage,
};
use rsia_runtime::request::request_token_estimate;
use rsia_runtime::{TurnEventSink, TurnLog, completion_usage};

use super::RouteCooldowns;

/// How a candidate's credential resolved when the turn started.
pub(crate) enum CredentialState {
    /// The candidate needs no credential.
    NotRequired,
    /// The resolved credential, handed to the candidate's provider.
    Present(CredentialHandle),
    /// The candidate requires a credential the turn could not resolve.
    Missing,
}

/// One candidate together with the provider instance and credential it needs.
pub(crate) struct RouteSlot {
    /// The frozen candidate this slot belongs to.
    pub candidate: CandidateRef,
    /// The provider instance, or `None` when the grant excludes it.
    pub provider: Option<Arc<dyn Provider>>,
    /// The credential the attempt would carry.
    pub credential: CredentialState,
}

/// The per-turn routing state shared with the handler and the loop.
///
/// It holds the frozen entries, the attempt budget, the first candidate that
/// produced a delta, and the once-only decision latch.
pub(crate) struct RouteState {
    entries: Vec<RouteEntry>,
    max_attempts: u8,
    committed: Mutex<Option<usize>>,
    decided: AtomicBool,
}

impl RouteState {
    /// Freezes a plan into routing state.
    #[must_use]
    pub(crate) fn from_plan(plan: &RoutePlan) -> Self {
        Self {
            entries: plan.entries.clone(),
            max_attempts: plan.max_attempts,
            committed: Mutex::new(None),
            decided: AtomicBool::new(false),
        }
    }

    /// The attempt budget, including the preferred candidate.
    #[must_use]
    pub(crate) fn max_attempts(&self) -> u8 {
        self.max_attempts
    }

    /// The frozen candidate order, ignoring skip reasons.
    #[must_use]
    pub(crate) fn order(&self) -> Vec<CandidateRef> {
        self.entries
            .iter()
            .map(|entry| entry.candidate.clone())
            .collect()
    }

    /// The frozen entries, each with its resolved skip.
    #[must_use]
    pub(crate) fn entries(&self) -> &[RouteEntry] {
        &self.entries
    }

    /// The index in the order of the candidate that produced the first delta.
    #[must_use]
    pub(crate) fn committed(&self) -> Option<usize> {
        *lock(&self.committed)
    }

    /// Records the candidate this turn committed to.
    pub(crate) fn set_committed(&self, index: usize) {
        *lock(&self.committed) = Some(index);
    }

    /// The one `route.decision` event this turn writes, or `None` when already
    /// taken.
    #[must_use]
    pub(crate) fn take_decision(&self, turn_id: TurnId) -> Option<SessionEvent> {
        if self.decided.swap(true, Ordering::AcqRel) {
            return None;
        }
        let payload = RouteDecisionPayload {
            turn_id,
            order: self.order(),
            committed: self.committed(),
        };
        Some(SessionEvent::Custom {
            kind: ROUTE_DECISION_KIND.into(),
            payload: serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
            display: false,
        })
    }
}

/// Whether a failed attempt may be replaced by the next candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttemptDecision {
    /// Try the next candidate.
    ///
    /// The candidate is cooled unless its failure class says cooling cannot
    /// help: a context overflow leaves it eligible for the next turn (p175 R3),
    /// so the caller checks the class rather than assuming every retry cools.
    Retry {
        /// The class recorded on the attempt.
        failure: RouteFailure,
        /// The server's `Retry-After`, in milliseconds.
        retry_after_ms: Option<u64>,
    },
    /// End the turn on this error without trying another candidate.
    Stop {
        /// The class recorded on the attempt.
        failure: RouteFailure,
    },
}

impl AttemptDecision {
    /// The class this attempt records, whether or not another candidate runs.
    fn failure(&self) -> RouteFailure {
        match self {
            Self::Retry { failure, .. } | Self::Stop { failure } => *failure,
        }
    }
}

/// Maps a provider failure to its routing decision (p124 §3 rule 10, p175 §4.1).
///
/// A request the provider rejected as invalid and a cancellation end the turn:
/// another endpoint cannot fix them. A context overflow switches without
/// cooling the candidate: another endpoint may have a window that fits, and
/// the candidate itself must stay eligible for the next turn (p175 R3).
/// Connection, auth, rate-limit, quota, timeout, and server failures switch,
/// because the next candidate has its own connection and credential.
pub(crate) fn attempt_decision(error: &ProviderError) -> AttemptDecision {
    let retry = |failure, retry_after_ms| AttemptDecision::Retry {
        failure,
        retry_after_ms,
    };
    match error {
        ProviderError::Classified {
            failure,
            retry_after_ms,
        } => match failure {
            ProviderFailure::Connect => retry(RouteFailure::Connect, None),
            ProviderFailure::Auth => retry(RouteFailure::Auth, None),
            ProviderFailure::RateLimited => retry(RouteFailure::RateLimited, *retry_after_ms),
            // A quota is per provider or per key, so another candidate may
            // still answer; the same candidate must not be retried, which the
            // exchange already guarantees.
            ProviderFailure::QuotaExceeded => retry(RouteFailure::QuotaExceeded, None),
            ProviderFailure::ServerError => retry(RouteFailure::ServerError, *retry_after_ms),
            ProviderFailure::Timeout => retry(RouteFailure::Timeout, None),
            // The request itself was unacceptable, so no candidate can fix it.
            ProviderFailure::Rejected => AttemptDecision::Stop {
                failure: RouteFailure::ServerError,
            },
        },
        ProviderError::ProviderTimeout => retry(RouteFailure::Timeout, None),
        ProviderError::ProviderUnavailable => retry(RouteFailure::Connect, None),
        ProviderError::ProviderAuthError => retry(RouteFailure::Auth, None),
        // A capability discovered at call time is an adapter failure, not a
        // plan-time mismatch; another endpoint may still serve the request.
        ProviderError::ProviderCapability => retry(RouteFailure::ServerError, None),
        ProviderError::InternalError => retry(RouteFailure::ServerError, None),
        // The four stream-failure kinds all folded into `InternalError` before
        // p32.3, so they keep its routing decision: another candidate may still
        // serve a call that failed before any visible delta.
        ProviderError::StreamInterrupted
        | ProviderError::StreamError
        | ProviderError::DecodeError
        | ProviderError::OutputCap => retry(RouteFailure::ServerError, None),
        // An overflow means "this candidate cannot hold this prompt", so the
        // next candidate may still fit it; the runtime compacts only after the
        // whole order failed (p175 R1, R2).
        ProviderError::ContextOverflow => retry(RouteFailure::ContextOverflow, None),
        ProviderError::Aborted => AttemptDecision::Stop {
            failure: RouteFailure::Cancelled,
        },
    }
}

/// The estimated usage of a failed attempt: the prompt it sent and the wall
/// time it spent.
#[must_use]
pub(crate) fn failed_usage(elapsed_ms: u64, input_tokens: u64) -> TurnUsage {
    TurnUsage {
        budget: Budget {
            tokens_in: input_tokens,
            wall_time_ms: elapsed_ms,
            ..Budget::default()
        },
        cache_read_tokens: None,
        cache_write_tokens: None,
        reasoning_tokens: None,
        attempts: 1,
        estimated: true,
    }
}

/// The candidate execution layer for one turn.
pub(crate) struct RoutingProvider<'d> {
    slots: Vec<RouteSlot>,
    cooldowns: &'d RouteCooldowns,
    events: &'d dyn TurnEventSink,
    meter: &'d dyn Meter,
    clock: &'d dyn Clock,
    limits: Budget,
    session_budget: Option<Box<SessionRouteBudget<'d>>>,
    turn_id: TurnId,
    log: &'d dyn TurnLog,
    state: Arc<RouteState>,
}

struct SessionRouteBudget<'a> {
    session: SessionId,
    limits: Budget,
    meter: &'a dyn SessionMeter,
    abort: &'a AbortCell,
}

impl<'d> RoutingProvider<'d> {
    /// Builds the router from the frozen slots and the turn's ports.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        slots: Vec<RouteSlot>,
        cooldowns: &'d RouteCooldowns,
        events: &'d dyn TurnEventSink,
        meter: &'d dyn Meter,
        clock: &'d dyn Clock,
        limits: Budget,
        turn_id: TurnId,
        log: &'d dyn TurnLog,
        state: Arc<RouteState>,
    ) -> Self {
        Self {
            slots,
            cooldowns,
            events,
            meter,
            clock,
            limits,
            session_budget: None,
            turn_id,
            log,
            state,
        }
    }

    pub(crate) fn with_session_budget(
        mut self,
        session: SessionId,
        limits: Budget,
        meter: &'d dyn SessionMeter,
        abort: &'d AbortCell,
    ) -> Self {
        if rsia_core::turn::session_limit_active(&limits) {
            self.session_budget = Some(Box::new(SessionRouteBudget {
                session,
                limits,
                meter,
                abort,
            }));
        }
        self
    }

    fn candidate_bounds(
        &self,
        usage: &TurnUsage,
        call_max_output: u64,
    ) -> Result<(u64, u64), ProviderError> {
        let Some(budget) = &self.session_budget else {
            return Ok((u64::MAX, u64::MAX));
        };
        let view = budget.meter.usage(budget.session).plus_turn(usage);
        if let Some(dimension) = view.exceeded(&budget.limits) {
            self.log.line(&format!(
                "turn.budget_exceeded checkpoint=b dimension={} turn={}",
                dimension.as_str(),
                self.turn_id,
            ));
            budget.abort.raise(AbortCause::BudgetExceeded);
            return Err(ProviderError::Aborted);
        }
        // The caller already folded the turn's cap and the model ceiling into
        // `call_max_output`; the Session remaining output tightens it further.
        Ok((
            view.output_cap(&budget.limits, call_max_output),
            view.remaining_wall(&budget.limits),
        ))
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.clock.now().as_millis()).unwrap_or(0)
    }

    fn credentials_for(&self, slot: &RouteSlot) -> Option<CredentialHandle> {
        match &slot.credential {
            CredentialState::Present(handle) => Some(handle.clone()),
            CredentialState::NotRequired | CredentialState::Missing => None,
        }
    }

    fn request_for(&self, req: &CompletionRequest, slot: &RouteSlot) -> CompletionRequest {
        let mut request = req.clone();
        request.model = slot.candidate.model.clone();
        request.credential = self.credentials_for(slot);
        request
    }

    fn emit_attempt(&self, payload: RouteAttemptPayload) {
        let event = SessionEvent::Custom {
            kind: ROUTE_ATTEMPT_KIND.into(),
            payload: serde_json::to_value(payload).unwrap_or(serde_json::Value::Null),
            display: false,
        };
        if let Err(error) = self.events.append(event) {
            self.log
                .line(&format!("route.attempt append failed: {error}"));
        }
    }

    fn emit_skip(&self, candidate: &CandidateRef, reason: RouteSkip) {
        self.emit_attempt(RouteAttemptPayload {
            candidate: candidate.clone(),
            outcome: RouteAttemptOutcome::Skipped { reason },
            elapsed_ms: None,
            usage: None,
            effort: None,
        });
    }

    /// Runs one candidate call and accounts for it.
    ///
    /// Every call, whether in the switching walk or in a later tool round,
    /// writes one `route.attempt` and meters a failure against the turn
    /// budget. `Err` carries what the caller needs to decide whether another
    /// candidate may run.
    async fn run_attempt(
        &self,
        index: usize,
        provider: &dyn Provider,
        slot: &RouteSlot,
        call: &RoundCall<'_, '_>,
        (output_cap, wall_ms): (u64, u64),
    ) -> Result<Completion, Attempted> {
        let candidate = &slot.candidate;
        let started = self.clock.now();
        let observed = ObservedSink {
            inner: call.sink,
            saw_delta: AtomicBool::new(false),
            state: self.state.as_ref(),
            index,
        };
        let mut request = self.request_for(call.req, slot);
        request.max_output_tokens = request.max_output_tokens.min(output_cap);
        let limits = call.ctx.limits.tighten(Limits::new(wall_ms, usize::MAX));
        let mut ctx = CallCtx::new(
            call.ctx.turn_id,
            call.ctx.tool_call_id,
            &limits,
            call.ctx.cancel,
        );
        ctx.retries = call.ctx.retries;
        let result = provider.complete(request, &observed, &ctx).await;
        let elapsed_ms = elapsed_ms(started, self.clock.now());
        let saw_delta = observed.saw_delta.load(Ordering::Acquire);

        match result {
            Ok(completion) => {
                self.cooldowns.clear(candidate);
                let usage = completion_usage(&completion, call.estimated, elapsed_ms);
                self.emit_attempt(RouteAttemptPayload {
                    candidate: candidate.clone(),
                    outcome: RouteAttemptOutcome::Committed,
                    elapsed_ms: Some(elapsed_ms),
                    usage: Some(usage),
                    effort: call.req.reasoning_effort.clone(),
                });
                self.state.set_committed(index);
                Ok(completion)
            }
            Err(error) => {
                let decision = attempt_decision(&error);
                let failure = decision.failure();
                let usage = failed_usage(elapsed_ms, call.estimated);
                self.meter.record(self.turn_id, &usage);
                let outcome = if saw_delta {
                    RouteAttemptOutcome::FailedAfterDelta { reason: failure }
                } else {
                    RouteAttemptOutcome::FailedBeforeDelta { reason: failure }
                };
                self.emit_attempt(RouteAttemptPayload {
                    candidate: candidate.clone(),
                    outcome,
                    elapsed_ms: Some(elapsed_ms),
                    usage: Some(usage),
                    effort: call.req.reasoning_effort.clone(),
                });
                if saw_delta {
                    // The delta is already visible, so this candidate owns the
                    // turn's output even though the call failed.
                    self.state.set_committed(index);
                }
                Err(Attempted {
                    error,
                    saw_delta,
                    decision,
                })
            }
        }
    }
}

impl Provider for RoutingProvider<'_> {
    fn id(&self) -> ProviderId {
        let preferred = self
            .slots
            .first()
            .map(|slot| slot.candidate.provider_id.clone())
            .unwrap_or_default();
        // The handler rejects an empty plan before it builds this provider, so
        // the frozen preferred candidate always carries a provider id.
        ProviderId::new(preferred).expect("a route plan has at least one candidate")
    }

    fn meters_failed_attempts(&self) -> bool {
        true
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move { self.route(&req, sink, ctx).await })
    }
}

impl RoutingProvider<'_> {
    async fn route(
        &self,
        req: &CompletionRequest,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
    ) -> Result<Completion, ProviderError> {
        if let Some(index) = self.state.committed() {
            let Some(slot) = self.slots.get(index) else {
                return Err(ProviderError::ProviderUnavailable);
            };
            let Some(provider) = slot.provider.as_deref() else {
                return Err(ProviderError::ProviderUnavailable);
            };
            let call = RoundCall {
                req,
                estimated: request_token_estimate(&req.messages, &req.tools),
                sink,
                ctx,
            };
            let bounds =
                self.candidate_bounds(&self.meter.usage(self.turn_id), req.max_output_tokens)?;
            return self
                .run_attempt(index, provider, slot, &call, bounds)
                .await
                .map_err(|attempted| attempted.error);
        }

        let max_attempts = usize::from(self.state.max_attempts().max(1));
        let entries = self.state.entries().to_vec();
        // Every attempt of this round sends the same prompt, so the estimate is
        // computed once rather than once per candidate.
        let call = RoundCall {
            req,
            estimated: request_token_estimate(&req.messages, &req.tools),
            sink,
            ctx,
        };
        let mut attempts = 0usize;
        let mut attempted: BTreeSet<(String, String)> = BTreeSet::new();
        let mut last_error: Option<ProviderError> = None;
        // A retry is recorded only once the next candidate is about to run, so
        // the last failure and a spent attempt budget never report one.
        let mut pending_retry: Option<(CandidateRef, ErrorCode)> = None;

        for (index, entry) in entries.iter().enumerate() {
            let candidate = &entry.candidate;
            if let Some(reason) = entry.skip {
                self.emit_skip(candidate, reason);
                continue;
            }
            let Some(slot) = self.slots.get(index) else {
                continue;
            };
            // A slot with no provider is outside the grant the turn froze.
            let Some(provider) = slot.provider.as_deref() else {
                self.emit_skip(candidate, RouteSkip::OutsideGrant);
                continue;
            };
            if matches!(slot.credential, CredentialState::Missing) {
                self.emit_skip(candidate, RouteSkip::CredentialMissing);
                continue;
            }
            let now_ms = self.now_ms();
            if self.cooldowns.is_cooling(candidate, now_ms) {
                self.emit_skip(candidate, RouteSkip::Cooldown);
                continue;
            }
            if !attempted.insert((candidate.provider_id.clone(), candidate.model.clone())) {
                continue;
            }
            if attempts >= max_attempts {
                break;
            }
            let usage = self.meter.usage(self.turn_id);
            let bounds = self.candidate_bounds(&usage, req.max_output_tokens)?;
            if exceeded_dimension(&self.limits, &usage.budget).is_some() {
                break;
            }

            if let Some((failed, code)) = pending_retry.take()
                && let Some(recorder) = call.ctx.retries
            {
                recorder.scheduled(&RetryFailure {
                    provider_id: &failed.provider_id,
                    model: &failed.model,
                    code,
                    status: None,
                });
            }

            attempts += 1;
            match self.run_attempt(index, provider, slot, &call, bounds).await {
                Ok(completion) => return Ok(completion),
                Err(attempted) => {
                    if attempted.saw_delta {
                        return Err(attempted.error);
                    }
                    match attempted.decision {
                        AttemptDecision::Stop { .. } => return Err(attempted.error),
                        AttemptDecision::Retry {
                            failure,
                            retry_after_ms,
                        } => {
                            // An overflow is "this candidate cannot hold this
                            // prompt", not "the endpoint is unavailable", so it
                            // switches without cooling (p175 R3).
                            if failure != RouteFailure::ContextOverflow {
                                self.cooldowns.cool(candidate, now_ms, retry_after_ms);
                            }
                            if let Some(code) = attempted.error.error_code() {
                                pending_retry = Some((candidate.clone(), code));
                            }
                            last_error = Some(attempted.error);
                        }
                    }
                }
            }
        }

        match (attempts, last_error) {
            (0, _) | (_, None) => Err(ProviderError::ProviderUnavailable),
            (_, Some(error)) => Err(error),
        }
    }
}

/// The per-round inputs every attempt of one round shares.
///
/// The prompt, its estimate, the sink and the call context are identical for
/// every candidate of a round; only the slot varies.
struct RoundCall<'r, 'c> {
    req: &'r CompletionRequest,
    estimated: u64,
    sink: &'r dyn DeltaSink,
    ctx: &'r CallCtx<'c>,
}

/// One failed candidate call, already recorded and metered.
struct Attempted {
    error: ProviderError,
    saw_delta: bool,
    decision: AttemptDecision,
}

/// The sink wrapper that records whether any model-visible delta arrived.
///
/// The first delta also records the commit on the route state. A cancelled
/// in-flight attempt is dropped by the turn loop before this layer observes a
/// terminal state, so without recording the commit here the partial output
/// would have no `route.decision` attribution.
struct ObservedSink<'a> {
    inner: &'a dyn DeltaSink,
    saw_delta: AtomicBool,
    state: &'a RouteState,
    index: usize,
}

impl ObservedSink<'_> {
    /// Marks the candidate committed on the first delta only.
    fn mark_delta(&self) {
        if !self.saw_delta.swap(true, Ordering::AcqRel) {
            self.state.set_committed(self.index);
        }
    }
}

impl DeltaSink for ObservedSink<'_> {
    fn text(&self, delta: &str) -> Result<(), SinkClosed> {
        self.mark_delta();
        self.inner.text(delta)
    }

    fn reasoning(&self, delta: &str) -> Result<(), SinkClosed> {
        self.mark_delta();
        self.inner.reasoning(delta)
    }

    fn tool_call(&self, delta: &ToolCallDelta) -> Result<(), SinkClosed> {
        self.mark_delta();
        self.inner.tool_call(delta)
    }
}

fn elapsed_ms(start: Timestamp, end: Timestamp) -> u64 {
    u64::try_from(end.as_millis().saturating_sub(start.as_millis())).unwrap_or(u64::MAX)
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use rsia_core::StorageError;
    use rsia_core::turn::{Clock, Meter, TurnMeter};
    use rsia_extension::{
        CallCtx, CancelToken, Completion, CompletionRequest, CredentialHandle, FinishReason,
        Limits, Provider, ProviderError, ProviderFailure, RetryFailure, RetryRecorder, ToolCall,
        ToolId,
    };
    use rsia_protocol::{
        Budget, CandidateRef, ErrorCode, EventId, MessageId, ROUTE_ATTEMPT_KIND,
        RouteAttemptOutcome, RouteAttemptPayload, RouteEntry, RouteFailure, RoutePlan, RouteSkip,
        SessionEvent, SessionId, Timestamp, ToolCallId, TurnContextId, TurnId, TurnUsage,
    };
    use rsia_runtime::{AppendedEvent, TurnEventSink, TurnLog, TurnSink};
    use rsia_testkit::{ScriptedProvider, ScriptedTurn};

    use super::{
        AttemptDecision, CredentialState, RouteSlot, RouteState, RoutingProvider, attempt_decision,
        failed_usage,
    };
    use crate::turn::route::RouteCooldowns;

    #[derive(Default)]
    struct SinkEvents(Mutex<Vec<SessionEvent>>);

    impl SinkEvents {
        fn events(&self) -> Vec<SessionEvent> {
            self.0.lock().unwrap().clone()
        }

        fn attempts(&self) -> Vec<RouteAttemptPayload> {
            self.events()
                .iter()
                .filter_map(|event| match event {
                    SessionEvent::Custom { kind, payload, .. } if kind == ROUTE_ATTEMPT_KIND => {
                        serde_json::from_value(payload.clone()).ok()
                    }
                    _ => None,
                })
                .collect()
        }
    }

    impl TurnEventSink for SinkEvents {
        fn start(&self, _: SessionId, _: TurnContextId, _: u64) {}

        fn resync(&self, _: u64) {}

        fn append(&self, event: SessionEvent) -> Result<AppendedEvent, StorageError> {
            let mut events = self.0.lock().unwrap();
            events.push(event);
            Ok(AppendedEvent {
                seq: events.len() as u64,
                created_at: Timestamp::from_millis(0),
                event_id: EventId::new(),
            })
        }
    }

    struct NoLog;

    impl TurnLog for NoLog {
        fn line(&self, _: &str) {}
    }

    fn candidate(id: &str) -> CandidateRef {
        CandidateRef {
            provider_id: id.into(),
            model: "m".into(),
        }
    }

    fn scripted(
        id: &str,
        model: &str,
        turns: Vec<ScriptedTurn>,
    ) -> (RouteSlot, Arc<ScriptedProvider>) {
        let provider = Arc::new(ScriptedProvider::new(turns));
        let slot = RouteSlot {
            candidate: CandidateRef {
                provider_id: id.into(),
                model: model.into(),
            },
            provider: Some(Arc::clone(&provider) as Arc<dyn Provider>),
            credential: CredentialState::NotRequired,
        };
        (slot, provider)
    }

    fn text() -> ScriptedTurn {
        ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        }
    }

    fn plan_for(slots: &[RouteSlot]) -> RoutePlan {
        RoutePlan {
            max_attempts: 3,
            entries: slots
                .iter()
                .map(|slot| RouteEntry {
                    candidate: slot.candidate.clone(),
                    skip: None,
                })
                .collect(),
        }
    }

    fn router<'a>(
        slots: Vec<RouteSlot>,
        events: &'a SinkEvents,
        meter: &'a TurnMeter,
        clock: &'a FixedClock,
        cooldowns: &'a RouteCooldowns,
        state: Arc<RouteState>,
    ) -> RoutingProvider<'a> {
        RoutingProvider::new(
            slots,
            cooldowns,
            events,
            meter,
            clock,
            Budget::default(),
            TurnId::new(),
            &NoLog,
            state,
        )
    }

    fn request() -> CompletionRequest {
        CompletionRequest::new("m", vec![], vec![], 64).with_message_id(MessageId::new())
    }

    struct FixedClock(u64);

    impl Clock for FixedClock {
        fn now(&self) -> Timestamp {
            Timestamp::from_millis(i64::try_from(self.0).unwrap_or(i64::MAX))
        }
    }

    async fn call(provider: &RoutingProvider<'_>) -> Result<Completion, ProviderError> {
        let limits = Limits::new(60_000, 1 << 20);
        let cancel = CancelToken::new();
        let sink = TurnSink::new(cancel.clone());
        let ctx = CallCtx::new(None, None, &limits, &cancel);
        provider.complete(request(), &sink, &ctx).await
    }

    type RecordedRetry = (String, String, ErrorCode, Option<u16>);

    #[derive(Default)]
    struct RecordedRetries(Mutex<Vec<RecordedRetry>>);

    impl RecordedRetries {
        fn events(&self) -> Vec<RecordedRetry> {
            self.0.lock().expect("retry lock").clone()
        }
    }

    impl RetryRecorder for RecordedRetries {
        fn scheduled(&self, failure: &RetryFailure<'_>) {
            self.0.lock().expect("retry lock").push((
                failure.provider_id.to_owned(),
                failure.model.to_owned(),
                failure.code,
                failure.status,
            ));
        }
    }

    async fn call_with_recorder(
        provider: &RoutingProvider<'_>,
        retries: &dyn RetryRecorder,
    ) -> Result<Completion, ProviderError> {
        let limits = Limits::new(60_000, 1 << 20);
        let cancel = CancelToken::new();
        let sink = TurnSink::new(cancel.clone());
        let ctx = CallCtx::new(None, None, &limits, &cancel).with_retry_recorder(retries);
        provider.complete(request(), &sink, &ctx).await
    }

    #[tokio::test]
    async fn a_rate_limited_primary_switches_before_any_delta() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::Classified {
                failure: ProviderFailure::RateLimited,
                retry_after_ms: Some(1_000),
            })],
        );
        let (b, _) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let completion = call(&provider)
            .await
            .expect("the second candidate completes");
        assert_eq!(completion.finish_reason, FinishReason::Stop);
        assert_eq!(state.committed(), Some(1));
        assert!(cooldowns.is_cooling(&candidate("a"), 0));
        let kinds: Vec<_> = events
            .events()
            .iter()
            .map(|event| match event {
                SessionEvent::Custom { kind, .. } => kind.clone(),
                _ => panic!("route events are custom"),
            })
            .collect();
        assert_eq!(kinds, vec![ROUTE_ATTEMPT_KIND, ROUTE_ATTEMPT_KIND]);
    }

    #[tokio::test]
    async fn a_quota_exceeded_primary_switches_candidates() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::Classified {
                failure: ProviderFailure::QuotaExceeded,
                retry_after_ms: None,
            })],
        );
        let (b, _) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let completion = call(&provider)
            .await
            .expect("the second candidate completes");
        assert_eq!(completion.finish_reason, FinishReason::Stop);
        assert_eq!(state.committed(), Some(1), "the second candidate committed");
        a_provider.assert_call_count(1);
        assert!(
            cooldowns.is_cooling(&candidate("a"), 0),
            "a quota failure cools the candidate for the default window"
        );
        assert_eq!(
            events.attempts()[0].outcome,
            RouteAttemptOutcome::FailedBeforeDelta {
                reason: RouteFailure::QuotaExceeded
            }
        );
    }

    #[tokio::test]
    async fn a_failure_after_a_text_delta_does_not_switch() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::TextThenError {
                chunks: vec!["part".into()],
                error: ProviderError::Classified {
                    failure: ProviderFailure::ServerError,
                    retry_after_ms: None,
                },
            }],
        );
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let error = call(&provider).await.unwrap_err();
        assert!(matches!(error, ProviderError::Classified { .. }));
        b_provider.assert_call_count(0);
        assert_eq!(state.committed(), Some(0));
        let attempts = events.attempts();
        let last = attempts.last().expect("one attempt was recorded");
        assert_eq!(
            last.outcome,
            RouteAttemptOutcome::FailedAfterDelta {
                reason: RouteFailure::ServerError
            }
        );
    }

    #[tokio::test]
    async fn a_tool_call_delta_blocks_switching() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let call_delta = ToolCall::new(
            ToolCallId::new(),
            ToolId::new("shell").expect("tool id is non-empty"),
            serde_json::json!({}),
        );
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::ToolCallThenError {
                call: call_delta,
                error: ProviderError::Classified {
                    failure: ProviderFailure::ServerError,
                    retry_after_ms: None,
                },
            }],
        );
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider).await.unwrap_err();
        b_provider.assert_call_count(0);
        assert_eq!(state.committed(), Some(0));
    }

    #[tokio::test]
    async fn a_capability_skip_sends_no_request() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted("a", "m", vec![text()]);
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let mut plan = plan_for(&slots);
        plan.entries[0].skip = Some(RouteSkip::Capability);
        let state = Arc::new(RouteState::from_plan(&plan));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider)
            .await
            .expect("the second candidate completes");
        a_provider.assert_call_count(0);
        b_provider.assert_call_count(1);
        assert_eq!(
            events.attempts()[0].outcome,
            RouteAttemptOutcome::Skipped {
                reason: RouteSkip::Capability
            }
        );
    }

    #[tokio::test]
    async fn a_credential_missing_candidate_is_skipped() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (mut a, a_provider) = scripted("a", "m", vec![text()]);
        a.credential = CredentialState::Missing;
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider)
            .await
            .expect("the second candidate completes");
        a_provider.assert_call_count(0);
        b_provider.assert_call_count(1);
        assert_eq!(
            events.attempts()[0].outcome,
            RouteAttemptOutcome::Skipped {
                reason: RouteSkip::CredentialMissing
            }
        );
    }

    #[tokio::test]
    async fn max_attempts_caps_the_number_of_calls() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::InternalError)],
        );
        let (b, b_provider) = scripted(
            "b",
            "m",
            vec![ScriptedTurn::Error(ProviderError::InternalError)],
        );
        let (c, c_provider) = scripted(
            "c",
            "m",
            vec![ScriptedTurn::Error(ProviderError::InternalError)],
        );
        let slots = vec![a, b, c];
        let mut plan = plan_for(&slots);
        plan.max_attempts = 2;
        let state = Arc::new(RouteState::from_plan(&plan));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider).await.unwrap_err();
        a_provider.assert_call_count(1);
        b_provider.assert_call_count(1);
        c_provider.assert_call_count(0);
    }

    #[tokio::test]
    async fn an_exhausted_budget_calls_no_candidate() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted("a", "m", vec![text()]);
        let slots = vec![a];
        let turn_id = TurnId::new();
        meter.record(
            turn_id,
            &TurnUsage {
                budget: Budget {
                    tokens_out: 1,
                    ..Budget::default()
                },
                cache_read_tokens: None,
                cache_write_tokens: None,
                reasoning_tokens: None,
                attempts: 0,
                estimated: true,
            },
        );
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = RoutingProvider::new(
            slots,
            &cooldowns,
            &events,
            &meter,
            &clock,
            Budget {
                tokens_out: 1,
                ..Budget::default()
            },
            turn_id,
            &NoLog,
            state,
        );
        let error = call(&provider).await.unwrap_err();
        assert_eq!(error, ProviderError::ProviderUnavailable);
        a_provider.assert_call_count(0);
    }

    #[tokio::test]
    async fn a_cancelled_attempt_does_not_switch() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted("a", "m", vec![ScriptedTurn::Error(ProviderError::Aborted)]);
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let error = call(&provider).await.unwrap_err();
        assert_eq!(error, ProviderError::Aborted);
        b_provider.assert_call_count(0);
        assert_eq!(state.committed(), None);
    }

    #[tokio::test]
    async fn a_context_overflow_switches_candidates() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ContextOverflow)],
        );
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let completion = call(&provider)
            .await
            .expect("the second candidate completes");
        assert_eq!(completion.finish_reason, FinishReason::Stop);
        a_provider.assert_call_count(1);
        b_provider.assert_call_count(1);
        assert_eq!(state.committed(), Some(1), "the second candidate committed");
        assert!(
            !cooldowns.is_cooling(&candidate("a"), 0),
            "an overflow must not cool the candidate (p175 R3)"
        );
        let attempts = events.attempts();
        assert_eq!(
            attempts[0].outcome,
            RouteAttemptOutcome::FailedBeforeDelta {
                reason: RouteFailure::ContextOverflow
            }
        );
    }

    #[tokio::test]
    async fn every_candidate_overflowing_surfaces_the_overflow_and_cools_nothing() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ContextOverflow)],
        );
        let (b, b_provider) = scripted(
            "b",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ContextOverflow)],
        );
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let error = call(&provider).await.unwrap_err();
        assert_eq!(
            error,
            ProviderError::ContextOverflow,
            "the last overflow reaches the runtime, which owns compaction"
        );
        a_provider.assert_call_count(1);
        b_provider.assert_call_count(1);
        assert!(!cooldowns.is_cooling(&candidate("a"), 0));
        assert!(!cooldowns.is_cooling(&candidate("b"), 0));
    }

    #[tokio::test]
    async fn a_committed_candidate_is_reused_by_later_rounds() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, a_provider) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::InternalError)],
        );
        let (b, b_provider) = scripted("b", "m", vec![text(), text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider)
            .await
            .expect("the second candidate completes");
        call(&provider)
            .await
            .expect("the committed candidate completes");
        a_provider.assert_call_count(1);
        b_provider.assert_call_count(2);
    }

    #[tokio::test]
    async fn a_failed_later_round_is_recorded_and_billed() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::InternalError)],
        );
        let (b, _) = scripted(
            "b",
            "m",
            vec![
                text(),
                ScriptedTurn::Error(ProviderError::Classified {
                    failure: ProviderFailure::ServerError,
                    retry_after_ms: None,
                }),
            ],
        );
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider).await.expect("the second candidate commits");
        call(&provider)
            .await
            .expect_err("the committed candidate fails in the next round");

        let attempts = events.attempts();
        assert_eq!(attempts.len(), 3, "the later round writes its own attempt");
        assert_eq!(
            attempts[2].outcome,
            RouteAttemptOutcome::FailedBeforeDelta {
                reason: RouteFailure::ServerError
            }
        );
        assert!(
            attempts[2]
                .usage
                .as_ref()
                .is_some_and(|usage| usage.estimated && usage.budget.tokens_in > 0),
            "the failed later round is billed to the turn"
        );
        assert_eq!(state.committed(), Some(1), "the commit is unchanged");
    }

    #[tokio::test]
    async fn a_cooling_candidate_is_skipped() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        cooldowns.cool(&candidate("a"), 0, None);
        let (a, a_provider) = scripted("a", "m", vec![text()]);
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider)
            .await
            .expect("the second candidate completes");
        a_provider.assert_call_count(0);
        b_provider.assert_call_count(1);
        assert_eq!(
            events.attempts()[0].outcome,
            RouteAttemptOutcome::Skipped {
                reason: RouteSkip::Cooldown
            }
        );
    }

    #[tokio::test]
    async fn the_attempt_payload_never_contains_a_credential() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (mut a, _) = scripted("a", "m", vec![text()]);
        a.credential = CredentialState::Present(CredentialHandle::new("sk-secret"));
        let slots = vec![a];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        call(&provider).await.expect("the candidate completes");
        let decision = state
            .take_decision(TurnId::new())
            .expect("the turn writes one decision");
        for event in events.events().into_iter().chain(std::iter::once(decision)) {
            let text = serde_json::to_string(&event).expect("events serialize");
            assert!(!text.contains("sk-secret"), "a secret reached an event");
        }
    }

    #[test]
    fn attempt_decision_maps_each_error_variant() {
        assert_eq!(
            attempt_decision(&ProviderError::Classified {
                failure: ProviderFailure::Rejected,
                retry_after_ms: None,
            }),
            AttemptDecision::Stop {
                failure: RouteFailure::ServerError
            }
        );
        assert_eq!(
            attempt_decision(&ProviderError::Aborted),
            AttemptDecision::Stop {
                failure: RouteFailure::Cancelled
            }
        );
        assert_eq!(
            attempt_decision(&ProviderError::ContextOverflow),
            AttemptDecision::Retry {
                failure: RouteFailure::ContextOverflow,
                retry_after_ms: None
            }
        );
        assert_eq!(
            attempt_decision(&ProviderError::Classified {
                failure: ProviderFailure::RateLimited,
                retry_after_ms: Some(42),
            }),
            AttemptDecision::Retry {
                failure: RouteFailure::RateLimited,
                retry_after_ms: Some(42)
            }
        );
        assert_eq!(
            attempt_decision(&ProviderError::Classified {
                failure: ProviderFailure::QuotaExceeded,
                retry_after_ms: None,
            }),
            AttemptDecision::Retry {
                failure: RouteFailure::QuotaExceeded,
                retry_after_ms: None
            }
        );
        assert_eq!(
            attempt_decision(&ProviderError::InternalError),
            AttemptDecision::Retry {
                failure: RouteFailure::ServerError,
                retry_after_ms: None
            }
        );
        for error in [
            ProviderError::StreamInterrupted,
            ProviderError::StreamError,
            ProviderError::DecodeError,
            ProviderError::OutputCap,
        ] {
            assert_eq!(
                attempt_decision(&error),
                AttemptDecision::Retry {
                    failure: RouteFailure::ServerError,
                    retry_after_ms: None
                },
                "{error:?}"
            );
        }
    }

    #[test]
    fn a_failed_attempt_reports_estimated_prompt_and_wall_time() {
        let usage = failed_usage(250, 40);
        assert_eq!(usage.budget.tokens_in, 40);
        assert_eq!(usage.budget.wall_time_ms, 250);
        assert!(usage.estimated);
    }

    #[tokio::test]
    async fn a_candidate_switch_records_one_scheduled_retry() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        );
        let (b, _) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let retries = RecordedRetries::default();
        call_with_recorder(&provider, &retries)
            .await
            .expect("the second candidate completes");
        assert_eq!(
            retries.events(),
            vec![("a".into(), "m".into(), ErrorCode::ProviderUnavailable, None)]
        );
        assert_eq!(events.attempts().len(), 2);
    }

    #[tokio::test]
    async fn the_last_candidate_failure_is_not_recorded() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        );
        let (b, _) = scripted(
            "b",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        );
        let slots = vec![a, b];
        let state = Arc::new(RouteState::from_plan(&plan_for(&slots)));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let retries = RecordedRetries::default();
        call_with_recorder(&provider, &retries)
            .await
            .expect_err("both candidates fail");
        assert_eq!(retries.events().len(), 1, "only the a -> b switch");
        assert_eq!(events.attempts().len(), 2);
    }

    #[tokio::test]
    async fn an_attempt_budget_without_a_runnable_next_candidate_records_nothing() {
        let events = SinkEvents::default();
        let meter = TurnMeter::new();
        let clock = FixedClock(0);
        let cooldowns = RouteCooldowns::new();
        let (a, _) = scripted(
            "a",
            "m",
            vec![ScriptedTurn::Error(ProviderError::ProviderUnavailable)],
        );
        let (b, b_provider) = scripted("b", "m", vec![text()]);
        let slots = vec![a, b];
        let mut plan = plan_for(&slots);
        plan.max_attempts = 1;
        let state = Arc::new(RouteState::from_plan(&plan));
        let provider = router(
            slots,
            &events,
            &meter,
            &clock,
            &cooldowns,
            Arc::clone(&state),
        );
        let retries = RecordedRetries::default();
        call_with_recorder(&provider, &retries)
            .await
            .expect_err("the attempt budget is spent");
        assert!(retries.events().is_empty());
        b_provider.assert_call_count(0);
    }
}
