//! The injection surface between the Turn engine and its host.
//!
//! Eight traits are defined here: tool execution, event append, notice
//! delivery, session rows, diagnostics, compaction, blob reads, and turn
//! input. The other five reuse contract traits from `rsia-extension` and
//! `rsia-core`.

#![allow(
    clippy::too_many_arguments,
    reason = "the notice port mirrors protocol notice fields one-for-one"
)]

use rsia_core::StorageError;
use rsia_core::context::compaction::{CompactionError, CompactionResult, Trigger, TriggerPoint};
use rsia_core::context::goal::GoalAnchor;
use rsia_core::context::turn_context::TurnBuild;
use rsia_core::tools::policy::{
    PreApproval, ToolFailure, ToolGateOutcome, ToolInvocation, ToolPolicy,
};
use rsia_core::turn::{AbortCell, SessionBudgetDimension};
use rsia_extension::{Limits, SeamFuture, ToolCall, ToolError, ToolId, ToolSpec};
use rsia_protocol::{
    ErrorCode, Event, EventId, FinishReasonView, MessageId, SessionEvent, SessionId,
    SessionMessage, Timestamp, ToolCallId, TurnContextId, TurnEndReason, TurnId, TurnUsage,
};

/// The stamp one appended event received.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AppendedEvent {
    /// The sequence the event took in the session log.
    pub seq: u64,
    /// The instant the journal read from its clock.
    pub created_at: Timestamp,
    /// The identifier the journal minted for the event.
    pub event_id: EventId,
}

/// Append and sequence the session log.
pub trait TurnEventSink: Send + Sync {
    /// Bind the sink to one turn's log position.
    fn start(&self, session_id: SessionId, turn_context_id: TurnContextId, next_seq: u64);

    /// Continue after a tail re-read by another component.
    fn resync(&self, next_seq: u64);

    /// Append one event and return its assigned stamp.
    fn append(&self, event: SessionEvent) -> Result<AppendedEvent, StorageError>;
}

/// Read the session log and update the `sessions` row after `turn.end`.
pub trait TurnSessionStore: Send + Sync {
    /// Read up to `limit` events starting at `from`.
    fn read_from(
        &self,
        session: SessionId,
        from: u64,
        limit: usize,
    ) -> Result<Vec<Event>, StorageError>;

    /// Record the committed `turn.end` sequence in the read index.
    fn record_turn_end(
        &self,
        session: SessionId,
        turn: TurnId,
        seq: u64,
        created_at: Timestamp,
    ) -> Result<(), StorageError>;
}

/// The engine's only diagnostic route.
pub trait TurnLog: Send + Sync {
    /// Write one line. The adapter applies secret scrubbing.
    fn line(&self, text: &str);
}

/// One call's synchronous admission verdict (spec 44.4 §4.1).
#[derive(Debug)]
#[allow(clippy::large_enum_variant)] // The frozen pre-approval moves once per admitted call and is consumed immediately.
pub enum ToolAdmission {
    /// The call may take a pool slot. The frozen pre-approval is reused at
    /// execution, so the gate evaluates the call exactly once.
    Concurrent(PreApproval),
    /// The call is an exclusive barrier whose admission already ran and
    /// allowed it. The segment converges, then the serial path runs it through
    /// [`TurnToolExecutor::invoke_admitted`], so the gate is not evaluated a
    /// second time (spec 52.8 §3 rule 7).
    Serial(PreApproval),
    /// The call is an exclusive barrier whose admission already ran and
    /// refused it. The serial path pairs this failure without evaluating
    /// again, so a pre-approval check with an audit side effect (the shell
    /// precondition) runs once per call (spec 52.8 §3 rule 7).
    Refused(ToolFailure),
    /// The call is an exclusive barrier: the segment converges, then the call
    /// runs through the serial [`TurnToolExecutor::invoke`] path.
    Barrier,
}

/// Resolve, validate, and execute one frozen tool call.
pub trait TurnToolExecutor: Send + Sync {
    /// The session this tool set belongs to.
    fn session_id(&self) -> SessionId;

    /// The turn this tool set belongs to.
    fn turn_id(&self) -> TurnId;

    /// Resolve a wire name to its frozen tool id.
    fn resolve(&self, name: &str) -> Result<ToolId, ToolError>;

    /// Validate the call's arguments against its frozen spec.
    fn validate(&self, call: &ToolCall) -> Result<(), ToolError>;

    /// The frozen spec for an id `resolve` returned.
    fn spec_for(&self, id: &ToolId) -> &ToolSpec;

    /// The frozen permission policy.
    fn policy(&self) -> &ToolPolicy;

    /// The root session whose approval cache this tooling shares.
    ///
    /// Defaults to the tooling's own session, which is the parent path.
    fn approval_root(&self) -> SessionId {
        self.session_id()
    }

    /// The subagent-specific approval anchor, or `None` on the parent path.
    fn approval_anchor(&self) -> Option<u64> {
        None
    }

    /// The turn-wide limits a call starts from.
    fn turn_limits(&self) -> Limits;

    /// Run one validated call through the policy gate.
    fn invoke<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome>;

    /// Admits one call in model order (spec 44.4 §4.1).
    ///
    /// The runtime calls this once per call, in model order, after the call
    /// passed [`TurnToolExecutor::validate`]. `Concurrent` lets the call take
    /// a bounded pool slot and carries the frozen pre-approval
    /// [`TurnToolExecutor::invoke_admitted`] reuses; `Serial` stops filling
    /// the segment and keeps the frozen pre-approval for the serial path,
    /// which still runs the call exclusively through `invoke_admitted`;
    /// `Refused` stops filling the segment and pairs the refusal the serial
    /// path is handed; `Barrier` — the default — stops filling the segment and
    /// runs the call through the serial [`TurnToolExecutor::invoke`] path,
    /// which keeps every existing tool serial.
    fn admit(&self, _invocation: &ToolInvocation<'_>, _abort: &AbortCell) -> ToolAdmission {
        ToolAdmission::Barrier
    }

    /// Runs one call [`TurnToolExecutor::admit`] returned `Concurrent` for.
    ///
    /// The pre-approval is evaluated once at admission, so this entry must not
    /// run it again: a second evaluation could read a different rule snapshot
    /// and would write a second `allowed` line for an allow rule or a session
    /// grant (spec 142 §3.8). A `Serial` admission runs here too.
    fn invoke_admitted<'a>(
        &'a self,
        invocation: &'a ToolInvocation<'a>,
        pre: &'a PreApproval,
        abort: &'a AbortCell,
    ) -> SeamFuture<'a, ToolGateOutcome>;

    /// Records one terminal outcome for a resolved call.
    ///
    /// `result` is `ok`, `error`, or `denied`. The runtime calls this exactly
    /// once per call it resolved, including calls whose arguments failed
    /// validation and calls the gate refused before dispatch. The default
    /// writes nothing, so only tooling that carries an audit trail implements
    /// it.
    fn audit_call(&self, _call: &ToolCall, _result: &str) {}

    /// Records one terminal outcome for a requested call the runtime never
    /// resolved.
    ///
    /// The runtime calls this for an unknown tool name and for every call a
    /// budget stop or cancel skipped, exactly once per requested call. The
    /// default writes nothing.
    fn audit_unresolved(&self, _name: &str, _result: &str) {}
}

/// Deliver transient notifications. None of these are persisted events.
pub trait TurnNoticeSink: Send + Sync {
    /// One coalesced slice of assistant text.
    fn delta(
        &self,
        session: SessionId,
        turn: TurnId,
        message: MessageId,
        revision: u32,
        offset: u64,
        text: &str,
        created_at: Timestamp,
    );

    /// The assistant message was persisted.
    fn message_completed(
        &self,
        session: SessionId,
        turn: TurnId,
        message: MessageId,
        seq: u64,
        created_at: Timestamp,
        usage: &TurnUsage,
        finish_reason: Option<FinishReasonView>,
        context_tokens: Option<u64>,
    );

    /// One tool call the model asked for.
    ///
    /// `args` is canonical JSON. The adapter owns scrubbing, one-line
    /// normalization, and the 512-byte preview cap.
    fn tool_call(
        &self,
        session: SessionId,
        turn: TurnId,
        call: ToolCallId,
        tool_id: &str,
        args: &str,
        seq: u64,
        created_at: Timestamp,
    );

    /// One tool result after its message is durable.
    fn tool_result(
        &self,
        session: SessionId,
        turn: TurnId,
        call: ToolCallId,
        is_error: bool,
        seq: u64,
        created_at: Timestamp,
    );

    /// One Session budget warning. The adapter owns dedupe state.
    fn session_warning(
        &self,
        session: SessionId,
        seq: u64,
        created_at: Timestamp,
        dimension: SessionBudgetDimension,
        used: u64,
        limit: u64,
    );

    /// The turn closed and `turn.end` is durable.
    fn turn_finished(
        &self,
        session: SessionId,
        turn: TurnId,
        seq: u64,
        created_at: Timestamp,
        reason: TurnEndReason,
        usage: Option<&TurnUsage>,
        output_message_id: Option<MessageId>,
        finish_reason: Option<FinishReasonView>,
        error_code: Option<ErrorCode>,
    );
}

/// One compaction attempt, frozen at the checkpoint.
pub struct CompactionRequest<'a> {
    /// The frozen turn build.
    pub build: &'a TurnBuild,
    /// The log as the engine last read it.
    pub events: &'a [Event],
    /// Which trigger fired.
    pub trigger: Trigger,
    /// Where in the turn it fired.
    pub trigger_point: TriggerPoint,
    /// The estimate before compaction.
    pub tokens_before: u64,
    /// The effective context total.
    pub effective_total: u64,
    /// The output cap for the summarizer call.
    pub output_cap: u32,
    /// The branch goal, if the branch has a substantive user message.
    pub goal: Option<GoalAnchor>,
    /// The goal sequence to pin, when it is still on the branch.
    pub pin_goal_seq: Option<u64>,
}

/// What one compaction attempt did.
#[derive(Debug)]
pub enum CompactionOutcome {
    /// A new compaction event was written.
    Written(CompactionResult),
    /// The boundary was already applied.
    AlreadyApplied(CompactionResult),
    /// The attempt was a safe no-op.
    Skipped(CompactionError),
}

/// Invoke the p65 compaction implementation at the fixed checkpoints.
pub trait TurnCompaction: Send + Sync {
    /// The threshold for an effective context total, when one exists.
    fn threshold(&self, effective_total: u64) -> Result<Option<u64>, CompactionError>;

    /// Claim this turn's single overflow recovery.
    fn claim_overflow(&self, turn: TurnId) -> bool;

    /// Clear per-turn compaction state at every terminal path.
    fn finish_turn(&self, turn: TurnId);

    /// Run one compaction and write its events through `sink`.
    fn compact<'a>(
        &'a self,
        request: CompactionRequest<'a>,
        sink: &'a dyn TurnEventSink,
    ) -> SeamFuture<'a, Result<CompactionOutcome, CompactionError>>;
}

/// Read one blob while the context is assembled.
///
/// Returning `None` keeps the attachment placeholder: a blob that disappeared
/// or cannot be read degrades the context instead of failing the turn.
pub trait BlobReader: Send + Sync {
    /// The blob's bytes, or `None` when it is unavailable.
    fn read(&self, blob: &rsia_protocol::BlobRef) -> Option<Vec<u8>>;
}

/// Take the user messages waiting at this injection boundary (spec 145 §3.4).
pub trait TurnInputs: Send + Sync {
    /// Every message queued for this turn since the last boundary, in
    /// submission order. Empty means this boundary injects nothing.
    fn take_pending(&self) -> Vec<SessionMessage>;

    /// Return messages that could not be appended to the log to the front of
    /// the queue, preserving submission order (spec 145 §5).
    ///
    /// Called only when an injection append fails: the turn closes `failed`,
    /// and the un-appended messages stay parked for the next turn instead of
    /// disappearing.
    fn restore(&self, messages: Vec<SessionMessage>);
}

/// An input surface with nothing pending, for turns that cannot be steered.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoTurnInputs;

impl TurnInputs for NoTurnInputs {
    fn take_pending(&self) -> Vec<SessionMessage> {
        Vec::new()
    }

    fn restore(&self, _messages: Vec<SessionMessage>) {}
}

/// The most messages one turn may inject across all its boundaries.
pub const MAX_INPUT_INJECTIONS_PER_TURN: u32 = 8;
