//! The session-scoped `todo.write` store and its turn tool adapter (spec 56).
//!
//! The event log is the only source of truth. A write reads the caller's
//! session events, projects the current list, compares the canonical
//! fingerprint, and appends one replacement event while holding a per-session
//! lock. Different sessions never share that lock or that projection.

use std::collections::BTreeMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use rsia_core::todo::{
    TODO_UPDATED_KIND, TodoFollowUp, TodoFollowUpState, TodoItem, TodoList, decide_follow_up,
    project_todos, todo_fingerprint,
};
use rsia_core::tools::todo::{
    TodoRejected, TodoRejectedReason, TodoWriteArgs, TodoWriteOutput, normalize_todos,
    rejection_json, todo_updated_payload, todo_write_output,
};
use rsia_core::{EventStore, StorageError};
use rsia_extension::{CallCtx, ToolCall, ToolError, ToolResult};
use rsia_protocol::{
    AgentId, ContentBlock, Event, MessageRole, MessageSource, SessionEvent, SessionId,
    SessionMessage, TurnContextId, TurnEndReason,
};

use crate::keyed_lock::KeyedLock;
use crate::log::DaemonLog;
use crate::sync::lock;

pub use rsia_core::todo::TODO_FOLLOW_UP_PRODUCER;

/// The result of one store write.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TodoWriteOutcome {
    /// The normalized list matched the current fingerprint; nothing was written.
    Unchanged(TodoWriteOutput),
    /// One `todo.updated` event was appended.
    Written(TodoWriteOutput),
}

impl TodoWriteOutcome {
    /// The success shape either outcome reports.
    #[must_use]
    pub fn output(&self) -> &TodoWriteOutput {
        match self {
            Self::Unchanged(output) | Self::Written(output) => output,
        }
    }
}

/// Per-session serialization of the read-compare-append sequence.
pub struct TodoWriteStore {
    events: Arc<dyn EventStore>,
    writer: Arc<crate::session_events::SessionEventWriter>,
    locks: KeyedLock<SessionId>,
    follow_ups: Mutex<BTreeMap<SessionId, SessionFollowUp>>,
}

/// One Session's decision state plus the last rewind it observed.
#[derive(Default)]
struct SessionFollowUp {
    decision: TodoFollowUpState,
    last_rewind_seq: Option<u64>,
}

impl TodoWriteStore {
    /// A store over the authoritative log and its process-wide writer.
    #[must_use]
    pub fn new(
        events: Arc<dyn EventStore>,
        writer: Arc<crate::session_events::SessionEventWriter>,
    ) -> Self {
        Self {
            events,
            writer,
            locks: KeyedLock::new(),
            follow_ups: Mutex::new(BTreeMap::new()),
        }
    }

    /// Replaces `session`'s list, or reports that it is unchanged.
    ///
    /// The per-session lock covers the projection read, the fingerprint
    /// comparison, and the append. The global map mutex is released as soon as
    /// the per-session slot is cloned out.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read or the event
    /// cannot be appended; nothing is committed in that case.
    pub(crate) fn write(
        &self,
        session: SessionId,
        turn_context_id: TurnContextId,
        items: Vec<TodoItem>,
    ) -> Result<TodoWriteOutcome, StorageError> {
        let slot = self.locks.slot(session);
        let outcome = {
            let _guard = lock(&slot);
            self.write_locked(session, turn_context_id, items)
        };
        drop(slot);
        self.locks.prune(session);
        outcome
    }

    /// The body of [`Self::write`], already holding the session lock.
    fn write_locked(
        &self,
        session: SessionId,
        turn_context_id: TurnContextId,
        items: Vec<TodoItem>,
    ) -> Result<TodoWriteOutcome, StorageError> {
        let current = self.current(session)?;
        if current.fingerprint == todo_fingerprint(&items) {
            return Ok(TodoWriteOutcome::Unchanged(todo_write_output(
                current.version,
                current.items,
            )));
        }

        let output = todo_write_output(current.version.saturating_add(1), items);
        let payload = todo_updated_payload(&output);
        self.writer.append(
            session,
            Some(turn_context_id),
            SessionEvent::Custom {
                kind: TODO_UPDATED_KIND.into(),
                payload,
                display: false,
            },
        )?;
        Ok(TodoWriteOutcome::Written(output))
    }

    /// The current projection for one session.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    pub fn current(&self, session: SessionId) -> Result<TodoList, StorageError> {
        Ok(project_todos(&self.read_session(session)?))
    }

    /// Reads every event of one session in log order.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    fn read_session(&self, session: SessionId) -> Result<Vec<Event>, StorageError> {
        let mut events = Vec::new();
        crate::turn::read_pages(self.events.as_ref(), session, |page| {
            events.extend(
                page.iter()
                    .filter(|event| {
                        matches!(
                            &event.event,
                            SessionEvent::Custom { kind, .. } if kind == TODO_UPDATED_KIND
                        ) || matches!(event.event, SessionEvent::Rewind { .. })
                    })
                    .cloned(),
            );
        })?;
        Ok(events)
    }

    /// Decide one follow-up under the same per-Session lock as a write.
    ///
    /// # Errors
    ///
    /// Returns the store's error when the log cannot be read.
    pub fn decide_follow_up(
        &self,
        session: SessionId,
        outcome: TurnEndReason,
        input_is_user: bool,
    ) -> Result<TodoFollowUp, StorageError> {
        // A non-Completed Turn clears the cycle without reading the log, still
        // under the same per-Session critical section as a write.
        if outcome != TurnEndReason::Completed {
            let slot = self.locks.slot(session);
            {
                let _guard = lock(&slot);
                lock(&self.follow_ups).remove(&session);
            }
            self.locks.prune(session);
            return Ok(TodoFollowUp::None);
        }
        let slot = self.locks.slot(session);
        let decision = (|| -> Result<TodoFollowUp, StorageError> {
            let _guard = lock(&slot);
            let events = self.read_session(session)?;
            let list = project_todos(&events);
            let rewind_seq = events
                .iter()
                .filter_map(|event| {
                    matches!(event.event, SessionEvent::Rewind { .. }).then_some(event.seq)
                })
                .max();
            let mut states = lock(&self.follow_ups);
            let (decision, empty) = {
                let state = states.entry(session).or_default();
                if state.last_rewind_seq != rewind_seq {
                    state.decision = TodoFollowUpState::default();
                    state.last_rewind_seq = rewind_seq;
                }
                let decision = decide_follow_up(&mut state.decision, &list, outcome, input_is_user);
                (decision, state.decision.is_empty())
            };
            if empty {
                states.remove(&session);
            }
            Ok(decision)
        })();
        drop(slot);
        self.locks.prune(session);
        decision
    }

    /// Forget one Session's follow-up state.
    ///
    /// There is no production caller yet: p63 will call this when a rewind is
    /// committed, and session deletion will call it when the Session is
    /// removed. Until then `decide_follow_up` clears the state itself when it
    /// observes a rewound log.
    pub fn clear_follow_up(&self, session: SessionId) {
        lock(&self.follow_ups).remove(&session);
    }
}

/// The per-turn adapter from one `todo_write` call to the store.
pub struct TodoTool {
    store: Arc<TodoWriteStore>,
    session_id: SessionId,
    agent_id: AgentId,
    turn_context_id: TurnContextId,
    log: Arc<DaemonLog>,
}

impl TodoTool {
    /// A tool bound to one session and one open turn.
    #[must_use]
    pub fn new(
        store: Arc<TodoWriteStore>,
        session_id: SessionId,
        agent_id: AgentId,
        turn_context_id: TurnContextId,
        log: Arc<DaemonLog>,
    ) -> Self {
        Self {
            store,
            session_id,
            agent_id,
            turn_context_id,
            log,
        }
    }

    /// Runs one validated `todo_write` call.
    ///
    /// A rejected list is a normal tool result with `is_error = true`; only a
    /// storage failure becomes a `ToolError`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidParams` for arguments `serde` cannot decode and
    /// `InternalError` when the log cannot be read or appended.
    pub fn execute(&self, call: ToolCall, ctx: &CallCtx<'_>) -> Result<ToolResult, ToolError> {
        let Some(turn_id) = ctx.turn_id else {
            return Ok(rejected_result(
                call.id,
                &TodoRejected {
                    reason: TodoRejectedReason::OutsideTurn,
                    index: None,
                },
            ));
        };

        let args: TodoWriteArgs = rsia_core::tools::parse_args(call.args)?;

        let items = match normalize_todos(&args) {
            Ok(items) => items,
            Err(rejected) => return Ok(rejected_result(call.id, &rejected)),
        };

        let outcome = self
            .store
            .write(self.session_id, self.turn_context_id, items)
            .map_err(|error| {
                self.log.warn(&format!(
                    "todo.write storage_error session_id={} error={error}",
                    self.session_id
                ));
                ToolError::InternalError
            })?;

        if let TodoWriteOutcome::Written(output) = &outcome {
            self.log.line(&format!(
                "todo.write session_id={} version={} fingerprint={} item_count={} tool_call_id={} turn_id={} agent_id={}",
                self.session_id,
                output.version,
                output.fingerprint,
                output.item_count,
                call.id,
                turn_id,
                self.agent_id
            ));
        }

        let output = outcome.output();
        let json = serde_json::to_string(output).map_err(|_error| ToolError::InternalError)?;
        Ok(ToolResult::new(call.id, json, false))
    }
}

/// Decide and, on `Poke`, append the synthetic user message and start its Turn.
///
/// Called after a Turn closes and its open-turn guards are dropped. Another
/// live Turn means "not now": the state is not consumed and no message is
/// written. There is no pending-input representation and no retry: when a
/// concurrent user `turn.start` wins the open-turn lease, the poke's start
/// fails and that failure is logged as a warn.
///
/// The future is type-erased because starting the poke Turn re-enters this
/// helper through the spawned turn task; the erasure keeps the `Send`
/// inference and the coroutine type finite.
pub(crate) fn maybe_follow_up<'a>(
    runtime: &'a Arc<crate::turn::TurnRuntime>,
    session: SessionId,
    reason: TurnEndReason,
    input_is_user: bool,
) -> Pin<Box<dyn Future<Output = ()> + Send + 'a>> {
    Box::pin(async move {
        if runtime.active.active(session).is_some() {
            return;
        }
        let decision = match runtime
            .todo
            .decide_follow_up(session, reason, input_is_user)
        {
            Ok(decision) => decision,
            Err(error) => {
                runtime.log.warn(&format!(
                    "todo.follow_up_failed session={session} error={error}"
                ));
                return;
            }
        };
        match decision {
            TodoFollowUp::Poke { message } => {
                let message = match SessionMessage::new(
                    runtime.ids.message_id(),
                    MessageRole::User,
                    vec![ContentBlock::Text { text: message }],
                    MessageSource {
                        producer: TODO_FOLLOW_UP_PRODUCER.into(),
                        form: None,
                    },
                    None,
                    false,
                    runtime.clock.now(),
                ) {
                    Ok(message) => message,
                    Err(error) => {
                        runtime.log.warn(&format!(
                            "todo.follow_up_message_invalid session={session} error={error}"
                        ));
                        return;
                    }
                };
                let handler = crate::turn::TurnStartHandler::new(Arc::clone(runtime));
                if let Err(error) = handler.start_follow_up(session, message).await {
                    runtime.log.warn(&format!(
                        "todo.follow_up_start_failed session={session} error={error}"
                    ));
                }
            }
            TodoFollowUp::Stop { notice } => {
                runtime.log.warn(&format!("{notice} session={session}"));
            }
            TodoFollowUp::None => {}
        }
    })
}

/// Builds a rejected-list tool result.
fn rejected_result(id: rsia_protocol::ToolCallId, rejected: &TodoRejected) -> ToolResult {
    ToolResult::new(id, rejection_json(rejected), true)
}
