//! A scripted [`Provider`] for tests.

use std::collections::VecDeque;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, FinishReason, Provider, ProviderError,
    ProviderId, SeamFuture, SinkClosed, ToolCall, ToolCallDelta, Usage,
};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};

/// One scripted provider turn.
#[derive(Debug, Clone, PartialEq)]
pub enum ScriptedTurn {
    /// Stream text in chunks, optionally pausing between chunks.
    Text {
        /// Text fragments, pushed in order.
        chunks: Vec<String>,
        /// Pause between fragments.
        delay: Option<Duration>,
    },
    /// Stream tool-call fragments and finish with a tool-call message.
    ToolCalls(Vec<ToolCall>),
    /// Stream tool-call fragments and finish with the given reason.
    ///
    /// A provider may report `length` together with a partial set of calls, so
    /// tests can prove the daemon executes none of them.
    ToolCallsWithFinish {
        /// Calls emitted before the finish.
        calls: Vec<ToolCall>,
        /// The finish reason the completion reports.
        finish_reason: FinishReason,
        /// Token usage the completion reports.
        usage: Usage,
    },
    /// Return a provider error without touching the sink.
    Error(ProviderError),
    /// Stream text fragments, then return an error.
    ///
    /// The fragments reach the sink before the error, so a caller observes a
    /// partially streamed turn (p38 mid-stream failure paths).
    TextThenError {
        /// Text fragments, pushed in order.
        chunks: Vec<String>,
        /// The error returned after the last fragment.
        error: ProviderError,
    },
    /// Stream one tool-call fragment, then return an error.
    ///
    /// A tool-call delta counts as model-visible output, so the routing layer
    /// must not switch candidates after it (p124 AC-2).
    ToolCallThenError {
        /// The fragment pushed before the error.
        call: ToolCall,
        /// The error returned after the fragment.
        error: ProviderError,
    },
    /// Stream text fragments, then stay pending until the call is cancelled.
    TextThenHang {
        /// Text fragments, pushed in order.
        chunks: Vec<String>,
    },
    /// Stream text fragments and report the given token usage.
    TextWithUsage {
        /// Text fragments, pushed in order.
        chunks: Vec<String>,
        /// Token counts reported for the completion.
        usage: Usage,
    },
    /// Stream text fragments and report the given usage and finish reason.
    TextWithFinish {
        /// Text fragments, pushed in order.
        chunks: Vec<String>,
        /// The finish reason the completion reports.
        finish_reason: FinishReason,
        /// Token counts reported for the completion.
        usage: Usage,
    },
    /// Stay pending until the call is cancelled.
    Hang,
}

/// Options for [`ScriptedProvider`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScriptedOptions {
    /// Re-serve the last successful turn after the script runs out.
    pub repeat_last: bool,
}

/// How one provider call ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CallOutcome {
    /// The call returned a completion.
    Completed,
    /// The call returned an error.
    Failed(ProviderError),
    /// The script was exhausted.
    Exhausted,
}

/// A redacted record of one provider call.
#[derive(Debug, Clone, PartialEq)]
pub struct CallRecord {
    /// Zero-based call index.
    pub index: usize,
    /// Requested model.
    pub model: String,
    /// Number of messages in the request.
    pub message_count: usize,
    /// Tool ids visible to the model.
    pub tool_ids: Vec<String>,
    /// Output token ceiling.
    pub max_output_tokens: u64,
    /// Wall-clock budget passed to the call, in milliseconds.
    pub timeout_ms: u64,
    /// Turn the call belongs to.
    pub turn_id: Option<rsia_protocol::TurnId>,
    /// The message id the request asked the completion to carry.
    pub message_id: Option<MessageId>,
    /// Role of the first request message, when the request was not empty.
    pub first_role: Option<MessageRole>,
    /// The exact messages the request carried, in send order.
    pub messages: Vec<SessionMessage>,
    /// How the call ended.
    pub outcome: CallOutcome,
}

struct State {
    turns: VecDeque<ScriptedTurn>,
    last_served: Option<ScriptedTurn>,
    calls: Vec<CallRecord>,
}

/// A provider that replays a fixed script and records every call.
pub struct ScriptedProvider {
    state: Mutex<State>,
    options: ScriptedOptions,
    exhausted: AtomicBool,
}

impl ScriptedProvider {
    /// Creates a provider with the default options.
    #[must_use]
    pub fn new(turns: Vec<ScriptedTurn>) -> Self {
        Self::with_options(turns, ScriptedOptions::default())
    }

    /// Creates a provider with explicit options.
    #[must_use]
    pub fn with_options(turns: Vec<ScriptedTurn>, options: ScriptedOptions) -> Self {
        Self {
            state: Mutex::new(State {
                turns: turns.into(),
                last_served: None,
                calls: Vec::new(),
            }),
            options,
            exhausted: AtomicBool::new(false),
        }
    }

    /// Returns a snapshot of every call, in order.
    #[must_use]
    pub fn calls(&self) -> Vec<CallRecord> {
        lock(&self.state).calls.clone()
    }

    /// Asserts the number of calls.
    ///
    /// # Panics
    ///
    /// Panics when the actual count differs.
    pub fn assert_call_count(&self, expected: usize) {
        let actual = lock(&self.state).calls.len();
        assert_eq!(actual, expected, "expected {expected} provider calls");
    }

    /// Asserts the whole script was consumed without exhausting it.
    ///
    /// # Panics
    ///
    /// Panics when turns remain or the provider was exhausted.
    pub fn assert_script_consumed(&self) {
        let state = lock(&self.state);
        assert!(
            state.turns.is_empty(),
            "{} scripted turn(s) were never consumed",
            state.turns.len()
        );
        assert!(
            !self.exhausted.load(Ordering::Acquire),
            "the script was exhausted; add turns or set repeat_last"
        );
    }

    /// Whether a call hit the end of the script.
    #[must_use]
    pub fn exhausted(&self) -> bool {
        self.exhausted.load(Ordering::Acquire)
    }

    fn next_turn(&self) -> Option<ScriptedTurn> {
        let mut state = lock(&self.state);
        if let Some(turn) = state.turns.pop_front() {
            state.last_served = Some(turn.clone());
            Some(turn)
        } else if self.options.repeat_last {
            state.last_served.clone()
        } else {
            None
        }
    }

    async fn run(
        &self,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
        message_id: MessageId,
    ) -> (Result<Completion, ProviderError>, CallOutcome) {
        if ctx.cancel.is_cancelled() {
            return (
                Err(ProviderError::Aborted),
                CallOutcome::Failed(ProviderError::Aborted),
            );
        }

        let Some(turn) = self.next_turn() else {
            self.exhausted.store(true, Ordering::Release);
            return (Err(ProviderError::InternalError), CallOutcome::Exhausted);
        };

        match turn {
            ScriptedTurn::Text { chunks, delay } => {
                self.run_text(
                    sink,
                    ctx,
                    message_id,
                    chunks,
                    delay,
                    Usage::default(),
                    FinishReason::Stop,
                )
                .await
            }
            ScriptedTurn::ToolCalls(calls) => self.run_tools(
                sink,
                ctx,
                message_id,
                calls,
                FinishReason::ToolCalls,
                Usage::default(),
            ),
            ScriptedTurn::ToolCallsWithFinish {
                calls,
                finish_reason,
                usage,
            } => self.run_tools(sink, ctx, message_id, calls, finish_reason, usage),
            ScriptedTurn::Error(error) => (Err(error.clone()), CallOutcome::Failed(error)),
            ScriptedTurn::TextThenError { chunks, error } => {
                let (result, outcome) = self
                    .run_text(
                        sink,
                        ctx,
                        message_id,
                        chunks,
                        None,
                        Usage::default(),
                        FinishReason::Stop,
                    )
                    .await;
                match result {
                    Err(error) => (Err(error), outcome),
                    Ok(_) => (Err(error.clone()), CallOutcome::Failed(error)),
                }
            }
            ScriptedTurn::ToolCallThenError { call, error } => {
                let delta = ToolCallDelta {
                    index: 0,
                    id: Some(call.id.to_string()),
                    name: Some(call.tool_id.as_str().to_string()),
                    arguments_delta: call.args.to_string(),
                };
                match sink.tool_call(&delta) {
                    Ok(()) => (Err(error.clone()), CallOutcome::Failed(error)),
                    Err(_) => (
                        Err(ProviderError::Aborted),
                        CallOutcome::Failed(ProviderError::Aborted),
                    ),
                }
            }
            ScriptedTurn::TextThenHang { chunks } => {
                let (result, outcome) = self
                    .run_text(
                        sink,
                        ctx,
                        message_id,
                        chunks,
                        None,
                        Usage::default(),
                        FinishReason::Stop,
                    )
                    .await;
                match result {
                    Ok(completion) if completion.finish_reason != FinishReason::Cancelled => {
                        ctx.cancel.cancelled().await;
                        (
                            Err(ProviderError::Aborted),
                            CallOutcome::Failed(ProviderError::Aborted),
                        )
                    }
                    Ok(completion) => (Ok(completion), outcome),
                    Err(error) => (Err(error), outcome),
                }
            }
            ScriptedTurn::TextWithUsage { chunks, usage } => {
                self.run_text(
                    sink,
                    ctx,
                    message_id,
                    chunks,
                    None,
                    usage,
                    FinishReason::Stop,
                )
                .await
            }
            ScriptedTurn::TextWithFinish {
                chunks,
                finish_reason,
                usage,
            } => {
                self.run_text(sink, ctx, message_id, chunks, None, usage, finish_reason)
                    .await
            }
            ScriptedTurn::Hang => {
                ctx.cancel.cancelled().await;
                (
                    Err(ProviderError::Aborted),
                    CallOutcome::Failed(ProviderError::Aborted),
                )
            }
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one scripted call is exactly these seven values"
    )]
    async fn run_text(
        &self,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
        message_id: MessageId,
        chunks: Vec<String>,
        delay: Option<Duration>,
        usage: Usage,
        finish_reason: FinishReason,
    ) -> (Result<Completion, ProviderError>, CallOutcome) {
        let mut text = String::new();
        let last = chunks.len().saturating_sub(1);
        for (index, chunk) in chunks.into_iter().enumerate() {
            if ctx.cancel.is_cancelled() {
                return (
                    Err(ProviderError::Aborted),
                    CallOutcome::Failed(ProviderError::Aborted),
                );
            }
            match sink.text(&chunk) {
                Ok(()) => text.push_str(&chunk),
                Err(SinkClosed::Cancelled) => {
                    return (
                        Err(ProviderError::Aborted),
                        CallOutcome::Failed(ProviderError::Aborted),
                    );
                }
                Err(SinkClosed::Closed) => {
                    return (
                        Ok(completion(
                            message_id,
                            vec![ContentBlock::Text { text }],
                            usage,
                            FinishReason::Cancelled,
                        )),
                        CallOutcome::Completed,
                    );
                }
                Err(_) => {
                    return (
                        Err(ProviderError::Aborted),
                        CallOutcome::Failed(ProviderError::Aborted),
                    );
                }
            }
            if index != last
                && let Some(delay) = delay
                && sleep_or_cancel(delay, ctx).await
            {
                return (
                    Err(ProviderError::Aborted),
                    CallOutcome::Failed(ProviderError::Aborted),
                );
            }
        }
        (
            Ok(completion(
                message_id,
                vec![ContentBlock::Text { text }],
                usage,
                finish_reason,
            )),
            CallOutcome::Completed,
        )
    }

    fn run_tools(
        &self,
        sink: &dyn DeltaSink,
        ctx: &CallCtx<'_>,
        message_id: MessageId,
        calls: Vec<ToolCall>,
        finish_reason: FinishReason,
        usage: Usage,
    ) -> (Result<Completion, ProviderError>, CallOutcome) {
        let mut blocks = Vec::with_capacity(calls.len());
        for (index, call) in calls.into_iter().enumerate() {
            if ctx.cancel.is_cancelled() {
                return (
                    Err(ProviderError::Aborted),
                    CallOutcome::Failed(ProviderError::Aborted),
                );
            }
            let delta = ToolCallDelta {
                index: u32::try_from(index).unwrap_or(u32::MAX),
                id: Some(call.id.to_string()),
                name: Some(call.tool_id.as_str().to_string()),
                arguments_delta: call.args.to_string(),
            };
            match sink.tool_call(&delta) {
                Ok(()) => {}
                Err(SinkClosed::Cancelled) => {
                    return (
                        Err(ProviderError::Aborted),
                        CallOutcome::Failed(ProviderError::Aborted),
                    );
                }
                Err(SinkClosed::Closed) => {
                    return (
                        Ok(completion(
                            message_id,
                            blocks,
                            Usage::default(),
                            FinishReason::Cancelled,
                        )),
                        CallOutcome::Completed,
                    );
                }
                Err(_) => {
                    return (
                        Err(ProviderError::Aborted),
                        CallOutcome::Failed(ProviderError::Aborted),
                    );
                }
            }
            blocks.push(ContentBlock::ToolCall {
                id: call.id,
                name: call.tool_id.as_str().to_string(),
                args: call.args,
            });
        }
        (
            Ok(completion(message_id, blocks, usage, finish_reason)),
            CallOutcome::Completed,
        )
    }
}

impl Provider for ScriptedProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new("scripted").expect("static provider id is non-empty")
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        let record = CallRecord {
            index: 0,
            model: req.model.clone(),
            message_count: req.messages.len(),
            tool_ids: req
                .tools
                .iter()
                .map(|tool| tool.id.as_str().to_string())
                .collect(),
            max_output_tokens: req.max_output_tokens,
            timeout_ms: ctx.limits.timeout_ms,
            turn_id: ctx.turn_id,
            message_id: req.message_id,
            first_role: req.messages.first().map(|message| message.role),
            messages: req.messages.clone(),
            outcome: CallOutcome::Completed,
        };

        Box::pin(async move {
            let Some(message_id) = record.message_id else {
                let outcome = CallOutcome::Failed(ProviderError::InternalError);
                let mut state = lock(&self.state);
                let index = state.calls.len();
                state.calls.push(CallRecord {
                    index,
                    outcome,
                    ..record
                });
                return Err(ProviderError::InternalError);
            };
            let (result, outcome) = self.run(sink, ctx, message_id).await;
            let mut state = lock(&self.state);
            let index = state.calls.len();
            state.calls.push(CallRecord {
                index,
                outcome,
                ..record
            });
            result
        })
    }
}

fn completion(
    message_id: MessageId,
    blocks: Vec<ContentBlock>,
    usage: Usage,
    finish_reason: FinishReason,
) -> Completion {
    let message = SessionMessage::new(
        message_id,
        MessageRole::Assistant,
        blocks,
        MessageSource {
            producer: "rsia-testkit".to_string(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(0),
    )
    .expect("assistant message is valid");
    Completion::new(message, usage, finish_reason)
}

/// Returns `true` when the delay was interrupted by cancellation.
async fn sleep_or_cancel(delay: Duration, ctx: &CallCtx<'_>) -> bool {
    tokio::select! {
        () = tokio::time::sleep(delay) => false,
        () = ctx.cancel.cancelled() => true,
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
