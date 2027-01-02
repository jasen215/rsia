//! A provider that replays a fixed response sequence, and an input queue.
//!
//! `SequenceProvider` lets one turn observe several model calls with a different
//! answer each: a truncated answer, then a continuation, then a stop. It records
//! every request so a test can assert on the exact injected prompt.
//! `SequenceInputs` is the queued-input port with a deterministic drain order.

use std::collections::VecDeque;
use std::sync::Mutex;

use rsia_core::turn::{AbortCause, AbortCell};
use rsia_extension::{
    CallCtx, Completion, CompletionRequest, DeltaSink, FinishReason, Provider, ProviderError,
    ProviderId, SeamFuture, Usage,
};
use rsia_protocol::{ContentBlock, MessageRole, MessageSource, SessionMessage, Timestamp};
use rsia_runtime::TurnInputs;

/// One scripted model call.
#[derive(Debug, Clone)]
pub struct SequenceResponse {
    /// Text pushed through the sink before the completion returns.
    pub streamed: String,
    /// The visible text of the assembled completion.
    pub completion: String,
    /// Reasoning pushed before the visible text, when present.
    pub reasoning: Option<String>,
    /// The finish reason the completion reports.
    pub finish_reason: FinishReason,
    /// Token counts the completion reports; `None` reports no usage.
    pub usage: Option<Usage>,
    /// Raise this cause after streaming, before returning the completion.
    pub raise_after: Option<AbortCause>,
}

impl SequenceResponse {
    /// A plain visible answer that stops naturally.
    #[must_use]
    pub fn text(text: &str) -> Self {
        Self {
            streamed: text.to_owned(),
            completion: text.to_owned(),
            reasoning: None,
            finish_reason: FinishReason::Stop,
            usage: None,
            raise_after: None,
        }
    }
}

/// A provider that serves one [`SequenceResponse`] per call and records every
/// request.
pub struct SequenceProvider {
    responses: Mutex<VecDeque<SequenceResponse>>,
    requests: Mutex<Vec<CompletionRequest>>,
    abort: Option<AbortCell>,
}

impl SequenceProvider {
    /// A provider that serves `responses` in order.
    #[must_use]
    pub fn new(responses: Vec<SequenceResponse>) -> Self {
        Self {
            responses: Mutex::new(responses.into()),
            requests: Mutex::new(Vec::new()),
            abort: None,
        }
    }

    /// Raise `cause` through `abort` after a response that names one.
    #[must_use]
    pub fn with_abort(mut self, abort: AbortCell) -> Self {
        self.abort = Some(abort);
        self
    }

    /// How many calls were served.
    #[must_use]
    pub fn calls(&self) -> usize {
        self.requests
            .lock()
            .expect("the sequence provider request mutex is not poisoned")
            .len()
    }

    /// Every request, in call order.
    #[must_use]
    pub fn requests(&self) -> Vec<CompletionRequest> {
        self.requests
            .lock()
            .expect("the sequence provider request mutex is not poisoned")
            .clone()
    }
}

impl Provider for SequenceProvider {
    fn id(&self) -> ProviderId {
        ProviderId::new("sequence").expect("the sequence provider id is not empty")
    }

    fn complete<'a>(
        &'a self,
        req: CompletionRequest,
        sink: &'a dyn DeltaSink,
        _ctx: &'a CallCtx<'_>,
    ) -> SeamFuture<'a, Result<Completion, ProviderError>> {
        Box::pin(async move {
            self.requests
                .lock()
                .expect("the sequence provider request mutex is not poisoned")
                .push(req.clone());
            let response = self
                .responses
                .lock()
                .expect("the sequence provider response mutex is not poisoned")
                .pop_front()
                .ok_or(ProviderError::InternalError)?;

            if let Some(reasoning) = &response.reasoning {
                let _ = sink.reasoning(reasoning);
            }
            if !response.streamed.is_empty() {
                let _ = sink.text(&response.streamed);
            }
            if let Some(cause) = response.raise_after
                && let Some(abort) = &self.abort
            {
                abort.raise(cause);
            }

            let mut content = Vec::with_capacity(2);
            if let Some(reasoning) = response.reasoning {
                content.push(ContentBlock::Reasoning {
                    text: reasoning,
                    signature: None,
                });
            }
            content.push(ContentBlock::Text {
                text: response.completion,
            });
            let message_id = req.message_id.unwrap_or_default();
            let message = SessionMessage::new(
                message_id,
                MessageRole::Assistant,
                content,
                MessageSource {
                    producer: "provider:sequence".to_owned(),
                    form: None,
                },
                None,
                false,
                Timestamp::from_millis(0),
            )
            .map_err(|_| ProviderError::InternalError)?;

            Ok(Completion::new(
                message,
                response.usage.unwrap_or_default(),
                response.finish_reason,
            ))
        })
    }
}

/// A `TurnInputs` port backed by a fixed queue.
#[derive(Debug)]
pub struct SequenceInputs {
    pending: Mutex<VecDeque<SessionMessage>>,
}

impl SequenceInputs {
    /// A port holding `messages` in submission order.
    #[must_use]
    pub fn new(messages: Vec<SessionMessage>) -> Self {
        Self {
            pending: Mutex::new(messages.into()),
        }
    }
}

impl TurnInputs for SequenceInputs {
    fn take_pending(&self) -> Vec<SessionMessage> {
        self.pending
            .lock()
            .expect("the sequence inputs mutex is not poisoned")
            .drain(..)
            .collect()
    }

    fn restore(&self, messages: Vec<SessionMessage>) {
        let mut pending = self
            .pending
            .lock()
            .expect("the sequence inputs mutex is not poisoned");
        for message in messages.into_iter().rev() {
            pending.push_front(message);
        }
    }
}
