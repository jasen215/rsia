//! Finalizing an assembled stream.

use super::parse::now_millis;
use super::{Block, PartialCall, StreamAssembler};
use rsia_extension::{Completion, FinishReason, ProviderError};
use rsia_protocol::{ContentBlock, MessageRole, MessageSource, SessionMessage, Timestamp};
use serde_json::Value;

/// One assembled call as a content block, or `None` when it must be dropped.
///
/// The whole drop rule lives here: a call without a name, or with arguments
/// that are neither empty nor valid JSON, is unusable. Empty arguments stay
/// legal and mean `{}` (spec 169 §4.1).
fn valid_call(call: &PartialCall) -> Option<ContentBlock> {
    let name = call.name.clone().filter(|name| !name.is_empty())?;
    let args = if call.args.is_empty() {
        Value::Object(serde_json::Map::new())
    } else {
        serde_json::from_str(&call.args).ok()?
    };
    Some(ContentBlock::ToolCall {
        id: call.id,
        name,
        args,
    })
}

/// The surviving calls as content blocks, in their original order.
fn keep_valid_calls(calls: &[PartialCall]) -> Vec<ContentBlock> {
    calls.iter().filter_map(valid_call).collect()
}

impl StreamAssembler {
    /// Whether the stream finished normally without any answer and zero output.
    /// Snapshot this before `finish` adds the mandatory empty-text placeholder.
    pub(crate) fn is_empty_stop(&self) -> bool {
        matches!(self.raw_finish.as_deref(), Some("stop" | "end_turn") | None)
            && self.usage.output_tokens == 0
            && self.blocks.is_empty()
            && keep_valid_calls(&self.calls).is_empty()
    }

    /// How many assembled tool calls fail validation and will be dropped.
    ///
    /// Read it before [`Self::finish`] consumes the assembler; it is the
    /// same rule [`Self::finish_cancelled`] applies.
    #[must_use]
    pub fn dropped_tool_calls(&self) -> u32 {
        let dropped = self
            .calls
            .iter()
            .filter(|call| valid_call(call).is_none())
            .count();
        u32::try_from(dropped).unwrap_or(u32::MAX)
    }

    /// Finalize the message and its metadata.
    ///
    /// A malformed tool call (no name, or arguments that are not valid JSON) is
    /// dropped on its own: it never fails the call, and its siblings survive.
    ///
    /// # Errors
    ///
    /// Returns `StreamInterrupted` for a truncated stream, or `StreamError` for
    /// a content-filter stop.
    pub fn finish(self, provider_id: &str, saw_done: bool) -> Result<Completion, ProviderError> {
        if self.ended_without_finish(saw_done) {
            return Err(ProviderError::StreamInterrupted);
        }
        let mut content: Vec<ContentBlock> = self
            .blocks
            .into_iter()
            .map(|block| match block {
                Block::Text(text) => ContentBlock::Text { text },
                Block::Reasoning(text) => ContentBlock::Reasoning {
                    text,
                    signature: None,
                },
            })
            .collect();
        let call_blocks = keep_valid_calls(&self.calls);
        let kept = call_blocks.len();
        content.extend(call_blocks);
        // `ToolCalls` now means "at least one usable call survives", so a round
        // whose calls were all malformed cannot claim it. It borrows `Length`
        // instead: the kernel routes `Length` through the existing bounded
        // `Continue(Length)` retry, which is a far smaller cost than turning
        // "the model said it would act and acted on nothing" into `Complete`
        // (spec 169 §4.2, §5.2).
        let reason = match self.raw_finish.as_deref() {
            Some("stop" | "end_turn") | None => {
                if self.raw_finish.is_none() && !self.calls.is_empty() {
                    if kept > 0 {
                        FinishReason::ToolCalls
                    } else {
                        FinishReason::Length
                    }
                } else {
                    FinishReason::Stop
                }
            }
            Some("length" | "max_tokens") => FinishReason::Length,
            Some("tool_calls" | "function_call") => {
                if kept > 0 {
                    FinishReason::ToolCalls
                } else {
                    FinishReason::Length
                }
            }
            Some("content_filter" | "safety") => return Err(ProviderError::StreamError),
            Some(_) => FinishReason::Stop,
        };
        // A round whose calls were all dropped has no text and no call, so it
        // still needs the placeholder: without it `SessionMessage::new` would
        // receive empty content.
        if !content
            .iter()
            .any(|block| matches!(block, ContentBlock::Text { .. }))
            && kept == 0
        {
            content.push(ContentBlock::Text {
                text: String::new(),
            });
        }
        let message = SessionMessage::new(
            self.message_id,
            MessageRole::Assistant,
            content,
            MessageSource {
                producer: format!("provider:{provider_id}"),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(now_millis()),
        )
        .map_err(|_| ProviderError::InternalError)?;
        let mut usage = self.usage;
        crate::usage::reconcile_usage(&mut usage);
        Ok(Completion::new(message, usage, reason))
    }

    /// Finalize a stream the consumer closed: keep whatever is valid, never
    /// fail on a half-received tool call.
    #[must_use]
    pub fn finish_cancelled(self, provider_id: &str) -> Completion {
        let had_text = self
            .blocks
            .iter()
            .any(|block| matches!(block, Block::Text(_)));
        let mut content: Vec<ContentBlock> = self
            .blocks
            .into_iter()
            .map(|block| match block {
                Block::Text(text) => ContentBlock::Text { text },
                Block::Reasoning(text) => ContentBlock::Reasoning {
                    text,
                    signature: None,
                },
            })
            .collect();
        let call_blocks = keep_valid_calls(&self.calls);
        let calls = call_blocks.len();
        content.extend(call_blocks);
        if !had_text && calls == 0 {
            content.push(ContentBlock::Text {
                text: String::new(),
            });
        }
        let message = SessionMessage::new(
            self.message_id,
            MessageRole::Assistant,
            content,
            MessageSource {
                producer: format!("provider:{provider_id}"),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(now_millis()),
        )
        .expect("an assistant message without a tool call id is legal");
        let mut usage = self.usage;
        crate::usage::reconcile_usage(&mut usage);
        Completion::new(message, usage, FinishReason::Cancelled)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rsia_core::config::Compat;
    use rsia_protocol::MessageId;

    #[test]
    fn malformed_empty_tool_stop_is_an_empty_completion() {
        let mut stream = StreamAssembler::new(Compat::default(), 1024, MessageId::new());
        stream.ingest(r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"","arguments":""}}]},"finish_reason":"stop"}]}"#).unwrap();
        assert!(
            stream.has_emitted_content(),
            "an empty tool fragment already reached the sink"
        );
        assert!(
            stream.is_empty_stop(),
            "raw={:?} output={} blocks={} valid_calls={}",
            stream.raw_finish,
            stream.usage.output_tokens,
            stream.blocks.len(),
            keep_valid_calls(&stream.calls).len()
        );
    }
}
