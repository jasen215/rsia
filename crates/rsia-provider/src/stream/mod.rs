//! Streamed chunk assembly (spec 32 §4.1-4.3, rules 13-20).
//!
//! This layer owns JSON frames, not bytes: `sse` decodes frames, this module
//! turns each `data` payload into text, reasoning, tool-call, and usage state,
//! and finally into one `Completion`.

mod finish;
mod parse;

use rsia_core::config::Compat;
use rsia_extension::{ProviderError, ToolCallDelta, Usage};
use rsia_protocol::{MessageId, ToolCallId};
use serde_json::Value;

use parse::{ParseFailure, parse_values, stream_error};

/// One delta the adapter should push into its sink.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Delta {
    /// Visible text.
    Text(String),
    /// Reasoning text.
    Reasoning(String),
    /// One tool-call fragment.
    ToolCall(ToolCallDelta),
}

/// What one decoded `data` payload produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ingest {
    /// Deltas to push, in order.
    Deltas(Vec<Delta>),
    /// `[DONE]`.
    Done,
    /// A valid but empty payload, or a partial JSON frame being buffered.
    Ignored,
}

#[derive(Debug)]
enum Block {
    Text(String),
    Reasoning(String),
}

struct PartialCall {
    index: u32,
    provider_id: Option<String>,
    id: ToolCallId,
    name: Option<String>,
    args: String,
}

/// The assembler for one provider response.
pub struct StreamAssembler {
    message_id: MessageId,
    compat: Compat,
    max_output_bytes: usize,
    output_bytes: usize,
    blocks: Vec<Block>,
    pushed_reasoning: String,
    calls: Vec<PartialCall>,
    usage: Usage,
    raw_finish: Option<String>,
    saw_tool_delta: bool,
    committed: bool,
    parse_failures: u8,
    pending_json: Option<String>,
    relevant_frame: Option<String>,
}

impl StreamAssembler {
    /// A fresh assembler for one response.
    #[must_use]
    pub fn new(compat: Compat, max_output_bytes: usize, message_id: MessageId) -> Self {
        Self {
            message_id,
            compat,
            max_output_bytes,
            output_bytes: 0,
            blocks: Vec::new(),
            pushed_reasoning: String::new(),
            calls: Vec::new(),
            usage: Usage::default(),
            raw_finish: None,
            saw_tool_delta: false,
            committed: false,
            parse_failures: 0,
            pending_json: None,
            relevant_frame: None,
        }
    }

    /// Ingest one non-`[DONE]` frame payload.
    ///
    /// # Errors
    ///
    /// Returns `StreamError` for an upstream error frame, `DecodeError` for
    /// three consecutive parse failures or a frame over the byte ceiling, and
    /// `OutputCap` when the accumulated output passes its ceiling.
    pub fn ingest(&mut self, data: &str) -> Result<Ingest, ProviderError> {
        if data.trim() == "[DONE]" {
            return Ok(Ingest::Done);
        }
        let payload = match self.pending_json.take() {
            Some(prefix) => format!("{prefix}{data}"),
            None => data.to_string(),
        };
        if payload.trim().is_empty() {
            return Ok(Ingest::Ignored);
        }
        let values = match parse_values(&payload) {
            Ok(values) => {
                self.parse_failures = 0;
                self.relevant_frame = None;
                values
            }
            Err(ParseFailure::Partial) => {
                self.note_frame(&payload);
                if payload.len() > rsia_core::sse::MAX_EVENT_BYTES {
                    return Err(ProviderError::DecodeError);
                }
                self.pending_json = Some(payload);
                return Ok(Ingest::Ignored);
            }
            Err(ParseFailure::Invalid) => {
                self.note_frame(&payload);
                self.parse_failures = self.parse_failures.saturating_add(1);
                if self.parse_failures >= 3 {
                    return Err(ProviderError::DecodeError);
                }
                return Ok(Ingest::Ignored);
            }
        };
        let mut deltas = Vec::new();
        for value in values {
            self.ingest_value(&value, &payload, &mut deltas)?;
        }
        self.account_output(&deltas)?;
        if deltas.is_empty() {
            Ok(Ingest::Ignored)
        } else {
            Ok(Ingest::Deltas(deltas))
        }
    }

    /// Whether a finish reason has been seen.
    #[must_use]
    pub fn saw_finish_reason(&self) -> bool {
        self.raw_finish.is_some()
    }

    /// Whether any tool-call fragment has been seen.
    #[must_use]
    pub fn saw_tool_delta(&self) -> bool {
        self.saw_tool_delta
    }

    /// Whether any text, reasoning, or tool-call field has been observed.
    ///
    /// This is the p172 commit boundary: the same "the model has started
    /// answering" signal that p124 rule 4 derives from the sink, computed on
    /// the frame instead. An empty string counts; a role-only or usage-only
    /// frame does not.
    #[must_use]
    pub fn has_committed_content(&self) -> bool {
        self.committed
    }

    /// The consecutive parse failures still counted at the end of the call.
    #[must_use]
    pub fn parse_failures(&self) -> u32 {
        u32::from(self.parse_failures)
    }

    /// The most recent frame that explains a stream failure, truncated to the
    /// diagnostic excerpt ceiling (spec 174 §4.1).
    #[must_use]
    pub fn last_relevant_frame(&self) -> Option<&str> {
        self.relevant_frame.as_deref()
    }

    /// The raw finish reason, when a frame reported one.
    #[must_use]
    pub fn finish_reason(&self) -> Option<&str> {
        self.raw_finish.as_deref()
    }

    /// Whether an EOF without `[DONE]` and without a finish reason is a
    /// truncation.
    #[must_use]
    pub fn ended_without_finish(&self, saw_done: bool) -> bool {
        !saw_done && self.raw_finish.is_none()
    }

    fn ingest_value(
        &mut self,
        value: &Value,
        payload: &str,
        deltas: &mut Vec<Delta>,
    ) -> Result<(), ProviderError> {
        if let Some(error) = value.get("error").filter(|error| !error.is_null()) {
            self.note_frame(payload);
            return Err(stream_error(error));
        }
        if value.get("type").and_then(Value::as_str) == Some("error") {
            self.note_frame(payload);
            return Err(stream_error(value));
        }
        if let Some(usage) = value.get("usage").filter(|usage| !usage.is_null()) {
            self.note_usage(usage, payload)?;
        }
        let Some(choice) = value
            .get("choices")
            .and_then(Value::as_array)
            .and_then(|choices| choices.first())
        else {
            return Ok(());
        };
        if let Some(usage) = choice.get("usage").filter(|usage| !usage.is_null()) {
            self.note_usage(usage, payload)?;
        }
        if let Some(reason) = choice
            .get("finish_reason")
            .and_then(Value::as_str)
            .filter(|reason| !reason.is_empty())
        {
            self.raw_finish = Some(reason.to_string());
        }
        let Some(delta) = choice.get("delta").and_then(Value::as_object) else {
            return Ok(());
        };
        let content_field = delta.get("content").and_then(Value::as_str);
        let reasoning_field = ["reasoning_content", "reasoning", "reasoning_text"]
            .iter()
            .find_map(|key| delta.get(*key).and_then(Value::as_str));
        let tool_calls = delta.get("tool_calls").and_then(Value::as_array);
        if content_field.is_some()
            || reasoning_field.is_some()
            || tool_calls.is_some_and(|calls| !calls.is_empty())
        {
            self.committed = true;
        }
        if let Some(text) = content_field
            && !text.is_empty()
        {
            self.push_text(text, deltas);
        }
        let reasoning = reasoning_field.filter(|text| !text.is_empty());
        if let Some(reasoning) = reasoning {
            self.push_reasoning(reasoning, deltas);
        }
        if let Some(calls) = tool_calls {
            for (position, call) in calls.iter().enumerate() {
                self.push_tool_call(position, call, deltas);
            }
        }
        Ok(())
    }

    fn push_text(&mut self, text: &str, deltas: &mut Vec<Delta>) {
        // A gateway may flush the tail of a reasoning stream after the first
        // content token. Appending to the message's text block keeps one
        // visible answer from being split at that seam; the arrival order
        // stays in `deltas`, which is what a streaming client renders.
        match self.blocks.iter_mut().find_map(|block| match block {
            Block::Text(existing) => Some(existing),
            Block::Reasoning(_) => None,
        }) {
            Some(existing) => existing.push_str(text),
            None => self.blocks.push(Block::Text(text.to_string())),
        }
        deltas.push(Delta::Text(text.to_string()));
    }

    fn push_reasoning(&mut self, reasoning: &str, deltas: &mut Vec<Delta>) {
        let push = if self.compat.cumulative_reasoning {
            if let Some(suffix) = reasoning.strip_prefix(self.pushed_reasoning.as_str()) {
                suffix.to_string()
            } else {
                reasoning.to_string()
            }
        } else {
            reasoning.to_string()
        };
        if push.is_empty() {
            return;
        }
        self.pushed_reasoning.push_str(&push);
        match self.blocks.last_mut() {
            Some(Block::Reasoning(existing)) => existing.push_str(&push),
            _ => self.blocks.push(Block::Reasoning(push.clone())),
        }
        deltas.push(Delta::Reasoning(push));
    }

    fn push_tool_call(&mut self, position: usize, call: &Value, deltas: &mut Vec<Delta>) {
        let index = call
            .get("index")
            .and_then(Value::as_u64)
            .and_then(|index| u32::try_from(index).ok())
            .unwrap_or_else(|| u32::try_from(position).unwrap_or(u32::MAX));
        let provider_id = call
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| !id.is_empty())
            .map(str::to_string);
        let function = call.get("function");
        let name = function
            .and_then(|function| function.get("name"))
            .and_then(Value::as_str)
            .filter(|name| !name.is_empty())
            .map(str::to_string);
        let arguments = function.and_then(|function| function.get("arguments"));
        let fragment = match arguments {
            Some(Value::String(text)) => text.clone(),
            Some(Value::Null) | None => String::new(),
            Some(value) => serde_json::to_string(value).expect("JSON values serialize"),
        };
        let existing = self.calls.iter().rposition(|candidate| {
            candidate.index == index
                && match (&provider_id, &candidate.provider_id) {
                    (None, _) => true,
                    (Some(_), None) => true,
                    (Some(incoming), Some(current)) => incoming == current,
                }
        });
        match existing {
            Some(position) => {
                let candidate = &mut self.calls[position];
                if candidate.provider_id.is_none() {
                    candidate.provider_id = provider_id.clone();
                }
                if candidate.name.is_none() {
                    candidate.name = name;
                }
                candidate.args.push_str(&fragment);
                if !fragment.is_empty() {
                    deltas.push(Delta::ToolCall(ToolCallDelta {
                        index,
                        id: None,
                        name: None,
                        arguments_delta: fragment,
                    }));
                }
            }
            None => {
                let id = ToolCallId::new();
                self.calls.push(PartialCall {
                    index,
                    provider_id,
                    id,
                    name: name.clone(),
                    args: fragment.clone(),
                });
                self.saw_tool_delta = true;
                deltas.push(Delta::ToolCall(ToolCallDelta {
                    index,
                    id: Some(id.to_string()),
                    name,
                    arguments_delta: fragment,
                }));
            }
        }
    }

    fn read_usage(&mut self, usage: &Value) -> Result<(), ProviderError> {
        let parsed = crate::usage::normalize_usage(usage)?;
        if parsed.input_tokens != 0 {
            self.usage.input_tokens = parsed.input_tokens;
        }
        if parsed.output_tokens != 0 {
            self.usage.output_tokens = parsed.output_tokens;
        }
        if parsed.prompt_tokens_total.is_some() {
            self.usage.prompt_tokens_total = parsed.prompt_tokens_total;
        }
        if parsed.cache_read_tokens.is_some() {
            self.usage.cache_read_tokens = parsed.cache_read_tokens;
        }
        if parsed.cache_write_tokens.is_some() {
            self.usage.cache_write_tokens = parsed.cache_write_tokens;
        }
        Ok(())
    }

    /// Normalizes one usage object, keeping the frame as failure evidence.
    fn note_usage(&mut self, usage: &Value, payload: &str) -> Result<(), ProviderError> {
        if let Err(error) = self.read_usage(usage) {
            self.note_frame(payload);
            return Err(error);
        }
        Ok(())
    }

    fn account_output(&mut self, deltas: &[Delta]) -> Result<(), ProviderError> {
        let bytes: usize = deltas
            .iter()
            .map(|delta| match delta {
                Delta::Text(text) | Delta::Reasoning(text) => text.len(),
                Delta::ToolCall(call) => call.arguments_delta.len(),
            })
            .sum();
        let total = self.output_bytes.saturating_add(bytes);
        if total > self.max_output_bytes {
            return Err(ProviderError::OutputCap);
        }
        self.output_bytes = total;
        Ok(())
    }

    /// Keeps the most recent frame that explains a failure, truncated to the
    /// diagnostic excerpt ceiling. A later frame replaces it (spec 174 R3).
    fn note_frame(&mut self, payload: &str) {
        self.relevant_frame = Some(crate::exchange::truncate_excerpt(payload));
    }
}
