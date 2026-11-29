//! Classification of a completed provider call (spec 38.1 §3.2, §3.3).
//!
//! A call that reports `Length`, or that returns no visible text at all, is not
//! a finished turn. The turn loop asks this module what to do next: continue in
//! the same turn with a fixed prompt, or fail with a stable code once the
//! continuation budget is spent. Everything here is pure.

use rsia_extension::FinishReason;
use rsia_protocol::ErrorCode;

/// The prompt appended after a completion cut off by the output limit.
pub const LENGTH_CONTINUATION: &str = "[System reminder: the previous response was cut off by the output limit (finish_reason: length). Continue exactly where you left off. Do not repeat completed text. If the next step is a tool call, emit the tool call now. Break the remaining work into smaller pieces.]";

/// The prompt appended after a completion with no visible answer.
pub const EMPTY_VISIBLE_CONTINUATION: &str = "[System reminder: the previous response contained only internal reasoning and no visible answer or tool call. Stop reasoning and produce the final answer now, or emit the tool call you planned. Break the remaining work into smaller pieces.]";

/// How many `Length` continuations one turn may spend.
pub const MAX_LENGTH_CONTINUATIONS: u8 = 3;

/// How many empty-visible continuations one turn may spend.
pub const MAX_EMPTY_CONTINUATIONS: u8 = 2;

/// Which continuation budget a completion charges.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationCounter {
    /// A completion cut off by the output limit.
    Length,
    /// A completion with no visible answer.
    Empty,
}

impl ContinuationCounter {
    /// The number of continuations this counter allows in one turn.
    pub const fn limit(self) -> u8 {
        match self {
            Self::Length => MAX_LENGTH_CONTINUATIONS,
            Self::Empty => MAX_EMPTY_CONTINUATIONS,
        }
    }

    /// The failure code used when this counter is exhausted.
    pub const fn failure_code(self) -> ErrorCode {
        match self {
            Self::Length => ErrorCode::ProviderOutputIncomplete,
            Self::Empty => ErrorCode::ProviderEmptyCompletion,
        }
    }
}

/// Which instruction the next request carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ContinuationPrompt {
    /// Ask the model to resume a truncated answer.
    Length,
    /// Ask the model to stop reasoning and answer.
    Empty,
}

impl ContinuationPrompt {
    /// The exact prompt text appended to the next request.
    pub const fn text(self) -> &'static str {
        match self {
            Self::Length => LENGTH_CONTINUATION,
            Self::Empty => EMPTY_VISIBLE_CONTINUATION,
        }
    }
}

/// One continuation decision: the budget it charges and the prompt it appends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Continuation {
    /// Which budget this continuation charges.
    pub counter: ContinuationCounter,
    /// Which prompt the next request appends.
    pub prompt: ContinuationPrompt,
}

/// What the turn loop should do after one provider call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompletionClass {
    /// The call produced tool calls; the tool-round path handles it.
    ToolRound,
    /// The call was cancelled; the turn ends cancelled.
    Cancelled,
    /// The call produced a visible answer; the turn completes.
    Complete,
    /// Continue the turn with another call carrying the given prompt.
    Continue(Continuation),
    /// The output limit was already spent; the turn fails incomplete.
    FailIncomplete,
}

/// Count the characters that survive trimming, so whitespace-only output counts
/// as no visible answer.
pub fn visible_chars(text: &str) -> usize {
    text.trim().chars().count()
}

/// Classify one completed provider call (spec 38.1 §3.2).
///
/// `output_tokens` is `Some` only when the provider reported usage; `cap` is the
/// model's configured output budget. A reported output at or above the cap means
/// the next call would hit the same wall, so it fails instead of continuing.
pub fn classify_completion(
    finish_reason: FinishReason,
    has_tool_calls: bool,
    visible_char_count: usize,
    output_tokens: Option<u64>,
    cap: u64,
) -> CompletionClass {
    match finish_reason {
        FinishReason::Cancelled => CompletionClass::Cancelled,
        FinishReason::ToolCalls => CompletionClass::ToolRound,
        FinishReason::Stop | FinishReason::Length if has_tool_calls => CompletionClass::ToolRound,
        FinishReason::Stop if visible_char_count == 0 => CompletionClass::Continue(Continuation {
            counter: ContinuationCounter::Empty,
            prompt: ContinuationPrompt::Empty,
        }),
        FinishReason::Stop => CompletionClass::Complete,
        FinishReason::Length if visible_char_count == 0 => {
            CompletionClass::Continue(Continuation {
                counter: ContinuationCounter::Length,
                prompt: ContinuationPrompt::Empty,
            })
        }
        FinishReason::Length => {
            if output_tokens.is_none_or(|tokens| tokens < cap) {
                CompletionClass::Continue(Continuation {
                    counter: ContinuationCounter::Length,
                    prompt: ContinuationPrompt::Length,
                })
            } else {
                CompletionClass::FailIncomplete
            }
        }
    }
}
