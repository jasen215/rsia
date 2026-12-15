#![allow(dead_code, unused_imports)]
//! Classification of truncated and empty completions (spec 38.1 §3.2, §3.3).

use rsia_core::turn::{
    CompletionClass, Continuation, ContinuationCounter, ContinuationPrompt,
    EMPTY_VISIBLE_CONTINUATION, LENGTH_CONTINUATION, MAX_EMPTY_CONTINUATIONS,
    MAX_LENGTH_CONTINUATIONS, classify_completion, visible_chars,
};
use rsia_extension::FinishReason;
use rsia_protocol::ErrorCode;

#[test]
fn classification_table_matches_the_spec() {
    assert_eq!(
        classify_completion(FinishReason::ToolCalls, true, 5, None, 4096),
        CompletionClass::ToolRound
    );
    assert_eq!(
        classify_completion(FinishReason::ToolCalls, false, 5, None, 4096),
        CompletionClass::ToolRound
    );
    assert_eq!(
        classify_completion(FinishReason::Cancelled, false, 5, None, 4096),
        CompletionClass::Cancelled
    );
    assert_eq!(
        classify_completion(FinishReason::Stop, true, 5, None, 4096),
        CompletionClass::ToolRound
    );
    assert_eq!(
        classify_completion(FinishReason::Stop, false, 5, None, 4096),
        CompletionClass::Complete
    );
    assert_eq!(
        classify_completion(FinishReason::Stop, false, 0, None, 4096),
        CompletionClass::Continue(Continuation {
            counter: ContinuationCounter::Empty,
            prompt: ContinuationPrompt::Empty,
        })
    );
    assert_eq!(
        classify_completion(FinishReason::Length, true, 5, Some(4096), 4096),
        CompletionClass::ToolRound
    );
    assert_eq!(
        classify_completion(FinishReason::Length, false, 5, Some(100), 4096),
        CompletionClass::Continue(Continuation {
            counter: ContinuationCounter::Length,
            prompt: ContinuationPrompt::Length,
        })
    );
    assert_eq!(
        classify_completion(FinishReason::Length, false, 5, Some(4096), 4096),
        CompletionClass::FailIncomplete
    );
    assert_eq!(
        classify_completion(FinishReason::Length, false, 5, Some(5000), 4096),
        CompletionClass::FailIncomplete
    );
    assert_eq!(
        classify_completion(FinishReason::Length, false, 0, Some(4096), 4096),
        CompletionClass::Continue(Continuation {
            counter: ContinuationCounter::Length,
            prompt: ContinuationPrompt::Empty,
        })
    );
}

#[test]
fn missing_usage_and_short_output_stay_recoverable() {
    assert!(matches!(
        classify_completion(FinishReason::Length, false, 5, None, 4096),
        CompletionClass::Continue(_)
    ));
    assert!(matches!(
        classify_completion(FinishReason::Length, false, 5, Some(4095), 4096),
        CompletionClass::Continue(_)
    ));
}

#[test]
fn prompt_bytes_match_the_spec() {
    assert_eq!(
        LENGTH_CONTINUATION.as_bytes(),
        b"[System reminder: the previous response was cut off by the output limit (finish_reason: length). Continue exactly where you left off. Do not repeat completed text. If the next step is a tool call, emit the tool call now. Break the remaining work into smaller pieces.]"
    );
    assert_eq!(
        EMPTY_VISIBLE_CONTINUATION.as_bytes(),
        b"[System reminder: the previous response contained only internal reasoning and no visible answer or tool call. Stop reasoning and produce the final answer now, or emit the tool call you planned. Break the remaining work into smaller pieces.]"
    );
}

#[test]
fn whitespace_only_text_has_zero_visible_chars() {
    assert_eq!(visible_chars("   \n\t"), 0);
    assert_eq!(visible_chars("  answer  "), 6);
}

#[test]
fn counters_have_distinct_limits_and_codes() {
    assert_eq!(MAX_LENGTH_CONTINUATIONS, 3);
    assert_eq!(MAX_EMPTY_CONTINUATIONS, 2);
    assert_eq!(ContinuationCounter::Length.limit(), 3);
    assert_eq!(ContinuationCounter::Empty.limit(), 2);
    assert_eq!(
        ContinuationCounter::Length.failure_code(),
        ErrorCode::ProviderOutputIncomplete
    );
    assert_eq!(
        ContinuationCounter::Empty.failure_code(),
        ErrorCode::ProviderEmptyCompletion
    );
    assert_eq!(ContinuationPrompt::Length.text(), LENGTH_CONTINUATION);
    assert_eq!(ContinuationPrompt::Empty.text(), EMPTY_VISIBLE_CONTINUATION);
}
