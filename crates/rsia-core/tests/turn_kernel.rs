#![allow(dead_code, unused_imports)]
//! The pure loop kernel (spec 38 §3, §6.1): cap math, end-reason mapping,
//! snapshot planning, delta buffering, and metering, all free of a runtime.

use rsia_core::turn::{
    DELTA_FLUSH_BYTES, DELTA_PENDING_MAX_BYTES, MAX_STREAM_OUTPUT_BYTES, Meter,
    SNAPSHOT_CLEAR_TEXT, SnapshotDecision, SnapshotPlan, TurnMeter, finish_reason_mapping,
    is_retryable_provider_error, output_cap, plan_snapshot, provider_error_mapping,
    remaining_wall_ms, turn_usage,
};
use rsia_extension::{FinishReason, ProviderError, ProviderFailure, Usage};
use rsia_protocol::{Budget, ErrorCode, TurnEndReason, TurnUsage};

#[test]
fn transient_provider_errors_use_an_exhaustive_allowlist() {
    for error in [
        ProviderError::StreamInterrupted,
        ProviderError::StreamError,
        ProviderError::ProviderTimeout,
        ProviderError::ProviderUnavailable,
    ] {
        assert!(is_retryable_provider_error(&error), "{error:?}");
    }
    for failure in [
        ProviderFailure::Connect,
        ProviderFailure::RateLimited,
        ProviderFailure::ServerError,
        ProviderFailure::Timeout,
    ] {
        for retry_after_ms in [None, Some(0), Some(120_000)] {
            let error = ProviderError::Classified {
                failure,
                retry_after_ms,
            };
            assert!(is_retryable_provider_error(&error), "{error:?}");
        }
    }
    for error in [
        ProviderError::Aborted,
        ProviderError::ProviderAuthError,
        ProviderError::ProviderCapability,
        ProviderError::ContextOverflow,
        ProviderError::DecodeError,
        ProviderError::OutputCap,
        ProviderError::InternalError,
    ] {
        assert!(!is_retryable_provider_error(&error), "{error:?}");
    }
    for failure in [
        ProviderFailure::Auth,
        ProviderFailure::QuotaExceeded,
        ProviderFailure::Rejected,
    ] {
        for retry_after_ms in [None, Some(0), Some(120_000)] {
            let error = ProviderError::Classified {
                failure,
                retry_after_ms,
            };
            assert!(!is_retryable_provider_error(&error), "{error:?}");
        }
    }
}

#[test]
fn output_cap_uses_the_smallest_of_two_caps() {
    assert_eq!(output_cap(3_000, 0, 8_192), 3_000);
    assert_eq!(output_cap(9_000, 0, 8_192), 8_192);
    assert_eq!(output_cap(100_000, 0, 65_536), 65_536);
    assert_eq!(output_cap(3_000, 5_000, 8_192), 0, "saturating subtraction");
    assert_eq!(remaining_wall_ms(1_000, 1_000), 0);
    assert_eq!(remaining_wall_ms(1_000, 2_500), 0);
}

#[test]
fn finish_and_provider_errors_map_to_the_spec_table() {
    assert_eq!(
        finish_reason_mapping(FinishReason::Stop).0,
        TurnEndReason::Completed
    );
    assert_eq!(
        finish_reason_mapping(FinishReason::Length),
        (
            TurnEndReason::Failed,
            None,
            Some(ErrorCode::ProviderOutputIncomplete)
        )
    );
    assert_eq!(
        finish_reason_mapping(FinishReason::ToolCalls).0,
        TurnEndReason::Failed
    );
    assert_eq!(
        finish_reason_mapping(FinishReason::ToolCalls).2,
        Some(ErrorCode::InternalError)
    );
    assert_eq!(
        finish_reason_mapping(FinishReason::Cancelled).0,
        TurnEndReason::Cancelled
    );

    assert_eq!(
        provider_error_mapping(&ProviderError::Aborted),
        (TurnEndReason::Cancelled, None)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::ProviderTimeout).1,
        Some(ErrorCode::ProviderTimeout)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::ProviderAuthError).1,
        Some(ErrorCode::ProviderAuth)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::ProviderUnavailable).1,
        Some(ErrorCode::ProviderUnavailable)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::ProviderCapability).1,
        Some(ErrorCode::ProviderCapability)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::ContextOverflow).1,
        Some(ErrorCode::ProviderContextOverflow)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::InternalError).1,
        Some(ErrorCode::InternalError)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::StreamInterrupted),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderStreamInterrupted)
        )
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::StreamError).1,
        Some(ErrorCode::ProviderStreamError)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::DecodeError).1,
        Some(ErrorCode::ProviderDecodeError)
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::OutputCap).1,
        Some(ErrorCode::ProviderOutputCap)
    );
}

#[test]
fn classified_failures_keep_their_turn_end_codes() {
    assert_eq!(
        provider_error_mapping(&ProviderError::Classified {
            failure: ProviderFailure::Auth,
            retry_after_ms: None
        }),
        (TurnEndReason::Failed, Some(ErrorCode::ProviderAuth))
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::Classified {
            failure: ProviderFailure::RateLimited,
            retry_after_ms: Some(1_000)
        }),
        (TurnEndReason::Failed, Some(ErrorCode::ProviderUnavailable))
    );
    assert_eq!(
        provider_error_mapping(&ProviderError::Classified {
            failure: ProviderFailure::QuotaExceeded,
            retry_after_ms: None
        }),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderQuotaExceeded)
        )
    );
}

fn plan(
    candidate: &str,
    last_effective: Option<&str>,
    appended_content: bool,
    appended_clear: bool,
    compaction_changed: bool,
    appended_after_compaction: bool,
) -> SnapshotDecision {
    plan_dynamic(
        candidate,
        last_effective,
        appended_content,
        appended_clear,
        compaction_changed,
        appended_after_compaction,
        false,
        false,
    )
}

#[allow(clippy::too_many_arguments)]
fn plan_dynamic(
    candidate: &str,
    last_effective: Option<&str>,
    appended_content: bool,
    appended_clear: bool,
    compaction_changed: bool,
    appended_after_compaction: bool,
    active_todos_changed: bool,
    appended_dynamic: bool,
) -> SnapshotDecision {
    plan_snapshot(&SnapshotPlan {
        candidate: candidate.to_owned(),
        last_effective: last_effective.map(str::to_owned),
        appended_content,
        appended_clear,
        compaction_changed,
        appended_after_compaction,
        active_todos_changed,
        appended_dynamic,
    })
}

#[test]
fn snapshot_plan_covers_every_branch() {
    // candidate differs from the last effective value -> content
    assert_eq!(
        plan("runtime: A", Some("runtime: B"), false, false, false, false),
        SnapshotDecision::AppendContent { dynamic: false }
    );
    // same bytes -> none
    assert_eq!(
        plan("runtime: A", Some("runtime: A"), false, false, false, false),
        SnapshotDecision::None
    );
    // empty candidate with an existing non-clear snapshot -> clear
    assert_eq!(
        plan("", Some("runtime: A"), false, false, false, false),
        SnapshotDecision::AppendClear
    );
    // empty candidate and no snapshot -> none
    assert_eq!(
        plan("", None, false, false, false, false),
        SnapshotDecision::None
    );
    // last message is already the clear marker -> none
    assert_eq!(
        plan("", Some(SNAPSHOT_CLEAR_TEXT), false, false, false, false),
        SnapshotDecision::None
    );
    // first content already appended this turn -> none
    assert_eq!(
        plan("runtime: A", Some("runtime: B"), true, false, false, false),
        SnapshotDecision::None
    );
    // clear already appended this turn -> none
    assert_eq!(
        plan("", Some("runtime: A"), false, true, false, false),
        SnapshotDecision::None
    );
    // compaction changed after content -> content again
    assert_eq!(
        plan("runtime: A", Some("runtime: B"), true, false, true, false),
        SnapshotDecision::AppendContent { dynamic: false }
    );
    // compaction unchanged -> none
    assert_eq!(
        plan("runtime: A", Some("runtime: B"), true, false, false, false),
        SnapshotDecision::None
    );
    // compaction changed but already appended after it -> none
    assert_eq!(
        plan("runtime: A", Some("runtime: B"), true, false, true, true),
        SnapshotDecision::None
    );
}

#[test]
fn the_dynamic_snapshot_is_allowed_once_per_turn() {
    // The first content append carries the changed todo flag.
    assert_eq!(
        plan_dynamic(
            "runtime: A",
            Some("runtime: B"),
            false,
            false,
            false,
            false,
            true,
            false,
        ),
        SnapshotDecision::AppendContent { dynamic: true }
    );
    // Once content is appended, a todo change still earns one dynamic append.
    assert_eq!(
        plan_dynamic(
            "runtime: A",
            Some("runtime: B"),
            true,
            false,
            false,
            false,
            true,
            false,
        ),
        SnapshotDecision::AppendContent { dynamic: true }
    );
    // A second change after the dynamic append waits for the next turn.
    assert_eq!(
        plan_dynamic(
            "runtime: A",
            Some("runtime: B"),
            true,
            false,
            false,
            false,
            true,
            true,
        ),
        SnapshotDecision::None
    );
}

#[test]
fn delta_buffer_coalesces_offsets_and_revisions() {
    use rsia_core::turn::DeltaBuffer;

    let mut buffer = DeltaBuffer::new();
    for _ in 0..20 {
        let outcome = buffer.push_text("a");
        assert!(!outcome.truncated);
        assert_eq!(outcome.dropped_bytes, 0);
    }
    assert!(buffer.pending_bytes() < DELTA_FLUSH_BYTES);
    assert_eq!(buffer.pending_bytes(), 20);

    let frame = buffer.take_frame().expect("20 pending bytes coalesce");
    assert_eq!(frame.text, "a".repeat(20));
    assert_eq!(frame.revision, 0);
    assert_eq!(frame.offset, 0);
    assert_eq!(buffer.take_frame(), None);

    buffer.push_text("héllo");
    let frame = buffer.take_frame().expect("héllo is pending");
    assert_eq!(frame.text, "héllo");
    assert_eq!(frame.text.len(), 6);
    assert_eq!(frame.revision, 1);
    assert_eq!(frame.offset, 20);
    assert_eq!(frame.offset + frame.text.len() as u64, 26);
}

#[test]
fn delta_buffer_drops_oldest_on_backpressure_without_splitting_utf8() {
    use rsia_core::turn::DeltaBuffer;

    let mut buffer = DeltaBuffer::new();
    let text = "é".repeat(DELTA_PENDING_MAX_BYTES / 2 + 75_000);
    let outcome = buffer.push_text(&text);
    assert!(outcome.dropped_bytes > 0, "input exceeds the pending cap");
    assert_eq!(
        outcome.dropped_bytes % 2,
        0,
        "drops land on char boundaries"
    );
    assert_eq!(buffer.pending_bytes(), DELTA_PENDING_MAX_BYTES);

    let frame = buffer.take_frame().expect("pending text survives the drop");
    assert_eq!(frame.offset, outcome.dropped_bytes as u64);
    assert_eq!(frame.revision, 0);
    assert!(frame.text.chars().all(|c| c == 'é'));
    assert_eq!(frame.text.len(), DELTA_PENDING_MAX_BYTES);
}

#[test]
fn delta_buffer_stops_accumulating_past_the_output_ceiling() {
    use rsia_core::turn::DeltaBuffer;

    let mut buffer = DeltaBuffer::new();
    let outcome = buffer.push_text(&"a".repeat(MAX_STREAM_OUTPUT_BYTES + 1));
    assert!(outcome.truncated);
    assert!(buffer.truncated());
    assert!(buffer.visible_text().len() <= MAX_STREAM_OUTPUT_BYTES);

    let outcome = buffer.push_text("more");
    assert!(outcome.truncated);
    assert!(buffer.visible_text().len() <= MAX_STREAM_OUTPUT_BYTES);
}

#[test]
fn delta_buffer_keeps_reasoning_and_never_frames_it() {
    use rsia_core::turn::DeltaBuffer;

    let mut buffer = DeltaBuffer::new();
    let outcome = buffer.push_reasoning("think");
    assert_eq!(outcome.dropped_bytes, 0);
    assert_eq!(buffer.visible_text(), "");
    assert_eq!(buffer.reasoning_text(), "think");
    assert_eq!(buffer.take_frame(), None);
    assert_eq!(buffer.pending_bytes(), 0);
}

#[test]
fn meter_accumulates_per_turn() {
    let meter = TurnMeter::new();
    let turn = rsia_protocol::TurnId::new();
    assert_eq!(
        meter.usage(turn),
        TurnUsage {
            budget: Budget::default(),
            cache_read_tokens: None,
            cache_write_tokens: None,
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
        "unknown turn is the default usage"
    );

    meter.record(
        turn,
        &TurnUsage {
            budget: Budget {
                tokens_in: 4,
                tokens_out: 2,
                wall_time_ms: 10,
                tool_calls: 1,
                network_bytes: 100,
                sandbox_fuel: 7,
                sandbox_memory_bytes: 256,
                cost_micros: 3,
            },
            cache_read_tokens: Some(5),
            cache_write_tokens: Some(6),
            reasoning_tokens: None,
            attempts: 0,
            estimated: false,
        },
    );
    meter.record(
        turn,
        &TurnUsage {
            budget: Budget {
                tokens_in: 1,
                tokens_out: 3,
                wall_time_ms: 20,
                tool_calls: 2,
                network_bytes: 1,
                sandbox_fuel: 2,
                sandbox_memory_bytes: 4,
                cost_micros: 5,
            },
            cache_read_tokens: Some(7),
            cache_write_tokens: Some(8),
            reasoning_tokens: None,
            attempts: 0,
            estimated: true,
        },
    );

    let used = meter.usage(turn);
    assert_eq!(used.budget.tokens_in, 5);
    assert_eq!(used.budget.tokens_out, 5);
    assert_eq!(used.budget.wall_time_ms, 30);
    assert_eq!(used.budget.tool_calls, 3);
    assert_eq!(used.budget.network_bytes, 101);
    assert_eq!(used.budget.sandbox_fuel, 9);
    assert_eq!(used.budget.sandbox_memory_bytes, 260);
    assert_eq!(used.budget.cost_micros, 8);
    assert_eq!(used.cache_read_tokens, Some(12));
    assert_eq!(used.cache_write_tokens, Some(14));
    assert!(used.estimated, "estimated is sticky for the turn");
}

#[test]
fn usage_projection_sets_billable_tokens() {
    // `Usage` is non-exhaustive, so the test fills its public fields.
    let mut usage = Usage::default();
    usage.input_tokens = 7;
    usage.output_tokens = 3;
    let projected = turn_usage(usage, false);
    assert_eq!(projected.budget.tokens_in, 7);
    assert_eq!(projected.budget.tokens_out, 3);
    assert!(!projected.estimated);

    let estimated = turn_usage(usage, true);
    assert!(estimated.estimated);
}

#[test]
fn meter_poisons_cache_only_when_a_call_is_unknown() {
    let meter = TurnMeter::new();
    let turn = rsia_protocol::TurnId::new();
    let mut first = Usage::default();
    first.input_tokens = 10;
    first.cache_read_tokens = Some(3);
    first.cache_write_tokens = Some(4);
    meter.record(turn, &turn_usage(first, false));
    assert_eq!(meter.usage(turn).cache_read_tokens, Some(3));

    let mut unknown = Usage::default();
    unknown.input_tokens = 5;
    unknown.cache_write_tokens = Some(1);
    meter.record(turn, &turn_usage(unknown, false));
    assert_eq!(meter.usage(turn).cache_read_tokens, None);
    assert_eq!(meter.usage(turn).cache_write_tokens, Some(5));
}

#[test]
fn reasoning_counts_only_model_attempts_and_propagates_unknown() {
    let meter = TurnMeter::new();
    let turn = rsia_protocol::TurnId::new();
    let mut usage = Usage::default();
    usage.output_tokens = 5;
    usage.reasoning_tokens = Some(3);
    meter.record(turn, &turn_usage(usage, false));
    meter.record(
        turn,
        &TurnUsage {
            budget: Budget {
                tool_calls: 1,
                ..Budget::default()
            },
            ..TurnUsage::default()
        },
    );
    assert_eq!(meter.usage(turn).reasoning_tokens, Some(3));
    assert_eq!(meter.usage(turn).attempts, 1);

    usage.output_tokens = 2;
    usage.reasoning_tokens = Some(1);
    meter.record(turn, &turn_usage(usage, false));
    let total = meter.usage(turn);
    assert_eq!(total.reasoning_tokens, Some(4));
    assert_eq!(total.budget.tokens_out, 7);

    meter.record(
        turn,
        &TurnUsage {
            attempts: 1,
            estimated: true,
            ..TurnUsage::default()
        },
    );
    assert_eq!(meter.usage(turn).reasoning_tokens, None);
    assert_eq!(meter.usage(turn).attempts, 3);
}
