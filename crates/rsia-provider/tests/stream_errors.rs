#![allow(dead_code, unused_imports)]
//! Stream parse limits, split JSON, and stream errors (spec 32 rules 13-15;
//! AC-11, AC-20).

use std::sync::Arc;

use rsia_core::config::Compat;
use rsia_extension::{ProviderError, ProviderFailure};
use rsia_protocol::ErrorCode;
use rsia_provider::diagnostics::{DiagnosticOutcome, ProviderDiagnostics};
use rsia_provider::stream::{Delta, Ingest, StreamAssembler};
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse};

#[path = "support/provider.rs"]
mod provider_harness;

fn assembler(max: usize) -> StreamAssembler {
    StreamAssembler::new(Compat::default(), max, rsia_protocol::MessageId::new())
}

#[test]
fn three_consecutive_parse_failures_fail_and_a_success_resets() {
    let mut stream = assembler(1024);
    assert_eq!(stream.ingest("not json").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("still not json").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("{}").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad one").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad two").unwrap(), Ingest::Ignored);
    assert_eq!(
        stream.ingest(r#"{"choices":[{"delta":{}}]}"#).unwrap(),
        Ingest::Ignored
    );
    assert_eq!(stream.ingest("bad three").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad four").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("{}").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad five").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad six").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad seven"), Err(ProviderError::DecodeError));
}

#[test]
fn split_json_across_events_is_rejoined() {
    let mut stream = assembler(1024);
    assert_eq!(
        stream
            .ingest(r#"{"choices":[{"delta":{"content":"hi"#)
            .unwrap(),
        Ingest::Ignored
    );
    assert_eq!(
        stream.ingest(r#""}}]}"#).unwrap(),
        Ingest::Deltas(vec![Delta::Text("hi".into())])
    );
}

#[test]
fn concatenated_json_objects_in_one_event_are_processed() {
    let payload =
        r#"{"choices":[{"delta":{"content":"a"}}]}{"choices":[{"delta":{"content":"b"}}]}"#;
    assert_eq!(
        assembler(1024).ingest(payload).unwrap(),
        Ingest::Deltas(vec![Delta::Text("a".into()), Delta::Text("b".into())])
    );
}

#[test]
fn multiple_data_lines_fall_back_to_per_line_json() {
    let payload = "{\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n{\"choices\":[{\"delta\":{\"content\":\"b\"}}]}";
    assert_eq!(
        assembler(1024).ingest(payload).unwrap(),
        Ingest::Deltas(vec![Delta::Text("a".into()), Delta::Text("b".into())])
    );
}

#[test]
fn the_output_byte_ceiling_is_enforced() {
    let mut stream = assembler(3);
    assert_eq!(
        stream
            .ingest(r#"{"choices":[{"delta":{"content":"ab"}}]}"#)
            .unwrap(),
        Ingest::Deltas(vec![Delta::Text("ab".into())])
    );
    assert_eq!(
        stream.ingest(r#"{"choices":[{"delta":{"content":"cd"}}]}"#),
        Err(ProviderError::OutputCap)
    );
}

#[test]
fn the_output_ceiling_is_inclusive() {
    let mut stream = assembler(4);
    assert_eq!(
        stream
            .ingest(r#"{"choices":[{"delta":{"content":"abcd"}}]}"#)
            .unwrap(),
        Ingest::Deltas(vec![Delta::Text("abcd".into())])
    );
    assert_eq!(
        stream.ingest(r#"{"choices":[{"delta":{"content":"e"}}]}"#),
        Err(ProviderError::OutputCap)
    );
}

#[test]
fn stream_error_object_is_returned_as_its_mapped_error() {
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":401}}"#),
        Err(ProviderError::ProviderAuthError)
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"type":"error","message":"boom"}"#),
        Err(ProviderError::StreamError)
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":429}}"#),
        Err(ProviderError::StreamError)
    );
}

#[test]
fn overflow_markers_in_stream_error_frames_map_to_context_overflow() {
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":"context_length_exceeded"}}"#),
        Err(ProviderError::ContextOverflow)
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"message":"prompt is too long"}}"#),
        Err(ProviderError::ContextOverflow)
    );
}

#[test]
fn a_string_error_field_is_classified() {
    assert_eq!(
        assembler(1024).ingest(r#"{"error":"context_length_exceeded"}"#),
        Err(ProviderError::ContextOverflow)
    );
}

#[test]
fn a_whole_error_frame_with_mixed_case_marker_is_overflow() {
    assert_eq!(
        assembler(1024).ingest(r#"{"type":"error","message":"Prompt Is Too Long"}"#),
        Err(ProviderError::ContextOverflow)
    );
}

#[test]
fn auth_codes_win_over_overflow_text() {
    assert_eq!(
        assembler(1024)
            .ingest(r#"{"error":{"code":401,"message":"maximum context length exceeded"}}"#),
        Err(ProviderError::ProviderAuthError)
    );
}

#[test]
fn the_stream_path_has_no_status_gate() {
    assert_eq!(
        assembler(1024)
            .ingest(r#"{"error":{"code":400,"message":"maximum context length is 4096 tokens"}}"#),
        Err(ProviderError::ContextOverflow)
    );
    assert_eq!(
        assembler(1024)
            .ingest(r#"{"error":{"code":503,"message":"reduce the length of the messages"}}"#),
        Err(ProviderError::ContextOverflow)
    );
}

#[test]
fn quota_markers_in_stream_error_frames_map_to_quota_exceeded() {
    let quota = ProviderError::Classified {
        failure: ProviderFailure::QuotaExceeded,
        retry_after_ms: None,
    };
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":"insufficient_quota"}}"#),
        Err(quota.clone())
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"message":"RESOURCE_EXHAUSTED: quota"}}"#),
        Err(quota.clone())
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"error":"insufficient_quota"}"#),
        Err(quota)
    );
}

#[test]
fn a_rate_limit_frame_without_a_quota_marker_stays_a_stream_error() {
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":429,"message":"too many requests"}}"#),
        Err(ProviderError::StreamError)
    );
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":529,"message":"overloaded"}}"#),
        Err(ProviderError::StreamError)
    );
}

#[test]
fn auth_and_quota_keep_the_documented_order() {
    assert_eq!(
        assembler(1024).ingest(r#"{"error":{"code":401,"message":"insufficient_quota"}}"#),
        Err(ProviderError::ProviderAuthError),
        "a credential failure must not be reclassified as quota"
    );
    assert_eq!(
        assembler(1024)
            .ingest(r#"{"error":{"message":"insufficient_quota: context_length_exceeded"}}"#),
        Err(ProviderError::Classified {
            failure: ProviderFailure::QuotaExceeded,
            retry_after_ms: None,
        }),
        "quota is checked before overflow"
    );
}

#[test]
fn done_is_recognised_after_trimming() {
    assert_eq!(assembler(1024).ingest("  [DONE]  ").unwrap(), Ingest::Done);
}

#[test]
fn the_commit_flag_follows_the_delta_fields_including_empty_text() {
    let mut stream = assembler(1024);
    assert!(!stream.has_committed_content());
    stream
        .ingest(r#"{"choices":[{"delta":{"role":"assistant"}}]}"#)
        .unwrap();
    stream
        .ingest(r#"{"choices":[{"delta":{"content":null}}]}"#)
        .unwrap();
    stream
        .ingest(r#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}"#)
        .unwrap();
    assert!(
        !stream.has_committed_content(),
        "role, null, and usage frames say nothing"
    );
    stream
        .ingest(r#"{"choices":[{"delta":{"content":""}}]}"#)
        .unwrap();
    assert!(
        stream.has_committed_content(),
        "an empty text field is still a delta"
    );
}

#[test]
fn reasoning_and_tool_deltas_commit_and_an_empty_tool_array_does_not() {
    let mut stream = assembler(1024);
    stream
        .ingest(r#"{"choices":[{"delta":{"tool_calls":[]}}]}"#)
        .unwrap();
    assert!(!stream.has_committed_content());
    stream
        .ingest(r#"{"choices":[{"delta":{"reasoning":""}}]}"#)
        .unwrap();
    assert!(stream.has_committed_content());

    let mut stream = assembler(1024);
    stream
        .ingest(
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":""}}]}}]}"#,
        )
        .unwrap();
    assert!(stream.has_committed_content());
}

#[test]
fn emitted_content_excludes_nulls_and_empty_fields() {
    for (delta, committed, emitted) in [
        (r#"{"role":"assistant"}"#, false, false),
        (r#"{"content":null}"#, false, false),
        (r#"{"content":""}"#, true, false),
        (r#"{"reasoning":""}"#, true, false),
        (r#"{"content":" \n"}"#, true, true),
        (r#"{"reasoning":"why"}"#, true, true),
        (r#"{"tool_calls":[]}"#, false, false),
        (
            r#"{"tool_calls":[{"index":0,"id":"a","function":{"name":"","arguments":""}}]}"#,
            true,
            true,
        ),
    ] {
        let mut stream = assembler(1024);
        stream
            .ingest(&format!(r#"{{"choices":[{{"delta":{delta}}}]}}"#))
            .unwrap();
        assert_eq!(stream.has_committed_content(), committed, "{delta}");
        assert_eq!(stream.has_emitted_content(), emitted, "{delta}");
    }
}

#[test]
fn a_frame_level_failure_keeps_its_evidence_after_dropping_landed() {
    let mut stream = assembler(1024);
    assert_eq!(stream.ingest("bad one").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad two").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("bad three"), Err(ProviderError::DecodeError));
    assert_eq!(stream.parse_failures(), 3);
    assert_eq!(stream.finish_reason(), None);
    assert!(stream.ended_without_finish(false));
    assert_eq!(stream.dropped_tool_calls(), 0);
}

#[test]
fn the_third_invalid_frame_is_the_kept_evidence() {
    let mut stream = assembler(1024);
    assert_eq!(stream.ingest("first bad").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("second bad").unwrap(), Ingest::Ignored);
    assert_eq!(stream.ingest("third bad"), Err(ProviderError::DecodeError));
    assert_eq!(stream.last_relevant_frame(), Some("third bad"));
    assert_eq!(stream.parse_failures(), 3);
}

#[test]
fn an_invalid_frame_that_a_valid_frame_follows_is_forgotten() {
    let mut stream = assembler(1024);
    assert_eq!(stream.ingest("not json").unwrap(), Ingest::Ignored);
    stream
        .ingest(r#"{"choices":[{"delta":{"content":"hi"}}]}"#)
        .unwrap();
    assert_eq!(stream.last_relevant_frame(), None);
}

#[test]
fn a_buffered_partial_is_the_evidence_of_a_truncated_stream() {
    let mut stream = assembler(1024);
    let partial = r#"{"choices":[{"delta":{"content":"hi"#;
    assert_eq!(stream.ingest(partial).unwrap(), Ingest::Ignored);
    assert_eq!(stream.last_relevant_frame(), Some(partial));
    assert_eq!(
        stream.finish("p", false),
        Err(ProviderError::StreamInterrupted)
    );
}

#[test]
fn a_completed_split_frame_clears_its_partial_evidence() {
    let mut stream = assembler(1024);
    stream
        .ingest(r#"{"choices":[{"delta":{"content":"hi"#)
        .unwrap();
    stream.ingest(r#""}}]}"#).unwrap();
    assert_eq!(stream.last_relevant_frame(), None);
}

#[test]
fn an_oversized_pending_payload_keeps_its_prefix() {
    let mut stream = assembler(1024);
    let half = rsia_core::sse::MAX_EVENT_BYTES - 64;
    let head = format!(
        r#"{{"choices":[{{"delta":{{"content":"{}"#,
        "a".repeat(half)
    );
    assert_eq!(stream.ingest(&head).unwrap(), Ingest::Ignored);
    let tail = "b".repeat(half);
    assert_eq!(stream.ingest(&tail), Err(ProviderError::DecodeError));
    let excerpt = stream.last_relevant_frame().expect("prefix kept");
    assert_eq!(excerpt.len(), 4 * 1024);
    assert!(excerpt.starts_with(r#"{"choices":[{"delta":{"content":"#));
}

#[test]
fn usage_frames_with_inconsistent_cache_counts_are_accepted() {
    for frame in [
        r#"{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":20}}}"#,
        r#"{"choices":[{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":20}}}]}"#,
    ] {
        let mut stream = assembler(1024);
        assert_eq!(stream.ingest(frame), Ok(Ingest::Ignored));
        let completion = stream.finish("p", true).unwrap();
        assert_eq!(completion.usage.input_tokens, 20);
        assert_eq!(completion.usage.cache_read_tokens, Some(20));
    }
}

#[test]
fn an_error_frame_keeps_the_frame() {
    for (frame, expected) in [
        (
            r#"{"error":{"code":401}}"#,
            ProviderError::ProviderAuthError,
        ),
        (
            r#"{"type":"error","message":"boom"}"#,
            ProviderError::StreamError,
        ),
    ] {
        let mut stream = assembler(1024);
        assert_eq!(stream.ingest(frame), Err(expected));
        assert_eq!(stream.last_relevant_frame(), Some(frame));
    }
}

#[tokio::test]
async fn ac1_three_invalid_frames_keep_the_third_as_the_excerpt() {
    let recorder = Arc::new(provider_harness::Recorder::default());
    let provider = provider_harness::recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(b"data: first bad\n\n".to_vec()),
                ScriptedChunk::Bytes(b"data: second bad\n\n".to_vec()),
                ScriptedChunk::Bytes(b"data: third bad\n\n".to_vec()),
            ],
        )],
        &recorder,
    );
    let error = provider_harness::call(&provider, provider_harness::request())
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
    let events = recorder.events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].body_excerpt.as_deref(), Some("third bad"));
    assert_eq!(events[0].parse_failures, 3);
    assert!(!events[0].saw_done);
    assert_eq!(events[0].finish_reason, None);
    assert_eq!(
        events[0].outcome,
        DiagnosticOutcome::Failed {
            code: ErrorCode::ProviderDecodeError
        }
    );
}

#[tokio::test]
async fn ac2_a_pending_payload_over_the_ceiling_keeps_its_prefix() {
    let half = rsia_core::sse::MAX_EVENT_BYTES - 64;
    let head = format!(
        "data: {{\"choices\":[{{\"delta\":{{\"content\":\"{}\n\n",
        "a".repeat(half)
    );
    let tail = format!("data: {}\n\n", "b".repeat(half));
    let recorder = Arc::new(provider_harness::Recorder::default());
    let provider = provider_harness::recording_provider(
        vec![ScriptedResponse::sse(
            200,
            vec![
                ScriptedChunk::Bytes(head.into_bytes()),
                ScriptedChunk::Bytes(tail.into_bytes()),
            ],
        )],
        &recorder,
    );
    let error = provider_harness::call(&provider, provider_harness::request())
        .await
        .unwrap_err();
    assert_eq!(error, ProviderError::DecodeError);
    let events = recorder.events();
    let excerpt = events[0]
        .body_excerpt
        .as_deref()
        .expect("the prefix is kept");
    assert_eq!(excerpt.len(), 4 * 1024);
    assert!(excerpt.starts_with(r#"{"choices":[{"delta":{"content":"#));
    assert_eq!(events[0].parse_failures, 0);
}

#[tokio::test]
async fn a_usage_violation_does_not_fail_a_finished_sse_call() {
    for frame in [
        r#"{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":20}}}"#,
        r#"{"choices":[{"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":20}}}]}"#,
    ] {
        let recorder = Arc::new(provider_harness::Recorder::default());
        let mut config = provider_harness::config();
        config.retry.stream_replays = 0;
        let provider = provider_harness::recording_provider_with(
            config,
            vec![ScriptedResponse::sse(
                200,
                vec![ScriptedChunk::Bytes(
                    format!("data: {frame}\n\ndata: [DONE]\n\n").into_bytes(),
                )],
            )],
            &recorder,
        );
        let completion = provider_harness::call(&provider, provider_harness::request())
            .await
            .unwrap();
        assert_eq!(completion.usage.prompt_tokens_total(), 20);
        let events = recorder.events();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].outcome, DiagnosticOutcome::Ok);
    }
}

#[tokio::test]
async fn ac4_an_error_frame_keeps_its_payload() {
    for (frame, expected, code) in [
        (
            r#"{"error":{"code":401}}"#,
            ProviderError::ProviderAuthError,
            ErrorCode::ProviderAuth,
        ),
        (
            r#"{"error":{"message":"boom"}}"#,
            ProviderError::StreamError,
            ErrorCode::ProviderStreamError,
        ),
        (
            r#"{"type":"error","message":"boom"}"#,
            ProviderError::StreamError,
            ErrorCode::ProviderStreamError,
        ),
    ] {
        let recorder = Arc::new(provider_harness::Recorder::default());
        let mut config = provider_harness::config();
        config.retry.stream_replays = 0;
        let provider = provider_harness::recording_provider_with(
            config,
            vec![ScriptedResponse::sse(
                200,
                vec![ScriptedChunk::Bytes(
                    format!("data: {frame}\n\n").into_bytes(),
                )],
            )],
            &recorder,
        );
        let error = provider_harness::call(&provider, provider_harness::request())
            .await
            .unwrap_err();
        assert_eq!(error, expected);
        let events = recorder.events();
        assert_eq!(events[0].body_excerpt.as_deref(), Some(frame));
        assert_eq!(events[0].outcome, DiagnosticOutcome::Failed { code });
    }
}
