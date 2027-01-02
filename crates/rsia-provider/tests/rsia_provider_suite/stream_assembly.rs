#![allow(dead_code, unused_imports)]
//! Stream assembly, tool merging, usage, and termination (spec 32 §4.1-4.3;
//! AC-6, AC-10, AC-12, AC-13, AC-19, AC-22).

use rsia_core::config::Compat;
use rsia_extension::{Completion, FinishReason, ProviderError, Usage};
use rsia_protocol::{ContentBlock, MessageId};
use rsia_provider::stream::{Delta, Ingest, StreamAssembler};

fn run(compat: Compat, max: usize, payloads: &[&str]) -> (Vec<Delta>, StreamAssembler) {
    let mut assembler = StreamAssembler::new(compat, max, MessageId::new());
    let mut deltas = Vec::new();
    for payload in payloads {
        if let Ingest::Deltas(new) = assembler.ingest(payload).unwrap() {
            deltas.extend(new);
        }
    }
    (deltas, assembler)
}

fn text(message: &str) -> String {
    format!(r#"{{"choices":[{{"delta":{{"content":"{message}"}}}}]}}"#)
}

fn reasoning(field: &str, message: &str) -> String {
    format!(r#"{{"choices":[{{"delta":{{"{field}":"{message}"}}}}]}}"#)
}

fn finish(reason: &str) -> String {
    format!(r#"{{"choices":[{{"delta":{{}},"finish_reason":"{reason}"}}]}}"#)
}

fn completion_text(completion: &Completion) -> String {
    completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn completion_reasoning(completion: &Completion) -> String {
    completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Reasoning { text, .. } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("")
}

fn tool_calls(completion: &Completion) -> Vec<(String, String, serde_json::Value)> {
    completion
        .message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolCall { id, name, args } => {
                Some((id.to_string(), name.clone(), args.clone()))
            }
            _ => None,
        })
        .collect()
}

fn usage(input_tokens: u64, output_tokens: u64) -> Usage {
    let mut usage = Usage::default();
    usage.input_tokens = input_tokens;
    usage.output_tokens = output_tokens;
    usage.prompt_tokens_total = Some(input_tokens);
    usage
}

#[test]
fn reasoning_and_output_usage_can_arrive_in_separate_frames() {
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[
            r#"{"usage":{"output_tokens_details":{"reasoning_tokens":50}}}"#,
            r#"{"usage":{"output_tokens":40}}"#,
            &finish("stop"),
        ],
    );
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion.usage.output_tokens, 40);
    assert_eq!(completion.usage.reasoning_tokens, Some(40));
}

#[test]
fn text_deltas_assemble_and_adjacent_text_blocks_merge() {
    let (deltas, assembler) = run(
        Compat::default(),
        1024,
        &[&text("he"), &text("llo"), &finish("stop")],
    );
    assert_eq!(
        deltas,
        vec![Delta::Text("he".into()), Delta::Text("llo".into())]
    );
    assert!(assembler.last_relevant_frame().is_none());
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion_text(&completion), "hello");
    assert_eq!(completion.finish_reason, FinishReason::Stop);
}

#[test]
fn a_reasoning_tail_between_text_chunks_leaves_one_text_block() {
    let (deltas, assembler) = run(
        Compat::default(),
        1024,
        &[
            &reasoning("reasoning_content", "Let me look"),
            &text("RS"),
            &reasoning("reasoning_content", "."),
            &text("IA GLOBAL"),
            &finish("stop"),
        ],
    );
    assert_eq!(
        deltas,
        vec![
            Delta::Reasoning("Let me look".into()),
            Delta::Text("RS".into()),
            Delta::Reasoning(".".into()),
            Delta::Text("IA GLOBAL".into()),
        ]
    );
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(
        completion.message.content,
        vec![
            ContentBlock::Reasoning {
                text: "Let me look".into(),
                signature: None,
            },
            ContentBlock::Text {
                text: "RSIA GLOBAL".into()
            },
            ContentBlock::Reasoning {
                text: ".".into(),
                signature: None
            },
        ]
    );
}

#[test]
fn reasoning_field_precedence_takes_one_non_empty_field_per_chunk() {
    let payload =
        r#"{"choices":[{"delta":{"reasoning_content":"a","reasoning":"b","reasoning_text":"c"}}]}"#;
    let (deltas, _) = run(Compat::default(), 1024, &[payload]);
    assert_eq!(deltas, vec![Delta::Reasoning("a".into())]);
}

#[test]
fn cumulative_reasoning_pushes_only_the_new_suffix() {
    let compat = Compat {
        cumulative_reasoning: true,
        ..Compat::default()
    };
    let (deltas, assembler) = run(
        compat,
        1024,
        &[
            &reasoning("reasoning_content", "thin"),
            &reasoning("reasoning_content", "thinking"),
            &reasoning("reasoning_content", "thinking more"),
            &finish("stop"),
        ],
    );
    assert_eq!(
        deltas,
        vec![
            Delta::Reasoning("thin".into()),
            Delta::Reasoning("king".into()),
            Delta::Reasoning(" more".into()),
        ]
    );
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion_reasoning(&completion), "thinking more");
}

#[test]
fn non_cumulative_reasoning_keeps_repeated_adjacent_deltas() {
    let (deltas, _) = run(
        Compat::default(),
        1024,
        &[
            &reasoning("reasoning_content", "a"),
            &reasoning("reasoning_content", "a"),
        ],
    );
    assert_eq!(
        deltas,
        vec![Delta::Reasoning("a".into()), Delta::Reasoning("a".into())]
    );
}

#[test]
fn usage_only_chunk_is_recorded() {
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[
            r#"{"choices":[],"usage":{"prompt_tokens":3,"completion_tokens":0}}"#,
            &finish("stop"),
        ],
    );
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion.usage, usage(3, 0));
}

#[test]
fn later_usage_overrides_earlier_and_missing_usage_is_zero() {
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[
            r#"{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":2}}"#,
            r#"{"choices":[{"delta":{},"usage":{"prompt_tokens":7,"completion_tokens":9}}]}"#,
            &finish("stop"),
        ],
    );
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion.usage, usage(7, 9));
    let (_, assembler) = run(Compat::default(), 1024, &[&finish("stop")]);
    assert_eq!(assembler.finish("p", true).unwrap().usage, Usage::default());
}

#[test]
fn empty_chunk_is_ignored_and_resets_the_failure_counter() {
    let mut assembler = StreamAssembler::new(Compat::default(), 1024, MessageId::new());
    assert_eq!(assembler.ingest("{}").unwrap(), Ingest::Ignored);
    assert_eq!(
        assembler.ingest(r#"{"choices":[]}"#).unwrap(),
        Ingest::Ignored
    );
    assert_eq!(assembler.ingest("not json").unwrap(), Ingest::Ignored);
    assert_eq!(assembler.ingest("still not json").unwrap(), Ingest::Ignored);
    assert_eq!(assembler.ingest("{}").unwrap(), Ingest::Ignored);
    assert_eq!(assembler.ingest("bad one").unwrap(), Ingest::Ignored);
    assert_eq!(assembler.ingest("bad two").unwrap(), Ingest::Ignored);
}

#[test]
fn tool_deltas_merge_across_chunks_with_same_index() {
    let first = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_1","type":"function","function":{"name":"read","arguments":"{\"p\":"}}]}}]}"#;
    let second =
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}"#;
    let (deltas, assembler) = run(
        Compat::default(),
        1024,
        &[first, second, &finish("tool_calls")],
    );
    assert!(matches!(&deltas[0], Delta::ToolCall(call) if call.id.is_some()));
    assert!(matches!(&deltas[1], Delta::ToolCall(call) if call.id.is_none()));
    let completion = assembler.finish("p", true).unwrap();
    let calls = tool_calls(&completion);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, "read");
    assert_eq!(calls[0].2, serde_json::json!({"p": 1}));
}

#[test]
fn missing_index_uses_array_position() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"id":"a","function":{"name":"read","arguments":"{}"}},{"id":"b","function":{"name":"write","arguments":"{}"}}]}}]}"#;
    let (deltas, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    let indices: Vec<u32> = deltas
        .iter()
        .filter_map(|delta| match delta {
            Delta::ToolCall(call) => Some(call.index),
            _ => None,
        })
        .collect();
    assert_eq!(indices, vec![0, 1]);
    assert_eq!(tool_calls(&assembler.finish("p", true).unwrap()).len(), 2);
}

#[test]
fn same_index_different_id_closes_and_starts_a_new_call() {
    let first = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}}]}}]}"#;
    let second = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"write","arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[first, second, &finish("tool_calls")],
    );
    let calls = tool_calls(&assembler.finish("p", true).unwrap());
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0].0, calls[1].0);
    assert_eq!(calls[0].1, "read");
    assert_eq!(calls[1].1, "write");
}

#[test]
fn different_index_same_id_stays_separate() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"same","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"same","function":{"name":"read","arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    let calls = tool_calls(&assembler.finish("p", true).unwrap());
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0].0, calls[1].0);
}

#[test]
fn empty_arguments_become_empty_object_and_null_is_not_appended() {
    let first = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":""}}]}}]}"#;
    let second =
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":null}}]}}]}"#;
    let third =
        r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[first, second, third, &finish("tool_calls")],
    );
    let calls = tool_calls(&assembler.finish("p", true).unwrap());
    assert_eq!(calls[0].2, serde_json::json!({}));
}

#[test]
fn non_string_arguments_are_compact_serialized() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":{"a":1}}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    let calls = tool_calls(&assembler.finish("p", true).unwrap());
    assert_eq!(calls[0].2, serde_json::json!({"a": 1}));
}

#[test]
fn tool_call_ids_are_fresh_ulids_and_match_the_message() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"same","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"same","function":{"name":"read","arguments":"{}"}}]}}]}"#;
    let (deltas, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    let delta_ids: Vec<String> = deltas
        .iter()
        .filter_map(|delta| match delta {
            Delta::ToolCall(call) => call.id.clone(),
            _ => None,
        })
        .collect();
    let completion = assembler.finish("p", true).unwrap();
    let message_ids: Vec<String> = tool_calls(&completion)
        .into_iter()
        .map(|call| call.0)
        .collect();
    assert_eq!(delta_ids, message_ids);
    assert_eq!(delta_ids.len(), 2);
    assert_ne!(delta_ids[0], delta_ids[1]);
}

#[test]
fn no_text_no_tools_yields_one_empty_text_block() {
    let (_, assembler) = run(Compat::default(), 1024, &[&finish("stop")]);
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(
        completion.message.content,
        vec![ContentBlock::Text {
            text: String::new()
        }]
    );
}

#[test]
fn finish_reason_mapping_covers_every_documented_value() {
    for (raw, expected) in [
        ("stop", FinishReason::Stop),
        ("end_turn", FinishReason::Stop),
        ("length", FinishReason::Length),
        ("max_tokens", FinishReason::Length),
        ("something_new", FinishReason::Stop),
    ] {
        let (_, assembler) = run(Compat::default(), 1024, &[&finish(raw)]);
        assert_eq!(assembler.finish("p", true).unwrap().finish_reason, expected);
    }
}

#[test]
fn content_filter_and_safety_are_stream_errors() {
    for raw in ["content_filter", "safety"] {
        let (_, assembler) = run(Compat::default(), 1024, &[&finish(raw)]);
        assert_eq!(
            assembler.finish("p", true),
            Err(ProviderError::StreamError),
            "{raw}"
        );
    }
}

#[test]
fn finish_without_done_still_completes_when_a_finish_reason_was_seen() {
    let (_, assembler) = run(Compat::default(), 1024, &[&finish("stop")]);
    assert!(assembler.finish("p", false).is_ok());
}

#[test]
fn no_done_and_no_finish_reason_is_truncated() {
    let (_, assembler) = run(Compat::default(), 1024, &[&text("hi")]);
    assert!(assembler.ended_without_finish(false));
    assert_eq!(
        assembler.finish("p", false),
        Err(ProviderError::StreamInterrupted)
    );
}

#[test]
fn a_dropped_tool_call_success_leaves_no_evidence() {
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[
            r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{}"}}]}}]}"#,
            &finish("tool_calls"),
        ],
    );
    assert!(assembler.last_relevant_frame().is_none());
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion.finish_reason, FinishReason::Length);
}

#[test]
fn an_idless_first_fragment_adopts_the_next_provider_id() {
    let first = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"name":"read","arguments":""}}]}}]}"#;
    let second = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{}"}}]}}]}"#;
    let third = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"b","function":{"name":"write","arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[first, second, third, &finish("tool_calls")],
    );
    let calls = tool_calls(&assembler.finish("p", true).unwrap());
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].1, "read");
    assert_eq!(calls[1].1, "write");
}

fn assembler() -> StreamAssembler {
    StreamAssembler::new(Compat::default(), 1024, MessageId::new())
}

#[test]
fn openai_prompt_tokens_are_the_prompt_total() {
    let mut assembler = assembler();
    assembler
        .ingest(r#"{"choices":[],"usage":{"prompt_tokens":7,"completion_tokens":3}}"#)
        .unwrap();
    let completion = assembler.finish("p", true).unwrap();
    assert_eq!(completion.usage.input_tokens, 7);
    assert_eq!(completion.usage.prompt_tokens_total(), 7);
}

#[test]
fn an_adapter_can_report_a_cache_inclusive_prompt_total() {
    let mut usage = Usage::default();
    usage.input_tokens = 100;
    usage.output_tokens = 10;
    usage.prompt_tokens_total = Some(150);
    assert_eq!(usage.prompt_tokens_total(), 150);
}

#[test]
fn a_call_without_a_name_is_dropped_and_its_sibling_survives() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{}"}},{"index":1,"id":"b","function":{"name":"read","arguments":"{\"p\":1}"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 1);
    let completion = assembler
        .finish("p", true)
        .expect("one malformed call must not drop its siblings");
    let calls = tool_calls(&completion);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, "read");
    assert_eq!(calls[0].2, serde_json::json!({"p": 1}));
}

#[test]
fn an_illegal_arguments_document_is_dropped_and_the_valid_calls_keep_their_order() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"b","function":{"name":"write","arguments":"{"}},{"index":2,"id":"c","function":{"name":"list","arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 1);
    let calls = tool_calls(
        &assembler
            .finish("p", true)
            .expect("the dropped call is local"),
    );
    let names: Vec<&str> = calls.iter().map(|call| call.1.as_str()).collect();
    assert_eq!(names, vec!["read", "list"]);
}

#[test]
fn empty_arguments_stay_an_empty_object_and_the_call_is_kept() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"todo_list","arguments":""}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 0);
    let calls = tool_calls(
        &assembler
            .finish("p", true)
            .expect("empty arguments are legal"),
    );
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].2, serde_json::json!({}));
}

#[test]
fn valid_non_object_arguments_are_kept() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"3"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 0);
    let calls = tool_calls(&assembler.finish("p", true).expect("legal JSON is legal"));
    assert_eq!(calls[0].2, serde_json::json!(3));
}

#[test]
fn dropped_tool_calls_counts_zero_one_and_many() {
    let all_valid = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"b","function":{"name":"list","arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[all_valid, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 0);

    let one_invalid = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"b","function":{"arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[one_invalid, &finish("tool_calls")],
    );
    assert_eq!(assembler.dropped_tool_calls(), 1);

    let three_invalid = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{"}},{"index":1,"id":"b","function":{"name":""}},{"index":2,"id":"c","function":{"name":"read","arguments":"[1"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[three_invalid, &finish("tool_calls")],
    );
    assert_eq!(assembler.dropped_tool_calls(), 3);
}

#[test]
fn finish_cancelled_drops_the_same_calls_and_keeps_the_valid_ones() {
    let payload = r#"{"choices":[{"delta":{"content":"partial","tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}},{"index":1,"id":"b","function":{"arguments":"{"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload]);
    assert_eq!(assembler.dropped_tool_calls(), 1);
    let completion = assembler.finish_cancelled("p");
    assert_eq!(completion.finish_reason, FinishReason::Cancelled);
    assert_eq!(completion_text(&completion), "partial");
    let calls = tool_calls(&completion);
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].1, "read");
}

#[test]
fn finish_reason_mapping_takes_tool_calls_only_with_a_surviving_call() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}}]}}]}"#;
    for raw in ["tool_calls", "function_call"] {
        let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish(raw)]);
        assert_eq!(
            assembler.finish("p", true).unwrap().finish_reason,
            FinishReason::ToolCalls,
            "{raw}"
        );
    }
}

#[test]
fn dropping_every_call_keeps_the_text_and_reports_length() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"arguments":"{}"}}]}}]}"#;
    let (_, assembler) = run(
        Compat::default(),
        1024,
        &[&text("here is the summary"), payload, &finish("tool_calls")],
    );
    assert_eq!(assembler.dropped_tool_calls(), 1);
    let completion = assembler.finish("p", true).expect("the text survives");
    assert_eq!(completion.finish_reason, FinishReason::Length);
    assert_eq!(completion_text(&completion), "here is the summary");
    assert!(tool_calls(&completion).is_empty());
}

#[test]
fn dropping_every_call_without_text_falls_back_to_one_empty_text_block() {
    let payload = r#"{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{"}}]}}]}"#;
    let (_, assembler) = run(Compat::default(), 1024, &[payload, &finish("tool_calls")]);
    assert_eq!(assembler.dropped_tool_calls(), 1);
    let completion = assembler
        .finish("p", true)
        .expect("an all-dropped round is legal");
    assert_eq!(completion.finish_reason, FinishReason::Length);
    assert_eq!(
        completion.message.content,
        vec![ContentBlock::Text {
            text: String::new()
        }]
    );
}

#[test]
fn a_reported_tool_calls_with_no_calls_becomes_length() {
    let (_, assembler) = run(Compat::default(), 1024, &[&finish("tool_calls")]);
    let completion = assembler
        .finish("p", true)
        .expect("no call is not a failure");
    assert_eq!(completion.finish_reason, FinishReason::Length);
}
