#![allow(dead_code, unused_imports)]
//! Bounded compaction summary input tests (spec 65 §4 rule 4a-4b).

use rsia_core::context::compaction::{
    SummaryInputError, build_summary_input, select_summary_messages,
};
use rsia_core::context::estimate_tokens;
use rsia_protocol::{
    BlobRef, ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
    ToolCallId,
};
use serde_json::json;

fn message(
    role: MessageRole,
    content: Vec<ContentBlock>,
    tool_call_id: Option<ToolCallId>,
) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        content,
        MessageSource {
            producer: "test".into(),
            form: None,
        },
        tool_call_id,
        false,
        Timestamp::from_millis(0),
    )
    .unwrap()
}

fn text(value: &str) -> ContentBlock {
    ContentBlock::Text { text: value.into() }
}

fn user(value: &str) -> SessionMessage {
    message(MessageRole::User, vec![text(value)], None)
}

fn assistant(content: Vec<ContentBlock>) -> SessionMessage {
    message(MessageRole::Assistant, content, None)
}

fn tool_result(call: ToolCallId, value: &str) -> SessionMessage {
    message(MessageRole::Tool, vec![text(value)], Some(call))
}

fn hash() -> BlobRef {
    BlobRef::parse(&"a".repeat(64)).unwrap()
}

/// `n` user/assistant pairs, each tagged with its index.
fn groups(n: usize) -> Vec<SessionMessage> {
    (0..n)
        .flat_map(|index| {
            [
                user(&format!("group-{index}")),
                assistant(vec![text(&format!("reply-{index}"))]),
            ]
        })
        .collect()
}

#[test]
fn summary_messages_keep_the_newest_whole_groups_and_report_omission() {
    let messages = vec![user("old"), assistant(vec![text("middle")]), user("new")];
    let window = select_summary_messages(&messages, 6).unwrap();
    assert!(window.input_truncated);
    assert_eq!(window.messages.len(), 1);
    assert_eq!(window.messages[0].id, messages.last().unwrap().id);
}

#[test]
fn roles_use_markers_and_reasoning_is_omitted() {
    let messages = vec![
        user("hello"),
        assistant(vec![ContentBlock::Reasoning {
            text: "secret plan".into(),
            signature: None,
        }]),
        assistant(vec![text("hi")]),
        tool_result(ToolCallId::new(), "ok"),
    ];

    let input = build_summary_input(&messages, None, 10_000, 100).unwrap();

    assert!(input.text.contains("[User] hello"), "{}", input.text);
    assert!(input.text.contains("[Assistant] hi"), "{}", input.text);
    assert!(input.text.contains("[Tool result] ok"), "{}", input.text);
    assert!(!input.text.contains("secret plan"), "{}", input.text);
    assert!(!input.text.contains("Reasoning"), "{}", input.text);
    assert!(!input.input_truncated);
}

#[test]
fn tool_calls_render_their_name_and_canonical_args() {
    let call = ToolCallId::new();
    let messages = vec![assistant(vec![
        text("reading"),
        ContentBlock::ToolCall {
            id: call,
            name: "read_file".into(),
            args: json!({ "path": "a.txt", "limit": 10 }),
        },
    ])];

    let input = build_summary_input(&messages, None, 10_000, 100).unwrap();

    assert!(
        input
            .text
            .contains(r#"[Tool call] read_file({"limit":10,"path":"a.txt"})"#),
        "{}",
        input.text
    );
    assert!(input.text.contains("[Assistant] reading"), "{}", input.text);
}

#[test]
fn a_long_tool_result_is_cut_to_the_excerpt_limit() {
    let body = "x".repeat(5_000);
    let messages = vec![tool_result(ToolCallId::new(), &body)];

    let input = build_summary_input(&messages, None, 10_000, 100).unwrap();

    let expected = format!("[Tool result] {}", "x".repeat(100));
    assert_eq!(input.text, expected);
    assert_eq!(input.text.lines().count(), 1);
    assert!(!input.text.contains(&"x".repeat(101)));
}

#[test]
fn the_tool_result_excerpt_cap_is_per_result_not_per_block() {
    let messages = vec![message(
        MessageRole::Tool,
        vec![text("abc"), text("def")],
        Some(ToolCallId::new()),
    )];

    let input = build_summary_input(&messages, None, 10_000, 4).unwrap();

    assert_eq!(input.text, "[Tool result] abcd");
}

#[test]
fn a_multibyte_tool_result_is_cut_on_a_char_boundary() {
    let body = "中文🙂abc".repeat(100);
    let messages = vec![tool_result(ToolCallId::new(), &body)];

    let input = build_summary_input(&messages, None, 10_000, 3).unwrap();

    assert_eq!(input.text, "[Tool result] 中文🙂");
    assert_eq!(
        input.text.chars().count(),
        "[Tool result] ".chars().count() + 3
    );
}

#[test]
fn image_and_file_blocks_become_placeholders() {
    let messages = vec![assistant(vec![
        ContentBlock::Image {
            mime: "image/png".into(),
            blob: hash(),
        },
        ContentBlock::File {
            name: "a.txt".into(),
            mime: "text/plain".into(),
            blob: hash(),
        },
    ])];

    let input = build_summary_input(&messages, None, 10_000, 100).unwrap();

    assert!(
        input.text.contains("[image omitted: image/png]"),
        "{}",
        input.text
    );
    assert!(
        input.text.contains("[file omitted: a.txt]"),
        "{}",
        input.text
    );
    assert!(!input.text.contains(&"a".repeat(64)), "{}", input.text);
    assert!(
        !input.text.to_lowercase().contains("base64"),
        "{}",
        input.text
    );
}

#[test]
fn the_oldest_whole_group_is_dropped_and_declared() {
    let messages = groups(30);

    let input = build_summary_input(&messages, None, 12, 100).unwrap();

    assert!(input.input_truncated);
    assert!(input.text.contains("group-29"), "{}", input.text);
    assert!(!input.text.contains("group-0"), "{}", input.text);
    assert!(estimate_tokens(&input.text) <= 12);
}

#[test]
fn dropping_scales_to_thousands_of_groups() {
    let messages = groups(2_000);

    let input = build_summary_input(&messages, None, 12, 100).unwrap();

    assert!(input.input_truncated);
    assert!(input.text.contains("group-1999"), "{}", input.text);
    assert!(!input.text.contains("group-0 "), "{}", input.text);
    assert!(estimate_tokens(&input.text) <= 12);
}

#[test]
fn a_tool_group_is_dropped_whole() {
    let first = ToolCallId::new();
    let second = ToolCallId::new();
    let messages = vec![
        user("drop me"),
        assistant(vec![
            text("calling"),
            ContentBlock::ToolCall {
                id: first,
                name: "read_file".into(),
                args: json!({ "path": "a.txt" }),
            },
            ContentBlock::ToolCall {
                id: second,
                name: "read_file".into(),
                args: json!({ "path": "b.txt" }),
            },
        ]),
        tool_result(first, "first result"),
        tool_result(second, "second result"),
    ];

    let input = build_summary_input(&messages, None, 40, 100).unwrap();

    assert!(input.input_truncated);
    assert!(!input.text.contains("drop me"), "{}", input.text);
    assert!(input.text.contains("first result"), "{}", input.text);
    assert!(input.text.contains("second result"), "{}", input.text);
}

#[test]
fn a_previous_summary_is_prepended_verbatim() {
    let input = build_summary_input(&groups(2), Some("old summary body"), 10_000, 100).unwrap();

    assert!(
        input
            .text
            .starts_with("Previous summary:\nold summary body\n\nNew messages to fold:\n"),
        "{}",
        input.text
    );
    assert!(!input.input_truncated);
}

#[test]
fn an_excerpt_shortening_is_not_reported_as_group_truncation() {
    let body = "z".repeat(5_000);
    let messages = vec![
        assistant(vec![text("summary")]),
        tool_result(ToolCallId::new(), &body),
    ];

    let input = build_summary_input(&messages, None, 10, 100).unwrap();

    assert_eq!(input.text, "[Assistant] summary");
    assert!(!input.input_truncated);
}

#[test]
fn zero_excerpt_with_no_remaining_text_is_too_large() {
    let body = "z".repeat(5_000);
    let messages = vec![tool_result(ToolCallId::new(), &body)];

    let error = build_summary_input(&messages, Some("kept"), 20, 100).unwrap_err();

    assert_eq!(error, SummaryInputError::TooLarge);
}

#[test]
fn a_retained_but_empty_newest_group_is_too_large() {
    let messages = vec![assistant(vec![ContentBlock::Reasoning {
        text: "only thinking".into(),
        signature: None,
    }])];

    let error = build_summary_input(&messages, None, 10_000, 100).unwrap_err();

    assert_eq!(error, SummaryInputError::TooLarge);
}

#[test]
fn a_reasoning_signature_never_reaches_the_summary_input() {
    // The Text block keeps the group non-empty: a reasoning-only message
    // renders nothing and would fail as `TooLarge` before the assertion runs.
    let messages = vec![assistant(vec![
        ContentBlock::Reasoning {
            text: "plan".into(),
            signature: Some("sig-must-not-be-summarized".into()),
        },
        text("visible answer"),
    ])];

    let input = build_summary_input(&messages, None, 10_000, 100).unwrap();

    assert!(
        !input.text.contains("sig-must-not-be-summarized"),
        "{}",
        input.text
    );
}

#[test]
fn an_input_that_cannot_fit_even_after_trimming_is_too_large() {
    let summary = "x".repeat(10_000);
    let error = build_summary_input(&[], Some(&summary), 10, 100).unwrap_err();

    assert_eq!(error, SummaryInputError::TooLarge);
}
