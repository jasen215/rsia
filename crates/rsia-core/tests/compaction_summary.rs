#![allow(dead_code, unused_imports)]
//! Summary prompt, validation, redaction, and rule fallback (spec 65 §4d-4g).

use rsia_core::context::compaction::{
    INJECTION_GUARD, OMISSION_NOTICE, RuleSummaryInput, SUMMARY_HEADINGS, SummaryLimits,
    SummaryReject, assemble_model_summary, build_summary_instruction, goal_body,
    merge_user_messages, redact_summary, rule_summary, strip_stale_todo_sections, summary_hash,
    validate_summary,
};
use rsia_core::todo::{TodoItem, TodoStatus};
use rsia_protocol::{
    ContentBlock, ContextForm, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
    ToolCallId,
};
use serde_json::json;

fn limits() -> SummaryLimits {
    SummaryLimits {
        max_bytes: 8192,
        max_tokens: 2048,
    }
}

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

fn user(value: &str) -> SessionMessage {
    message(
        MessageRole::User,
        vec![ContentBlock::Text { text: value.into() }],
        None,
    )
}

fn assistant_calls(calls: &[(&str, serde_json::Value)]) -> SessionMessage {
    let content = calls
        .iter()
        .map(|(name, args)| ContentBlock::ToolCall {
            id: ToolCallId::new(),
            name: (*name).into(),
            args: args.clone(),
        })
        .collect();
    message(MessageRole::Assistant, content, None)
}

fn todo(content: &str, status: TodoStatus) -> TodoItem {
    TodoItem {
        content: content.into(),
        status,
    }
}

#[test]
fn the_instruction_has_the_guard_seven_headings_and_conditional_notice() {
    let prompt = build_summary_instruction(false, "the goal", Some("current"), None);
    assert!(prompt.contains(INJECTION_GUARD));
    for heading in SUMMARY_HEADINGS {
        assert!(prompt.contains(heading), "prompt is missing {heading}");
    }
    assert!(prompt.contains("Preserve user constraints verbatim."));
    assert!(prompt.contains("Do not call tools."));
    assert!(prompt.contains("the goal"));
    assert!(!prompt.contains(OMISSION_NOTICE));
    assert!(
        build_summary_instruction(true, "the goal", Some("current"), None)
            .contains(OMISSION_NOTICE)
    );
    assert!(prompt.contains("Current task:"));
}

#[test]
fn validation_requires_every_fixed_heading_and_rejects_empty() {
    assert_eq!(
        validate_summary("", "folded", &limits()),
        Err(SummaryReject::Empty)
    );
    assert_eq!(
        validate_summary("   \n\t", "folded", &limits()),
        Err(SummaryReject::Empty)
    );
    let missing = "## Goal\nx\n## Progress\n";
    assert_eq!(
        validate_summary(missing, "folded", &limits()),
        Err(SummaryReject::MissingHeading("All User Messages"))
    );

    let complete = "## Goal\nx\n## All User Messages\n- x\n## Constraints & Preferences\nx\n## Progress\nx\n## Key Decisions\nx\n## Next Steps\nx\n## Critical Context\nx\n";
    assert_eq!(validate_summary(complete, "folded", &limits()), Ok(()));

    // The alternate accepted forms are a markdown H1 and a plain label.
    let alternate = "# Goal\nx\n## All User Messages\n- x\nConstraints & Preferences:\nx\n## Progress\nx\n## Key Decisions\nx\n## Next Steps\nx\n## Critical Context\nx\n";
    assert_eq!(validate_summary(alternate, "folded", &limits()), Ok(()));

    // A longer heading that merely shares a prefix is not the heading.
    let prefixed = "## Goalie\nx\n## All User Messages\n- x\n## Constraints & Preferences\n## Progress\n## Key Decisions\n## Next Steps\n## Critical Context\n";
    assert_eq!(
        validate_summary(prefixed, "folded", &limits()),
        Err(SummaryReject::MissingHeading("Goal"))
    );
}

#[test]
fn the_kernel_goal_has_background_and_current_task() {
    let body = goal_body("original", Some("current"));
    assert!(body.contains("Original request (background):"));
    assert!(body.contains("original"));
    assert!(body.contains("Current task:"));
    assert!(body.contains("current"));
    assert!(!goal_body("same", None).contains("Current task:"));
}

#[test]
fn the_kernel_assembles_goal_and_cumulative_user_messages() {
    let model = "## Constraints & Preferences\na\n## Progress\nb\n## Key Decisions\nc\n## Next Steps\nd\n## Critical Context\ne\n";
    let assembled = assemble_model_summary(model, &goal_body("goal", None), "- first\n- second");
    assert!(assembled.contains("## Goal\nOriginal request (background):\ngoal"));
    assert!(assembled.contains("## All User Messages\n- first\n- second"));
    assert_eq!(validate_summary(&assembled, "folded", &limits()), Ok(()));

    let previous = "## All User Messages\n- first\n- second\n";
    let merged = merge_user_messages(
        Some(previous),
        &["second".to_string(), "third".to_string()],
        8192,
        512,
    );
    assert!(merged.find("first").unwrap() < merged.find("third").unwrap());
    assert_eq!(merged.matches("- second").count(), 1);
}

#[test]
fn a_model_summary_with_only_kernel_sections_is_rejected_as_empty() {
    let model = "## Goal\nx\n## All User Messages\n- x\n";
    let assembled = assemble_model_summary(model, "kernel goal", "- x");
    assert_eq!(
        validate_summary(&assembled, "folded", &limits()),
        Err(SummaryReject::MissingHeading("Constraints & Preferences"))
    );
}

#[test]
fn summary_limits_count_bytes_and_tokens_on_unicode() {
    let body = format!("## Goal\n{}\n## Next Steps\nx", "中".repeat(4000));
    // 4000 non-ASCII chars are 4000 tokens and more than 8192 bytes: both
    // ceilings are exceeded, so the summary is refused rather than truncated.
    assert_eq!(
        validate_summary(&body, "folded", &limits()),
        Err(SummaryReject::TooLong)
    );

    // The token ceiling is checked independently of the byte ceiling: this
    // summary is small in bytes but over a 4-token limit.
    let tiny_tokens = SummaryLimits {
        max_bytes: 8192,
        max_tokens: 4,
    };
    let complete = "## Goal\nx\n## All User Messages\n- x\n## Constraints & Preferences\nx\n## Progress\nx\n## Key Decisions\nx\n## Next Steps\nx\n## Critical Context\nx\n";
    assert_eq!(
        validate_summary(complete, "folded", &tiny_tokens),
        Err(SummaryReject::TooLong)
    );
}

#[test]
fn a_summary_equal_to_the_folded_text_is_verbatim() {
    let text = "## Goal\nsame\n## All User Messages\n- same\n## Constraints & Preferences\nx\n## Progress\nx\n## Key Decisions\nx\n## Next Steps\nx\n## Critical Context\nx\n";
    assert_eq!(
        validate_summary(text, text, &limits()),
        Err(SummaryReject::Verbatim)
    );
    // Whitespace-only differences do not launder a verbatim copy.
    let folded = text.replace('\n', "  \n\t");
    assert_eq!(
        validate_summary(text, &folded, &limits()),
        Err(SummaryReject::Verbatim)
    );
}

#[test]
fn redaction_replaces_a_secret_and_keeps_the_summary_shape() {
    let summary = "## Goal\nuse sk-abcdefghijklmnop\n## All User Messages\n- use sk-abcdefghijklmnop\n## Constraints & Preferences\nx\n## Progress\nx\n## Key Decisions\nx\n## Next Steps\nx\n## Critical Context\nx\n";
    let redacted = redact_summary(summary).unwrap();
    assert!(!redacted.contains("sk-abcdefghijklmnop"));
    assert!(redacted.contains("[[redacted:prefix.openai]]"));
    assert!(redacted.contains("## Goal"));
    assert!(validate_summary(&redacted, "folded", &limits()).is_ok());
}

#[test]
fn the_hash_is_sha256_hex_of_utf8_bytes() {
    assert_eq!(
        summary_hash("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    // Empty input and non-ASCII input hash their exact UTF-8 bytes.
    assert_eq!(
        summary_hash(""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        summary_hash("中"),
        "a567bdaa11367f260f0708391f4d10766b5962f565d9e432f17981a3584fe1e2"
    );
}

#[test]
fn the_rule_summary_is_deterministic_and_keeps_active_todos() {
    let messages = vec![
        user("First request"),
        user("Second request"),
        user("Please refactor the parser"),
        assistant_calls(&[
            ("read_file", json!({ "path": "src/parser.rs" })),
            ("bash", json!({ "cmd": "cargo test" })),
        ]),
    ];
    let todos = vec![
        todo("write tests", TodoStatus::InProgress),
        todo("ship it", TodoStatus::Pending),
        todo("old completed task", TodoStatus::Completed),
    ];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &todos,
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    };

    let first = rule_summary(&input);
    let second = rule_summary(&input);
    assert_eq!(first, second, "rule summary must be deterministic");

    for heading in SUMMARY_HEADINGS {
        assert!(first.contains(heading), "rule summary is missing {heading}");
    }
    assert!(first.contains("Please refactor the parser"));
    assert!(first.contains("- [in_progress] write tests"));
    assert!(first.contains("- [pending] ship it"));
    assert!(!first.contains("old completed task"));
    assert!(first.contains("read_file"));
    assert!(first.contains("bash"));
    assert!(first.contains("src/parser.rs"));
    assert!(validate_summary(&first, "folded", &limits()).is_ok());
}

#[test]
fn the_rule_summary_has_all_seven_sections_and_the_goal_excerpt() {
    let folded = vec![
        user("继续"),
        user("分析一下本项目的技术栈"),
        assistant_calls(&[("fs_read", json!({"path": "src/main.rs"}))]),
    ];
    let summary = rule_summary(&RuleSummaryInput {
        messages: &folded,
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "分析一下本项目的技术栈",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    for heading in SUMMARY_HEADINGS {
        assert!(
            summary.contains(&format!("## {heading}")),
            "missing {heading}"
        );
    }
    assert!(summary.contains("分析一下本项目的技术栈"));
    assert!(summary.contains("All User Messages"));
    assert!(summary.contains("- 分析一下本项目的技术栈"));
    assert!(!summary.contains("- 继续"));
}

#[test]
fn the_rule_summary_drops_snapshot_and_kernel_messages_from_user_messages() {
    let mut snapshot = user("snapshot body");
    snapshot.source.form = Some(ContextForm::Snapshot);
    snapshot.source.producer = "kernel:snapshot".into();
    let mut kernel = user("kernel body");
    kernel.source.producer = "kernel:todo".into();
    let summary = rule_summary(&RuleSummaryInput {
        messages: &[snapshot, kernel, user("real request")],
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "real request",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    assert!(summary.contains("- real request"));
    assert!(!summary.contains("snapshot body"));
    assert!(!summary.contains("kernel body"));
}

#[test]
fn the_rule_summary_carries_the_non_todo_previous_sections() {
    // The two todo-owned sections are re-rendered from `active_todos`, so only
    // the other sections are carried verbatim.
    let previous = "## Goal\nold goal\n## Key Decisions\nold decision";
    let messages = vec![user("new request")];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: Some(previous),
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    };
    let summary = rule_summary(&input);
    assert!(summary.contains(previous), "previous summary must survive");
    assert!(summary.contains("new request"));
}

#[test]
fn rule_summary_truncates_on_a_sentence_boundary() {
    // 200 sentences of 10 bytes each: the last full stop before 400 bytes is
    // the sentence boundary the summary must end on.
    let goal = "Sentence. ".repeat(200);
    assert_eq!(goal.len(), 2000);
    let messages = vec![user(&goal)];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 400,
        max_tokens: 1_000_000,
    };

    let summary = rule_summary(&input);
    assert!(summary.len() <= 400, "summary is {} bytes", summary.len());
    for heading in SUMMARY_HEADINGS {
        assert!(
            summary.contains(heading),
            "tight ceiling must keep the {heading} heading"
        );
    }
    // All six headings survive, so the output ends with the last heading; the
    // truncated Goal body itself must end on a complete sentence.
    let goal = summary
        .split("## All User Messages")
        .next()
        .unwrap()
        .trim_end();
    assert!(
        goal.ends_with('.') || goal.ends_with('。'),
        "goal must end on a sentence boundary: {goal:?}"
    );
    assert!(summary.starts_with("## Goal"));
}

#[test]
fn a_tight_ceiling_never_cuts_a_file_path_at_its_extension_dot() {
    let messages = vec![
        user("Fix it."),
        assistant_calls(&[("read_file", json!({ "path": "src/a.rs" }))]),
    ];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 320,
        max_tokens: 1_000_000,
    };
    let summary = rule_summary(&input);
    assert!(summary.len() <= 320, "summary is {} bytes", summary.len());
    for heading in SUMMARY_HEADINGS {
        assert!(summary.contains(heading), "missing {heading}");
    }
    // The critical-context body is truncated inside "then"; the dot in
    // "src/a.rs" is not a sentence end, so the whole path survives.
    assert!(
        summary.contains("src/a.rs"),
        "path was cut at its extension dot: {summary:?}"
    );
}

#[test]
fn the_rule_summary_keeps_the_last_three_user_messages_verbatim() {
    let messages = vec![
        user("alpha constraint"),
        user("beta constraint"),
        user("gamma constraint"),
        user("delta goal"),
    ];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    };
    let summary = rule_summary(&input);
    let constraints = summary
        .split("## Constraints & Preferences")
        .nth(1)
        .unwrap()
        .split("## Progress")
        .next()
        .unwrap();
    assert!(constraints.contains("beta constraint"));
    assert!(constraints.contains("gamma constraint"));
    assert!(constraints.contains("delta goal"));
    assert!(
        !constraints.contains("alpha constraint"),
        "only the last three user messages are constraints"
    );
    // "delta goal" is both the Goal and the newest constraint.
    assert!(summary.contains("Original request (background):\ndelta goal"));
}

#[test]
fn the_rule_summary_redacts_secrets_before_returning() {
    let messages = vec![user("rotate sk-abcdefghijklmnop now")];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: Some("previous sk-zyxwvutsrqponmlk"),
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    };
    let summary = rule_summary(&input);
    assert!(!summary.contains("sk-abcdefghijklmnop"));
    assert!(!summary.contains("sk-zyxwvutsrqponmlk"));
    assert!(summary.contains("[[redacted:prefix.openai]]"));
    assert!(validate_summary(&summary, "folded", &limits()).is_ok());
}

#[test]
fn a_kernel_follow_up_message_is_not_the_goal() {
    let mut kernel =
        user("[auto] You have 1 incomplete todos. Continue working, or update the todo tool.");
    kernel.source.producer = rsia_core::todo::TODO_FOLLOW_UP_PRODUCER.into();
    let messages = vec![user("Refactor the parser"), kernel];
    let input = RuleSummaryInput {
        messages: &messages,
        active_todos: &[],
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    };
    let summary = rule_summary(&input);
    assert!(summary.contains("Refactor the parser"));
    assert!(!summary.contains("[auto] You have 1 incomplete todos"));
}

#[test]
fn two_rule_summaries_do_not_stack_the_active_list() {
    let first = rule_summary(&RuleSummaryInput {
        messages: &[user("first goal")],
        active_todos: &[todo("old item", TodoStatus::InProgress)],
        previous_summary: None,
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    let second = rule_summary(&RuleSummaryInput {
        messages: &[user("second goal")],
        active_todos: &[todo("new item", TodoStatus::Pending)],
        previous_summary: Some(&first),
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    assert!(second.contains("new item"));
    assert!(!second.contains("old item"));
    assert_eq!(second.matches("## Progress").count(), 1);
    assert_eq!(second.matches("## Next Steps").count(), 1);
}

#[test]
fn a_todo_only_previous_summary_strips_to_empty() {
    let previous = "## Progress\nold progress\n## Next Steps\nold step";
    assert_eq!(strip_stale_todo_sections(previous), "");

    let summary = rule_summary(&RuleSummaryInput {
        messages: &[user("new goal")],
        active_todos: &[todo("new item", TodoStatus::InProgress)],
        previous_summary: Some(previous),
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    assert!(
        !summary.contains("Previous summary:"),
        "an all-todo previous summary leaves no block to carry: {summary:?}"
    );
    assert!(!summary.contains("old progress"));
    assert!(!summary.contains("old step"));
    assert_eq!(summary.matches("new item").count(), 1);
}

#[test]
fn the_stripper_accepts_heading_variants() {
    // `validate_summary` accepts `# Heading` and `Heading:`, so the stripper
    // must recognize the same forms instead of only the canonical `## `.
    let previous = "# Progress\nalpha body\n## Progress: \nbeta body\n## Next Steps\ngamma body\n## Key Decisions\nkeep me";
    let stripped = strip_stale_todo_sections(previous);
    assert!(!stripped.contains("alpha body"));
    assert!(!stripped.contains("beta body"));
    assert!(!stripped.contains("gamma body"));
    assert!(stripped.contains("keep me"));

    let summary = rule_summary(&RuleSummaryInput {
        messages: &[user("new goal")],
        active_todos: &[todo("new item", TodoStatus::InProgress)],
        previous_summary: Some(previous),
        goal_excerpt: "",
        current_task: None,
        max_bytes: 8192,
        max_tokens: 2048,
    });
    assert!(summary.contains("keep me"));
    assert!(!summary.contains("alpha body"));
    assert!(!summary.contains("beta body"));
    assert!(!summary.contains("gamma body"));
    assert_eq!(summary.matches("new item").count(), 1);
}
