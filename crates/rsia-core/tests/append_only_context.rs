#![allow(dead_code, unused_imports)]
use rsia_core::context::{ContextBudget, ContextBudgetError};

#[test]
fn the_budget_event_reports_the_window_derived_total() {
    let budget = ContextBudget::default();
    let effective = budget.effective_total(1_000_000, 991_808).unwrap();
    assert_eq!(effective, 981_808);
    assert_eq!(budget.total, None);
    assert!(matches!(
        budget.effective_total(2048, 1024),
        Err(ContextBudgetError::ContextBudgetTooSmall(_))
    ));
}

use rsia_core::context::records::TruncationReason;
use rsia_core::context::{BudgetInput, HistoryEntry, HistoryPolicy, build_budgeted_context};
use rsia_extension::{BudgetClass, Segment, SegmentKind};
use rsia_protocol::{
    ContentBlock, MessageId, MessageRole, MessageSource, SessionMessage, Timestamp,
};

fn user(seq: u64, text: &str) -> HistoryEntry {
    HistoryEntry {
        seq,
        message: SessionMessage::new(
            MessageId::new(),
            MessageRole::User,
            vec![ContentBlock::Text { text: text.into() }],
            MessageSource {
                producer: "cli".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap(),
    }
}

fn assistant_call(seq: u64, call: &str) -> HistoryEntry {
    HistoryEntry {
        seq,
        message: SessionMessage::new(
            MessageId::new(),
            MessageRole::Assistant,
            vec![ContentBlock::ToolCall {
                id: rsia_protocol::ToolCallId::parse(call).unwrap(),
                name: "bash".into(),
                args: serde_json::json!({}),
            }],
            MessageSource {
                producer: "agent".into(),
                form: None,
            },
            None,
            false,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap(),
    }
}

fn tool_result(seq: u64, call: &str, text: &str) -> HistoryEntry {
    HistoryEntry {
        seq,
        message: SessionMessage::new(
            MessageId::new(),
            MessageRole::Tool,
            vec![ContentBlock::Text { text: text.into() }],
            MessageSource {
                producer: "tool".into(),
                form: None,
            },
            Some(rsia_protocol::ToolCallId::parse(call).unwrap()),
            false,
            Timestamp::from_millis(seq as i64),
        )
        .unwrap(),
    }
}

fn input<'a>(
    history: &'a [HistoryEntry],
    budget: ContextBudget,
    policy: HistoryPolicy,
) -> BudgetInput<'a> {
    BudgetInput {
        request: Box::leak(Box::new(rsia_extension::ContextRequest::new(
            rsia_protocol::SessionId::new(),
            rsia_protocol::TurnId::new(),
            rsia_protocol::PresetId::new(),
            0,
            rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
            "/tmp",
        ))),
        segments: vec![
            Segment::new(
                SegmentKind::SafetyPreamble,
                "s",
                "safe",
                0,
                BudgetClass::Fixed,
                true,
            ),
            Segment::new(
                SegmentKind::BasePrompt,
                "b",
                "base",
                0,
                BudgetClass::Fixed,
                true,
            ),
        ],
        deduped: Vec::new(),
        history,
        history_pin: None,
        tool_table_json: "[]",
        tools: &[],
        tool_count: 0,
        budget,
        context_window: 1_000_000,
        call_input_limit: 981_808,
        model_max_output_tokens: 8_192,
        reserved_output_tokens: 0,
        system_prompt_hash: "system",
        truncated_total_prior: 0,
        history_policy: policy,
    }
}

#[test]
fn append_only_keeps_every_entry_and_writes_no_history_record() {
    let history: Vec<_> = (0..40).map(|i| user(i, "message")).collect();
    let built = build_budgeted_context(input(
        &history,
        ContextBudget::default(),
        HistoryPolicy::AppendOnly,
    ))
    .expect("append-only fits");
    assert_eq!(built.outbound_history.len(), history.len());
    assert!(
        built
            .truncated
            .iter()
            .all(|record| record.kind != SegmentKind::History)
    );
}

#[test]
fn append_only_reports_overflow_instead_of_dropping() {
    let history: Vec<_> = (0..500)
        .map(|i| user(i, "x".repeat(200).as_str()))
        .collect();
    let budget = ContextBudget {
        total: Some(2_000),
        ..ContextBudget::default()
    };
    let error = build_budgeted_context(input(&history, budget, HistoryPolicy::AppendOnly))
        .expect_err("full history exceeds the cap");
    assert!(matches!(
        error,
        rsia_core::context::ContextBudgetError::HistoryOverflow(_)
    ));
}

#[test]
fn emergency_trim_stops_near_ninety_percent() {
    let history: Vec<_> = (0..4_000)
        .map(|i| user(i, "x".repeat(100).as_str()))
        .collect();
    let budget = ContextBudget {
        total: Some(20_000),
        ..ContextBudget::default()
    };
    let built = build_budgeted_context(input(&history, budget, HistoryPolicy::EmergencyTrim))
        .expect("mandatory tail fits");
    assert!(built.tokens_estimated <= 18_000);
    assert!(built.outbound_history.len() < history.len());
    assert_eq!(
        built.truncated[0].reason,
        TruncationReason::EmergencyOverflow
    );
    assert!(!built.needs_emergency_trim());
}

#[test]
fn emergency_trim_never_splits_a_tool_pair() {
    let mut history = Vec::new();
    for i in 0..400u64 {
        history.push(assistant_call(i * 2, &format!("{i:026}")));
        history.push(tool_result(
            i * 2 + 1,
            &format!("{i:026}"),
            &"result ".repeat(100),
        ));
    }
    history.push(user(800, "continue"));
    let budget = ContextBudget {
        total: Some(20_000),
        ..ContextBudget::default()
    };
    let built = build_budgeted_context(input(&history, budget, HistoryPolicy::EmergencyTrim))
        .expect("mandatory tail fits");
    let kept: Vec<_> = built.outbound_history.iter().collect();
    for (index, message) in kept.iter().enumerate() {
        if message.role == MessageRole::Tool {
            assert!(
                index > 0 && kept[index - 1].role == MessageRole::Assistant,
                "a kept tool result lost its assistant call"
            );
        }
        if message.role == MessageRole::Assistant
            && message
                .content
                .iter()
                .any(|block| matches!(block, ContentBlock::ToolCall { .. }))
        {
            assert!(
                index + 1 < kept.len() && kept[index + 1].role == MessageRole::Tool,
                "a kept assistant call lost its tool result"
            );
        }
    }
}

#[test]
fn only_a_history_overflow_is_retryable_by_emergency_trim() {
    let history: Vec<_> = (0..500)
        .map(|i| user(i, "x".repeat(200).as_str()))
        .collect();
    let budget = ContextBudget {
        total: Some(2_000),
        ..ContextBudget::default()
    };
    let error = build_budgeted_context(input(&history, budget, HistoryPolicy::AppendOnly))
        .expect_err("full history exceeds the cap");
    assert!(error.is_history_overflow());

    let invalid = ContextBudgetError::ConfigInvalid {
        field: "total",
        value: 0,
    };
    assert!(!invalid.is_history_overflow());
}
