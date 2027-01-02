use rsia_protocol::{
    ApprovalId, ApprovalStatus, ContentBlock, ContextForm, ErrorCode, Event, EventId, MessageId,
    MessageRole, SessionEvent, SessionId, SessionMessage, Timestamp, ToolCallId, TurnEndReason,
    TurnId,
};
use rsia_ui_model::project::{
    BashResultView, COMPACTION_SUMMARY_MAX_BYTES, MessageView, NodeStamp, ToolResultView,
    TranscriptProjector, compaction_node, notice_text, project_assistant, project_tool_message,
    project_tool_result, project_user, tool_result_view,
};
use rsia_ui_model::{NoticeLevel, UiBlock, UiNode, UiNodeKind};
use serde_json::json;

fn session() -> SessionId {
    SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap()
}

fn event_id() -> EventId {
    EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()
}

fn stamp(seq: u64) -> NodeStamp {
    NodeStamp {
        seq,
        event_id: event_id(),
        turn_id: None,
        created_at: Timestamp::from_millis(1),
    }
}

fn message(
    id: &str,
    role: MessageRole,
    content: Vec<ContentBlock>,
    tool_call_id: Option<ToolCallId>,
    is_error: bool,
) -> SessionMessage {
    SessionMessage::new(
        MessageId::parse(id).unwrap(),
        role,
        content,
        rsia_protocol::MessageSource {
            producer: "rsia-tui".into(),
            form: None,
        },
        tool_call_id,
        is_error,
        Timestamp::from_millis(1),
    )
    .unwrap()
}

fn event(seq: u64, event: SessionEvent) -> Event {
    Event {
        id: event_id(),
        session_id: session(),
        seq,
        event,
        causation_id: None,
        correlation_id: None,
        turn_context_id: None,
        created_at: Timestamp::from_millis(1),
    }
}

#[test]
fn snapshot_user_message_creates_no_node() {
    let mut message = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1M",
        MessageRole::User,
        vec![ContentBlock::Text {
            text: "context".into(),
        }],
        None,
        false,
    );
    message.source.form = Some(ContextForm::Snapshot);
    let mut nodes = Vec::new();
    let view = MessageView::from(&message);
    assert!(project_user(&mut nodes, &view, stamp(1)).is_none());
    assert!(nodes.is_empty());
}

#[test]
fn an_is_error_flag_adds_no_bubble_and_no_error_field() {
    let call = ToolCallId::new();
    let tool_only = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1F",
        MessageRole::Assistant,
        vec![ContentBlock::ToolCall {
            id: call,
            name: "bash".into(),
            args: json!({"command": "ls"}),
        }],
        None,
        true,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&tool_only), stamp(3));
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id.0, format!("call:{call}"));

    let with_text = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        MessageRole::Assistant,
        vec![ContentBlock::Text {
            text: "closing line".into(),
        }],
        None,
        true,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&with_text), stamp(4));
    assert_eq!(nodes.len(), 1);
    let UiNodeKind::AssistantMessage { blocks, error, .. } = &nodes[0].kind else {
        panic!("expected an assistant message, got {:?}", nodes[0].kind);
    };
    assert_eq!(blocks, &[UiBlock::Text("closing line".into())]);
    assert!(
        error.is_none(),
        "is_error carries no reason and must not become an error line"
    );
}

#[test]
fn an_empty_failed_assistant_message_creates_no_node() {
    let empty = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        MessageRole::Assistant,
        Vec::new(),
        None,
        true,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&empty), stamp(3));
    assert!(nodes.is_empty());
}

#[test]
fn an_approval_event_creates_no_node() {
    let approval_id = ApprovalId::new();
    let mut projector = TranscriptProjector::new();
    projector.push(&event(
        1,
        SessionEvent::approval(approval_id, ApprovalStatus::Pending),
    ));
    projector.push(&event(
        2,
        SessionEvent::approval(approval_id, ApprovalStatus::Approved),
    ));
    assert!(
        projector.finish(None).is_empty(),
        "approval history is not a transcript node (45.8 AC-8)"
    );
}

#[test]
fn an_expired_approval_projects_one_warning_notice() {
    let approval_id = ApprovalId::new();
    let short: String = approval_id.to_string().chars().take(8).collect();
    let expired = event(
        1,
        SessionEvent::approval(approval_id, ApprovalStatus::Expired),
    );
    let denied = event(
        2,
        SessionEvent::approval(ApprovalId::new(), ApprovalStatus::Denied),
    );

    let mut projector = TranscriptProjector::new();
    projector.push(&expired);
    let nodes = projector.finish(None);
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id.0, format!("event:{}", event_id()));
    assert_eq!(
        nodes[0].kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Warning,
            text: format!("approval {short} expired before an answer; the tool was not run"),
        }
    );

    let mut replay = TranscriptProjector::new();
    replay.push(&expired);
    assert_eq!(replay.finish(None), nodes, "the same event keeps its id");

    let mut denied_projector = TranscriptProjector::new();
    denied_projector.push(&denied);
    assert!(
        denied_projector.finish(None).is_empty(),
        "a denial is not a notice"
    );
}

#[test]
fn orphan_tool_result_creates_a_standalone_call_node() {
    let call = ToolCallId::new();
    let mut nodes = Vec::new();
    let result = ToolResultView {
        summary: "orphan output".into(),
        truncated: false,
        bash: None,
    };
    project_tool_result(&mut nodes, call, false, &result, stamp(4)).unwrap();
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0].id.0, format!("call:{call}"));
    let UiNodeKind::ToolCall {
        status,
        result_summary,
        ..
    } = &nodes[0].kind
    else {
        panic!("expected a tool card");
    };
    assert_eq!(*status, rsia_ui_model::ToolStatus::Ok);
    assert_eq!(result_summary, "orphan output");
}

fn bash_call_nodes(call: ToolCallId) -> Vec<UiNode> {
    let assistant = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        MessageRole::Assistant,
        vec![ContentBlock::ToolCall {
            id: call,
            name: "bash".into(),
            args: json!({"command": "false"}),
        }],
        None,
        false,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&assistant), stamp(5));
    nodes
}

#[test]
fn tool_result_view_always_fills_a_bash_view_from_text() {
    let content = [ContentBlock::Text {
        text: "plain tool output".to_owned(),
    }];
    let view = tool_result_view(&content);
    assert_eq!(view.summary, "plain tool output");
    assert!(!view.truncated);
    assert_eq!(
        view.bash,
        Some(BashResultView {
            output_tail: "plain tool output".to_owned(),
            exit_code: None,
            cancelled: false,
        })
    );
}

#[test]
fn an_old_json_envelope_is_rendered_as_plain_text() {
    let text = json!({"output": "old", "exit_code": 3}).to_string();
    let content = [ContentBlock::Text { text: text.clone() }];
    let view = tool_result_view(&content);
    let bash = view.bash.expect("a bash view");
    assert_eq!(bash.output_tail, text);
    assert_ne!(bash.output_tail, "old");
    assert_eq!(bash.exit_code, None);
}

#[test]
fn a_plain_bash_result_takes_its_terminal_state_from_is_error() {
    for (is_error, expected) in [(true, Some(1)), (false, Some(0))] {
        let call = ToolCallId::new();
        let mut nodes = bash_call_nodes(call);
        let tool = message(
            "01JCE7Y8Z6QK4M2N8V3T5B9X1T",
            MessageRole::Tool,
            vec![ContentBlock::Text {
                text: "tail text".to_owned(),
            }],
            Some(call),
            is_error,
        );
        project_tool_message(&mut nodes, &MessageView::from(&tool), stamp(6)).unwrap();
        let UiNodeKind::BashExecution {
            output_tail,
            exit_code,
            cancelled,
            truncated,
            ..
        } = &nodes[0].kind
        else {
            panic!("expected a bash card");
        };
        assert_eq!(output_tail, "tail text");
        assert_eq!(*exit_code, expected);
        assert!(!cancelled);
        assert!(!truncated);
    }
}

#[test]
fn a_structured_exit_code_is_kept_when_the_view_carries_one() {
    let call = ToolCallId::new();
    let mut nodes = bash_call_nodes(call);
    let result = ToolResultView {
        summary: "t".to_owned(),
        truncated: false,
        bash: Some(BashResultView {
            output_tail: "t".to_owned(),
            exit_code: Some(3),
            cancelled: false,
        }),
    };
    project_tool_result(&mut nodes, call, false, &result, stamp(6));
    let UiNodeKind::BashExecution { exit_code, .. } = &nodes[0].kind else {
        panic!("expected a bash card");
    };
    assert_eq!(*exit_code, Some(3));
}

#[test]
fn an_old_json_record_projects_as_plain_text_with_the_is_error_state() {
    let call = ToolCallId::new();
    let mut nodes = bash_call_nodes(call);
    let text = json!({"output": "old", "exit_code": 0}).to_string();
    let tool = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1T",
        MessageRole::Tool,
        vec![ContentBlock::Text { text }],
        Some(call),
        true,
    );
    project_tool_message(&mut nodes, &MessageView::from(&tool), stamp(6)).unwrap();
    let UiNodeKind::BashExecution {
        output_tail,
        exit_code,
        ..
    } = &nodes[0].kind
    else {
        panic!("expected a bash card");
    };
    assert!(output_tail.contains("\"output\""), "{output_tail}");
    assert!(output_tail.contains("\"exit_code\""), "{output_tail}");
    assert_eq!(*exit_code, Some(1));
}

#[test]
fn one_megabyte_output_is_truncated_on_a_char_boundary() {
    let text = "é".repeat(600_000);
    let tool = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1T",
        MessageRole::Tool,
        vec![ContentBlock::Text { text }],
        Some(ToolCallId::new()),
        false,
    );
    let view = MessageView::from(&tool);
    let result = rsia_ui_model::project::tool_result_view(view.content);
    assert!(result.truncated);
    assert!(result.summary.len() <= 4096);
    assert!(std::str::from_utf8(result.summary.as_bytes()).is_ok());
    assert!(serde_json::to_string(&result.summary).is_ok());
}

#[test]
fn notice_text_is_capped_at_4096_bytes() {
    let payload = json!({ "message": "x".repeat(10_000) });
    assert_eq!(notice_text("custom", &payload).len(), 4096);
    let compaction = compaction_node(stamp(7), &"y".repeat(20_000), 10);
    let UiNodeKind::Compaction { summary, .. } = &compaction.kind else {
        panic!("expected compaction");
    };
    assert_eq!(summary.len(), COMPACTION_SUMMARY_MAX_BYTES);
}

#[test]
fn projector_matches_expected_ids_and_order() {
    let turn = TurnId::new();
    let call = ToolCallId::new();
    let user = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1X",
        MessageRole::User,
        vec![ContentBlock::Text { text: "hi".into() }],
        None,
        false,
    );
    let assistant = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1A",
        MessageRole::Assistant,
        vec![
            ContentBlock::Text {
                text: "working".into(),
            },
            ContentBlock::ToolCall {
                id: call,
                name: "fs.read".into(),
                args: json!({"path": "x"}),
            },
        ],
        None,
        false,
    );
    let tool = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1T",
        MessageRole::Tool,
        vec![ContentBlock::Text {
            text: "contents".into(),
        }],
        Some(call),
        false,
    );
    let mut projector = TranscriptProjector::new();
    projector.push(&event(
        1,
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: user.id,
        },
    ));
    projector.push(&event(2, SessionEvent::Message(user.clone())));
    projector.push(&event(3, SessionEvent::Message(assistant.clone())));
    projector.push(&event(4, SessionEvent::Message(tool)));
    projector.push(&event(
        5,
        SessionEvent::Compaction {
            summary: "compacted".into(),
            shadowed_event_ids: Vec::new(),
            first_kept_event_id: None,
            tokens_before: 10,
            tokens_after: 2,
        },
    ));
    projector.push(&event(
        6,
        SessionEvent::Custom {
            kind: "session.archived".into(),
            payload: json!({"message": "archived"}),
            display: true,
        },
    ));
    let nodes = projector.finish(None);
    assert_eq!(
        nodes
            .iter()
            .map(|node| node.id.0.as_str())
            .collect::<Vec<_>>(),
        [
            format!("message:{}", user.id),
            format!("message:{}", assistant.id),
            format!("call:{call}"),
            format!("compaction:{}", event_id()),
            format!("event:{}", event_id()),
        ]
    );
    let call_node = nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{call}"))
        .unwrap();
    assert!(matches!(
        &call_node.kind,
        UiNodeKind::ToolCall {
            status: rsia_ui_model::ToolStatus::Ok,
            ..
        }
    ));
}

#[test]
fn a_rebuilt_tool_card_stores_the_same_display_summary() {
    const MSG: &str = "01JCE7Y8Z6QK4M2N8V3T5B9Z1A";
    const CALL: &str = "01JCE7Y8Z6QK4M2N8V3T5B9C1A";
    let assistant = message(
        MSG,
        MessageRole::Assistant,
        vec![ContentBlock::ToolCall {
            id: ToolCallId::parse(CALL).expect("fixture call id"),
            name: "shell_exec".into(),
            args: json!({"command": "git diff --stat"}),
        }],
        None,
        false,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&assistant), stamp(5));
    let node = nodes
        .iter()
        .find(|node| node.id.0 == format!("call:{CALL}"))
        .expect("rebuilt tool card");
    match &node.kind {
        UiNodeKind::ToolCall {
            tool, args_summary, ..
        } => {
            assert_eq!(tool, "shell_exec");
            assert_eq!(args_summary, "git diff --stat");
        }
        other => panic!("expected a tool card, got {other:?}"),
    }
}

#[test]
fn assistant_text_split_by_a_reasoning_tail_projects_as_one_block() {
    let assistant = message(
        "01JCE7Y8Z6QK4M2N8V3T5B9X1D",
        MessageRole::Assistant,
        vec![
            ContentBlock::Reasoning {
                text: "Let me look".into(),
                signature: None,
            },
            ContentBlock::Text { text: "RS".into() },
            ContentBlock::Reasoning {
                text: ".".into(),
                signature: None,
            },
            ContentBlock::Text {
                text: "IA GLOBAL：韩先生 你好".into(),
            },
        ],
        None,
        false,
    );
    let mut nodes = Vec::new();
    project_assistant(&mut nodes, &MessageView::from(&assistant), stamp(5));
    let UiNodeKind::AssistantMessage { blocks, .. } = &nodes[0].kind else {
        panic!("expected an assistant bubble");
    };
    assert_eq!(
        blocks,
        &vec![
            rsia_ui_model::UiBlock::Reasoning("Let me look".into()),
            rsia_ui_model::UiBlock::Text("RSIA GLOBAL：韩先生 你好".into()),
            rsia_ui_model::UiBlock::Reasoning(".".into()),
        ]
    );
}

fn turn_end(seq: u64, turn: TurnId, reason: TurnEndReason, error_code: Option<ErrorCode>) -> Event {
    event(
        seq,
        SessionEvent::TurnEnd {
            turn_id: turn,
            reason,
            output_message_id: None,
            finish_reason: None,
            usage: None,
            error_code,
            abort_cause: None,
        },
    )
}

#[test]
fn a_failed_turn_end_projects_one_error_notice() {
    let turn = TurnId::new();
    let mut projector = TranscriptProjector::new();
    projector.push(&event(
        1,
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: MessageId::new(),
        },
    ));
    projector.push(&turn_end(
        2,
        turn,
        TurnEndReason::Failed,
        Some(ErrorCode::InternalError),
    ));

    let nodes = projector.finish(None);
    assert_eq!(nodes.len(), 1);
    let node = &nodes[0];
    assert_eq!(node.id.0, format!("event:{}", event_id()));
    assert_eq!(node.seq, 2);
    assert_eq!(node.turn_id, Some(turn));
    assert!(matches!(
        &node.kind,
        UiNodeKind::Notice {
            level: NoticeLevel::Error,
            text,
        } if text == "turn failed: internal_error"
    ));
}

#[test]
fn a_failed_turn_end_without_a_code_still_projects_unknown() {
    let turn = TurnId::new();
    let mut projector = TranscriptProjector::new();
    projector.push(&event(
        1,
        SessionEvent::TurnStart {
            turn_id: turn,
            input_message_id: MessageId::new(),
        },
    ));
    projector.push(&turn_end(2, turn, TurnEndReason::Failed, None));

    let nodes = projector.finish(None);
    assert_eq!(nodes.len(), 1);
    assert!(matches!(
        &nodes[0].kind,
        UiNodeKind::Notice { text, .. } if text == "turn failed: unknown"
    ));
}

#[test]
fn only_a_failed_turn_end_projects_a_notice() {
    for reason in [
        TurnEndReason::Completed,
        TurnEndReason::Cancelled,
        TurnEndReason::Forked,
        TurnEndReason::BudgetExceeded,
    ] {
        let turn = TurnId::new();
        let mut projector = TranscriptProjector::new();
        projector.push(&event(
            1,
            SessionEvent::TurnStart {
                turn_id: turn,
                input_message_id: MessageId::new(),
            },
        ));
        projector.push(&turn_end(2, turn, reason, None));
        assert!(
            projector
                .finish(None)
                .iter()
                .all(|node| !matches!(&node.kind, UiNodeKind::Notice { .. })),
            "{reason:?} must not add a notice"
        );
    }
}
