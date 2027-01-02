use rsia_protocol::{
    AgentId, AttachmentId, ReceiptId, SessionId, Timestamp, ToolCallId, TurnId, WorkspaceId,
};
use rsia_ui_model::wire::{
    CommandStatusWire, InteractionOptionWire, InteractionToneWire, InteractionViewWire,
    NoticeLevelWire, TodoItemViewWire, TodoStatusWire, TodoViewWire, ToolStatusWire,
    UiAttachmentWire, UiBlockWire, UiErrorWire, UiFactsWire, UiModelWire, UiNodeKindWire,
    UiNodeWire, UiPageWire, UsageViewWire,
};
use rsia_ui_model::{
    CommandStatus, InteractionTone, InteractionView, NoticeLevel, TodoItemView, TodoStatus,
    TodoView, ToolStatus, UiAttachment, UiBlock, UiError, UiFacts, UiModel, UiNodeId, UiNodeKind,
    UiPage, UsageView, from_wire,
};

fn ids() -> (SessionId, AgentId, WorkspaceId) {
    (
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        AgentId::parse("agent-a").unwrap(),
        WorkspaceId::parse("workspace-a").unwrap(),
    )
}

fn page(nodes: Vec<UiNodeWire>, facts: UiFactsWire) -> UiPageWire {
    let (session_id, agent_id, workspace_id) = ids();
    UiPageWire {
        session_id,
        agent_id,
        workspace_id,
        title: "demo".into(),
        security_profile: None,
        last_seq: 9,
        nodes,
        facts,
        has_more: false,
        next_before_seq: None,
    }
}

fn node(kind: UiNodeKindWire) -> UiNodeWire {
    UiNodeWire {
        id: "m-1".into(),
        seq: 9,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind,
    }
}

#[test]
fn wire_decodes_into_shared_types() {
    let wire = page(
        vec![node(UiNodeKindWire::Notice {
            level: NoticeLevelWire::Warning,
            text: "careful".into(),
        })],
        UiFactsWire::default(),
    );
    let page = from_wire(wire).unwrap();
    assert_eq!(page.last_seq, 9);
    assert_eq!(page.title, "demo");
    assert!(matches!(page.nodes[0].kind, UiNodeKind::Notice { .. }));
}

#[test]
fn unknown_kind_becomes_the_unsupported_placeholder() {
    let wire = UiNodeKindWire::Unsupported {
        kind: "hologram".into(),
    };
    let kind: UiNodeKind = wire.try_into().unwrap();
    assert_eq!(
        kind,
        UiNodeKind::Unsupported {
            kind: "hologram".into()
        }
    );
}

#[test]
fn page_fields_survive_decoding() {
    let (session_id, agent_id, workspace_id) = ids();
    let page = from_wire(page(
        vec![UiNodeWire {
            id: "tool-7".into(),
            seq: 12,
            turn_id: Some(TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()),
            created_at: Timestamp(1_700_000_000),
            revision: 3,
            kind: UiNodeKindWire::Command {
                text: "/status".into(),
                status: CommandStatusWire::Ok,
            },
        }],
        UiFactsWire::default(),
    ))
    .unwrap();

    assert_eq!(page.session_id, session_id);
    assert_eq!(page.agent_id, agent_id);
    assert_eq!(page.workspace_id, workspace_id);
    assert_eq!(page.nodes[0].id, UiNodeId("tool-7".into()));
    assert_eq!(page.nodes[0].seq, 12);
    assert_eq!(page.nodes[0].revision, 3);
    assert_eq!(page.nodes[0].created_at, Timestamp(1_700_000_000));
    assert_eq!(
        page.nodes[0].kind,
        UiNodeKind::Command {
            text: "/status".into(),
            status: CommandStatus::Ok,
        }
    );
}

#[test]
fn user_message_attachments_decode() {
    let attachment = UiAttachmentWire {
        attachment_id: AttachmentId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1D").unwrap(),
        name: "notes.md".into(),
        mime: "text/markdown".into(),
        size_bytes: 42,
    };
    let kind: UiNodeKind = UiNodeKindWire::UserMessage {
        text: "see attached".into(),
        producer: "kernel:user".into(),
        attachments: vec![attachment.clone()],
    }
    .try_into()
    .unwrap();

    assert_eq!(
        kind,
        UiNodeKind::UserMessage {
            text: "see attached".into(),
            producer: "kernel:user".into(),
            attachments: vec![UiAttachment {
                attachment_id: attachment.attachment_id,
                name: "notes.md".into(),
                mime: "text/markdown".into(),
                size_bytes: 42,
            }],
        }
    );
}

#[test]
fn assistant_blocks_and_error_decode() {
    let kind: UiNodeKind = UiNodeKindWire::AssistantMessage {
        blocks: vec![
            UiBlockWire::Reasoning { text: "hmm".into() },
            UiBlockWire::Text {
                text: "hello".into(),
            },
        ],
        streaming: false,
        error: Some(UiErrorWire {
            code: "provider_failed".into(),
            message: "boom".into(),
            retryable: true,
        }),
    }
    .try_into()
    .unwrap();

    assert_eq!(
        kind,
        UiNodeKind::AssistantMessage {
            blocks: vec![
                UiBlock::Reasoning("hmm".into()),
                UiBlock::Text("hello".into())
            ],
            streaming: false,
            error: Some(UiError {
                code: "provider_failed".into(),
                message: "boom".into(),
                retryable: true,
            }),
        }
    );
}

#[test]
fn every_tool_status_survives_decoding() {
    let cases = [
        (ToolStatusWire::Queued, ToolStatus::Queued, "queued"),
        (
            ToolStatusWire::Preparing,
            ToolStatus::Preparing,
            "preparing",
        ),
        (ToolStatusWire::Running, ToolStatus::Running, "running"),
        (ToolStatusWire::Ok, ToolStatus::Ok, "ok"),
        (ToolStatusWire::Failed, ToolStatus::Failed, "failed"),
        (ToolStatusWire::Denied, ToolStatus::Denied, "denied"),
        (ToolStatusWire::Timeout, ToolStatus::Timeout, "timeout"),
        (
            ToolStatusWire::Cancelled,
            ToolStatus::Cancelled,
            "cancelled",
        ),
        (ToolStatusWire::Unknown, ToolStatus::Unknown, "unknown"),
    ];

    for (wire, expected, spelling) in cases {
        let kind: UiNodeKind = UiNodeKindWire::ToolCall {
            call_id: ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
            parent_call_id: None,
            tool: "bash".into(),
            args_summary: "ls".into(),
            status: wire,
            elapsed_ms: Some(3),
            result_summary: "ok".into(),
            truncated: false,
            receipt: Some(ReceiptId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1F").unwrap()),
        }
        .try_into()
        .unwrap();

        let UiNodeKind::ToolCall {
            status,
            elapsed_ms,
            receipt,
            ..
        } = kind
        else {
            panic!("expected a tool call node");
        };
        assert_eq!(status, expected);
        assert_eq!(status.as_str(), spelling);
        assert_eq!(elapsed_ms, Some(3));
        assert!(receipt.is_some());
    }
}

#[test]
fn todo_status_spellings_match_the_wire() {
    let cases = [
        (TodoStatus::Pending, "pending"),
        (TodoStatus::InProgress, "in_progress"),
        (TodoStatus::Completed, "completed"),
        (TodoStatus::Cancelled, "cancelled"),
    ];
    for (status, spelling) in cases {
        assert_eq!(status.as_str(), spelling);
    }
    assert_eq!(TodoStatus::InProgress.as_str(), "in_progress");

    let wire_statuses = [
        TodoStatusWire::Pending,
        TodoStatusWire::InProgress,
        TodoStatusWire::Completed,
        TodoStatusWire::Cancelled,
    ];
    let decoded: Vec<TodoStatus> = wire_statuses.into_iter().map(TodoStatus::from).collect();
    assert_eq!(
        decoded,
        vec![
            TodoStatus::Pending,
            TodoStatus::InProgress,
            TodoStatus::Completed,
            TodoStatus::Cancelled,
        ]
    );
}

#[test]
fn facts_decode_with_every_section() {
    let facts = UiFactsWire {
        model: Some(UiModelWire {
            provider: "anthropic".into(),
            id: "claude".into(),
            effort: Some("high".into()),
        }),
        active_turn: Some(TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap()),
        todo: Some(TodoViewWire {
            version: 4,
            items: vec![
                TodoItemViewWire {
                    content: "write tests".into(),
                    status: TodoStatusWire::InProgress,
                },
                TodoItemViewWire {
                    content: "ship".into(),
                    status: TodoStatusWire::Pending,
                },
            ],
            fingerprint: "abc".into(),
        }),
        usage: Some(UsageViewWire {
            context_tokens: Some(10),
            context_window: Some(200),
            output_tokens: Some(3),
            cached_tokens: Some(1),
            cost_micros: Some(7),
            cache: None,
        }),
        pending_interaction: Some(InteractionViewWire {
            id: "approval-1".into(),
            title: "Run command?".into(),
            detail: "rm -rf build".into(),
            options: vec![InteractionOptionWire {
                id: "deny".into(),
                label: "Deny".into(),
                tone: Some(InteractionToneWire::Danger),
            }],
            can_remember: None,
            can_remember_session: None,
            suggestions: Vec::new(),
            display: Some(rsia_protocol::ApprovalDisplayView {
                action: rsia_protocol::ApprovalAction::RunCommand,
                target: "cargo test".into(),
            }),
        }),
        route: None,
    };

    let page = from_wire(page(vec![], facts)).unwrap();
    let facts = page.facts;
    assert_eq!(
        facts.model,
        Some(UiModel {
            provider: "anthropic".into(),
            id: "claude".into(),
            effort: Some("high".into()),
        })
    );
    assert_eq!(
        facts.todo,
        Some(TodoView {
            version: 4,
            items: vec![
                TodoItemView {
                    content: "write tests".into(),
                    status: TodoStatus::InProgress,
                },
                TodoItemView {
                    content: "ship".into(),
                    status: TodoStatus::Pending,
                },
            ],
            fingerprint: "abc".into(),
        })
    );
    assert_eq!(
        facts.usage,
        Some(UsageView {
            context_tokens: Some(10),
            context_window: Some(200),
            output_tokens: Some(3),
            cached_tokens: Some(1),
            cost_micros: Some(7),
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        })
    );
    let usage = facts.usage.as_ref().expect("usage");
    assert_eq!(usage.step_output_tokens, None);
    assert_eq!(usage.step_wall_time_ms, None);
    assert_eq!(
        facts.pending_interaction,
        Some(InteractionView {
            id: "approval-1".into(),
            title: "Run command?".into(),
            detail: "rm -rf build".into(),
            options: vec![rsia_ui_model::InteractionOption {
                id: "deny".into(),
                label: "Deny".into(),
                tone: Some(InteractionTone::Danger),
            }],
            can_remember: None,
            can_remember_session: None,
            suggestions: Vec::new(),
            display: Some(rsia_protocol::ApprovalDisplayView {
                action: rsia_protocol::ApprovalAction::RunCommand,
                target: "cargo test".into(),
            }),
        })
    );
}

#[test]
fn empty_facts_decode_to_none_sections() {
    let page: UiPage = from_wire(page(vec![], UiFactsWire::default())).unwrap();
    assert_eq!(page.facts, UiFacts::default());
}

#[test]
fn an_empty_node_id_is_a_decode_error_naming_the_id() {
    let mut wire_node = node(UiNodeKindWire::Notice {
        level: NoticeLevelWire::Info,
        text: "hi".into(),
    });
    wire_node.id.clear();

    let error = from_wire(page(vec![wire_node], UiFactsWire::default())).unwrap_err();
    assert_eq!(error.kind, "node.id");
}

#[test]
fn an_orphan_tool_card_decodes_with_an_empty_tool_name() {
    let wire_kind = UiNodeKindWire::ToolCall {
        call_id: ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1E").unwrap(),
        parent_call_id: None,
        tool: String::new(),
        args_summary: String::new(),
        status: ToolStatusWire::Queued,
        elapsed_ms: None,
        result_summary: String::new(),
        truncated: false,
        receipt: None,
    };
    let decoded = from_wire(page(vec![node(wire_kind)], UiFactsWire::default()))
        .expect("an orphan card is decodable");
    assert!(matches!(
        &decoded.nodes[0].kind,
        UiNodeKind::ToolCall { tool, .. } if tool.is_empty()
    ));
}

#[test]
fn notice_levels_decode() {
    for (wire, expected) in [
        (NoticeLevelWire::Info, NoticeLevel::Info),
        (NoticeLevelWire::Warning, NoticeLevel::Warning),
        (NoticeLevelWire::Error, NoticeLevel::Error),
    ] {
        let kind: UiNodeKind = UiNodeKindWire::Notice {
            level: wire,
            text: "t".into(),
        }
        .try_into()
        .unwrap();
        assert_eq!(
            kind,
            UiNodeKind::Notice {
                level: expected,
                text: "t".into()
            }
        );
    }
}

#[test]
fn bash_execution_fields_decode_in_order() {
    let kind: UiNodeKind = UiNodeKindWire::BashExecution {
        command: "cargo test".into(),
        output_tail: "12 passed".into(),
        exit_code: Some(1),
        cancelled: true,
        truncated: true,
        full_output_path: Some("/tmp/job.log".into()),
    }
    .try_into()
    .unwrap();

    assert_eq!(
        kind,
        UiNodeKind::BashExecution {
            command: "cargo test".into(),
            output_tail: "12 passed".into(),
            exit_code: Some(1),
            cancelled: true,
            truncated: true,
            full_output_path: Some("/tmp/job.log".into()),
        }
    );
}

#[test]
fn compaction_fields_decode_in_order() {
    let kind: UiNodeKind = UiNodeKindWire::Compaction {
        summary: "older turns".into(),
        tokens_before: 1234,
        custom_instructions: Some("keep decisions".into()),
    }
    .try_into()
    .unwrap();

    assert_eq!(
        kind,
        UiNodeKind::Compaction {
            summary: "older turns".into(),
            tokens_before: 1234,
            custom_instructions: Some("keep decisions".into()),
        }
    );
}

#[test]
fn cache_scopes_convert_and_an_empty_cache_is_dropped() {
    use rsia_ui_model::CacheCountsView;

    let wire: UsageViewWire = serde_json::from_value(serde_json::json!({
        "cache": {
            "session": {"read_tokens": 900, "prompt_tokens": 1000},
            "turn": {"read_tokens": 0, "prompt_tokens": 1000}
        }
    }))
    .unwrap();
    let view: UsageView = wire.into();
    let cache = view.cache.expect("both scopes are present");
    assert_eq!(cache.session.unwrap().hit_percent(), Some(90));
    assert_eq!(cache.turn.unwrap().hit_percent(), Some(0));

    let empty: UsageViewWire = serde_json::from_value(serde_json::json!({
        "cache": {"session": {"read_tokens": 1, "prompt_tokens": 0}}
    }))
    .unwrap();
    assert!(UsageView::from(empty).cache.is_none());

    let view = CacheCountsView::new(Some(1_200), Some(300), 1_000).unwrap();
    let wire: rsia_ui_model::wire::CacheCountsWire = view.into();
    assert_eq!(wire.read_tokens, 1_200);
    assert_eq!(wire.write_tokens, Some(300));
    assert_eq!(wire.prompt_tokens, 1_000);
    assert_eq!(CacheCountsView::from_wire(&wire), Some(view));
}
