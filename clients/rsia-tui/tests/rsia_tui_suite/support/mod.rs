//! Shared fixtures for the `rsia-tui` integration tests.

// The rsia-tui suite binary declares this module once, so a fixture used by
// one test file looks unused to the others.
#![allow(dead_code, unused_imports)]

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use rsia_protocol::{AgentId, SessionId, WorkspaceId};
use rsia_tui::{
    DetailLevel, EffortPickerState, ModelPickerState, PanelState, ResumeStatus, SessionPickerState,
    SessionRef, TuiView, render_buffer,
};
use rsia_ui_model::{
    InteractionOption, InteractionView, NoticeLevel, TodoItemView, TodoStatus, TodoView,
    ToolStatus, UiFacts, UiModel, UiNode, UiNodeId, UiNodeKind, UiPage, UsageView,
};

use rsia_protocol::{EventId, NotificationEnvelope, ReceiptId, Timestamp, ToolCallId, TurnId};

/// A scripted `approval.requested` notification at seq 1.
pub fn approval_requested(session: SessionId, approval_id: &str) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "approval.requested",
        "1.0",
        EventId::new(),
        session,
        1,
        Timestamp::from_millis(0),
        serde_json::json!({
            "approval_id": approval_id,
            "tool_id": "bash",
            "summary": "run ls",
            "can_remember": true,
            "suggestions": [{
                "scope": "project",
                "matcher": {"type": "command_prefix", "argv": ["ls"]},
                "summary": "always allow ls (this project)"
            }]
        }),
    )
}

/// A scripted `approval.decided` notification at seq 2.
pub fn approval_decided(session: SessionId, approval_id: &str) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "approval.decided",
        "1.0",
        EventId::new(),
        session,
        2,
        Timestamp::from_millis(0),
        serde_json::json!({"approval_id": approval_id, "decision": "allow"}),
    )
}

/// A scripted durable `notice.appended` carrying one approval-rule text.
pub fn approval_rule_notice(session: SessionId, text: &str) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "notice.appended",
        "1.0",
        EventId::new(),
        session,
        3,
        Timestamp::from_millis(0),
        serde_json::json!({"kind": "approval_rule", "text": text}),
    )
}

/// A `session.list` summary fixture for `id`.
///
/// Agent `agent-a`, workspace `workspace-a`, created at 0, three turns, not
/// archived. Mirrors the fixture used by `tests/rsia_tui_suite/picker.rs`.
pub fn summary(id: &str) -> rsia_protocol::SessionSummary {
    rsia_protocol::SessionSummary {
        session_id: SessionId::parse(id).unwrap(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: "workspace-a".to_string(),
        created_at: Timestamp::from_millis(0),
        last_seq: 3,
        turn_count: 3,
        archived: false,
        origin: None,
        security_profile: None,
    }
}

/// The transcript rows as plain text at the given width.
pub fn transcript_rows(view: &TuiView, width: u16) -> Vec<String> {
    rsia_tui::transcript_lines(view, width)
        .iter()
        .map(ToString::to_string)
        .collect()
}

/// The one row index that contains `needle`, exactly once.
pub fn row_at(rows: &[String], needle: &str) -> usize {
    let hits = rows
        .iter()
        .enumerate()
        .filter(|(_, row)| row.contains(needle))
        .map(|(index, _)| index)
        .collect::<Vec<_>>();
    assert_eq!(hits.len(), 1, "{needle:?} appears {} times", hits.len());
    hits[0]
}

/// A view with an empty transcript and no todo list.
pub fn view() -> TuiView {
    let page = empty_page();
    TuiView {
        session: SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: SessionPickerState::default(),
        model_picker: ModelPickerState::default(),
        effort_picker: EffortPickerState::default(),
        session_model: Default::default(),
        session_effort: Default::default(),
        page,
        connection: ResumeStatus::Attached,
        draft: String::new(),
        draft_cursor: 0,
        draft_selection: None,
        shell_run: None,
        transcript_scroll: 0,
        detail: DetailLevel::default(),
        spinner_frame: 0,
        panel: PanelState::default(),
        expanded_tool: None,
        pending_load_older: false,
        approval: Default::default(),
        note: None,
        pending_submit: false,
        queued_inputs: Vec::new(),
        step_output_tokens: None,
        step_elapsed: None,
        copy: rsia_tui::CopyState::default(),
        completion: rsia_tui::CompletionState::default(),
        skills: Vec::new(),
        skills_available: false,
        mcp_loaded: None,
        replay_active: false,
        replay: None,
        catching_up: false,
        keybindings: rsia_keymap::DEFAULT_BINDINGS.to_vec(),
        agent: "agent".to_string(),
        workspace: "workspace".to_string(),
        directory: "workspace".to_string(),
        branch: None,
    }
}

/// A view whose transcript ends with three tool calls, ids `call:1` to
/// `call:3`, in ascending sequence order.
pub fn view_with_three_calls() -> TuiView {
    let nodes = (1..=3)
        .map(|index| {
            let mut node = child_call();
            node.id = UiNodeId(format!("call:{index}"));
            node
        })
        .collect();
    view_with_nodes(nodes)
}

/// A key event with the given code and modifiers.
pub const fn key(code: KeyCode, modifiers: KeyModifiers) -> KeyEvent {
    KeyEvent::new(code, modifiers)
}

/// A completed `BashExecution` card with the given node id.
pub fn bash_node(id: &str) -> UiNode {
    let mut node = node(UiNodeKind::BashExecution {
        command: "echo fixture".to_string(),
        output_tail: String::new(),
        exit_code: Some(0),
        cancelled: false,
        truncated: false,
        full_output_path: None,
    });
    node.id = UiNodeId(id.to_string());
    node
}

/// A `BashExecution` card with the given fields.
pub fn bash_card(
    exit_code: Option<i32>,
    cancelled: bool,
    turn_id: Option<TurnId>,
    output_tail: &str,
    truncated: bool,
    full_output_path: Option<&str>,
) -> UiNode {
    let mut node = bash_node("bash:fixture");
    node.turn_id = turn_id;
    if let UiNodeKind::BashExecution {
        output_tail: tail,
        exit_code: code,
        cancelled: is_cancelled,
        truncated: is_truncated,
        full_output_path: path,
        ..
    } = &mut node.kind
    {
        *tail = output_tail.to_string();
        *code = exit_code;
        *is_cancelled = cancelled;
        *is_truncated = truncated;
        *path = full_output_path.map(str::to_string);
    }
    node
}

/// The text of every bash line for `node` at `width`.
pub fn rendered_bash(
    node: &UiNode,
    detail: DetailLevel,
    width: u16,
    expanded: bool,
    active_turn: Option<&TurnId>,
) -> String {
    join_lines(&rsia_tui::bash_lines(
        node,
        detail,
        width,
        expanded,
        active_turn,
    ))
}

/// A view whose page carries one pending todo item.
pub fn view_with_todo() -> TuiView {
    let mut view = view();
    view.page.facts.todo = Some(TodoView {
        version: 1,
        items: vec![TodoItemView {
            content: "write the layout plan".to_string(),
            status: TodoStatus::Pending,
        }],
        fingerprint: "fixture".to_string(),
    });
    view
}

fn empty_page() -> UiPage {
    UiPage {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        title: "layout".to_string(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    }
}

/// A view whose page carries `nodes` in order.
pub fn view_with_nodes(mut nodes: Vec<UiNode>) -> TuiView {
    let mut view = view();
    for (index, node) in nodes.iter_mut().enumerate() {
        node.seq = u64::try_from(index).unwrap_or(u64::MAX);
    }
    view.page.nodes = nodes;
    view
}

/// An informational notice node.
pub fn notice(text: &str) -> UiNode {
    node(UiNodeKind::Notice {
        level: NoticeLevel::Info,
        text: text.to_string(),
    })
}

/// A notice node at `level`.
pub fn notice_with_level(level: NoticeLevel, text: &str) -> UiNode {
    node(UiNodeKind::Notice {
        level,
        text: text.to_string(),
    })
}

/// An informational notice with the fixed id `notice:fixture`.
pub fn notice_node(text: &str) -> UiNode {
    let mut node = node(UiNodeKind::Notice {
        level: NoticeLevel::Info,
        text: text.to_string(),
    });
    node.id = UiNodeId("notice:fixture".to_string());
    node
}

/// A node kind this build does not know.
pub fn unsupported(kind: &str) -> UiNode {
    node(UiNodeKind::Unsupported {
        kind: kind.to_string(),
    })
}

/// Despite the name, this is a `ToolCall` node: the brief renders it through
/// `tool_lines`, and a single `AssistantMessage` has no tool-result body. It
/// carries `result_lines` result lines, the first containing "reasoning" so a
/// detail level that hides the result body is observable.
pub fn assistant_with_reasoning_and_tool_result(result_lines: usize) -> UiNode {
    let body = (1..=result_lines)
        .map(|line| {
            if line == 1 {
                format!("result line {line}: reasoning")
            } else {
                format!("result line {line}")
            }
        })
        .collect::<Vec<_>>()
        .join("\n");
    tool_node(
        "bash",
        None,
        ToolStatus::Ok,
        Some(1_200),
        &body,
        false,
        None,
    )
}

/// A running child tool call.
pub fn child_call() -> UiNode {
    let parent = ToolCallId::new();
    tool_node(
        "bash",
        Some(parent),
        ToolStatus::Running,
        Some(300),
        "",
        false,
        None,
    )
}

/// A failed call that still carries a receipt.
pub fn failed_call_with_receipt() -> UiNode {
    tool_node(
        "bash",
        None,
        ToolStatus::Failed,
        Some(40),
        "boom",
        false,
        Some(ReceiptId::new()),
    )
}

fn tool_node(
    tool: &str,
    parent_call_id: Option<ToolCallId>,
    status: ToolStatus,
    elapsed_ms: Option<u64>,
    result_summary: &str,
    truncated: bool,
    receipt: Option<ReceiptId>,
) -> UiNode {
    node(UiNodeKind::ToolCall {
        call_id: ToolCallId::new(),
        parent_call_id,
        tool: tool.to_string(),
        args_summary: "echo fixture".to_string(),
        status,
        elapsed_ms,
        result_summary: result_summary.to_string(),
        truncated,
        receipt,
    })
}

/// A `ToolCall` card with the given id, tool name, and status.
pub fn activity_card(id: &str, tool: &str, status: ToolStatus) -> UiNode {
    let mut node = tool_node(tool, None, status, None, "", false, None);
    node.id = UiNodeId(id.to_string());
    node
}

fn node(kind: UiNodeKind) -> UiNode {
    UiNode {
        id: UiNodeId(UiNodeId::default().0),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind,
    }
}

/// The text of every tool line for `node`, joined with newlines.
pub fn rendered(node: &UiNode, detail: DetailLevel) -> String {
    rendered_at(node, detail, 80, false)
}

/// The text of every tool line for `node` at `width`.
pub fn rendered_at(node: &UiNode, detail: DetailLevel, width: u16, expanded: bool) -> String {
    join_lines(&rsia_tui::tool_lines(node, detail, width, expanded))
}

/// The number of result body rows shown for `node`.
pub fn result_rows(node: &UiNode, detail: DetailLevel) -> usize {
    result_rows_at(node, detail, 80, false)
}

/// The number of result body rows shown for `node` at `width`.
pub fn result_rows_at(node: &UiNode, detail: DetailLevel, width: u16, expanded: bool) -> usize {
    rsia_tui::tool_lines(node, detail, width, expanded)
        .iter()
        .filter(|line| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>()
                .trim_start()
                .starts_with("result line")
        })
        .count()
}

/// A `ToolCall` with the given fields.
pub fn tool_card(
    status: ToolStatus,
    elapsed_ms: Option<u64>,
    args_summary: &str,
    result_summary: &str,
    truncated: bool,
    receipt: Option<ReceiptId>,
) -> UiNode {
    let mut node = tool_node(
        "bash",
        None,
        status,
        elapsed_ms,
        result_summary,
        truncated,
        receipt,
    );
    if let UiNodeKind::ToolCall {
        args_summary: args, ..
    } = &mut node.kind
    {
        *args = args_summary.to_string();
    }
    node
}

/// An `Ok` tool card with the given node id and result body.
pub fn card(id: &str, result: &str) -> UiNode {
    let mut node = tool_card(ToolStatus::Ok, None, "", result, false, None);
    node.id = UiNodeId(id.into());
    node
}

/// The first bash-card line for `node`.
pub fn bash_title(node: &UiNode, active_turn: Option<&TurnId>) -> String {
    rsia_tui::bash_lines(node, DetailLevel::Details, 80, false, active_turn)
        .first()
        .map(ToString::to_string)
        .unwrap_or_default()
}

fn join_lines(lines: &[ratatui::text::Line<'static>]) -> String {
    lines
        .iter()
        .map(|line| {
            line.spans
                .iter()
                .map(|span| span.content.as_ref())
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The rows of `render_buffer`, joined with newlines.
pub fn headless_text(view: &TuiView, width: u16, height: u16) -> String {
    assert!(width > 0, "headless_text needs a non-zero width");
    let buffer = render_buffer(view, width, height);
    let width = usize::from(width);
    buffer
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

/// The text rows of one headless frame.
///
/// This is [`headless_text`] under the name the acceptance tests use; both go
/// through the single `render_buffer` entry point.
pub fn frame_text(view: &TuiView, width: u16, height: u16) -> String {
    headless_text(view, width, height)
}

/// A view whose transcript is a notice, an unknown node, then another notice.
pub fn view_with_unknown_middle() -> TuiView {
    view_with_nodes(vec![
        notice("before"),
        unsupported("future"),
        notice("after"),
    ])
}

/// A todo list built from `(content, status)` pairs.
pub fn todo(version: u64, items: &[(&str, TodoStatus)]) -> TodoView {
    TodoView {
        version,
        items: items
            .iter()
            .map(|(content, status)| TodoItemView {
                content: (*content).to_string(),
                status: *status,
            })
            .collect(),
        fingerprint: "fixture".to_string(),
    }
}

/// Facts with a model, effort, half-full context, and a cost.
pub fn facts() -> UiFacts {
    UiFacts {
        model: Some(UiModel {
            provider: "test".to_string(),
            id: "model".to_string(),
            effort: Some("high".to_string()),
        }),
        usage: Some(UsageView {
            context_tokens: Some(5_000),
            context_window: Some(10_000),
            output_tokens: Some(120),
            cached_tokens: None,
            cost_micros: Some(1_230_000),
            cache: None,
            step_output_tokens: None,
            step_wall_time_ms: None,
        }),
        ..UiFacts::default()
    }
}

/// A pending approval with the three standard choices.
pub fn interaction() -> InteractionView {
    InteractionView {
        id: "interaction-1".to_string(),
        title: "Approve bash".to_string(),
        detail: "rm -rf build".to_string(),
        options: vec![
            InteractionOption {
                id: "allow_once".to_string(),
                label: "allow once".to_string(),
                tone: None,
            },
            InteractionOption {
                id: "always_allow".to_string(),
                label: "always allow".to_string(),
                tone: None,
            },
            InteractionOption {
                id: "deny".to_string(),
                label: "deny".to_string(),
                tone: Some(rsia_ui_model::InteractionTone::Danger),
            },
        ],
        can_remember: None,
        can_remember_session: None,
        suggestions: Vec::new(),
        display: None,
    }
}

/// A view with a draft and a pending interaction.
pub fn view_with_interaction() -> TuiView {
    let mut view = view();
    view.draft = "draft".to_string();
    view.page.facts.pending_interaction = Some(interaction());
    view
}

pub mod fake_daemon;
pub mod harness;

/// The 120-line transcript the scroll tests window on.
///
/// Blank lines keep every line a hard paragraph; the markdown renderer joins
/// soft-wrapped single newlines into one paragraph.
pub fn tall_page_text() -> String {
    (0..120)
        .map(|index| format!("line {index:03}"))
        .collect::<Vec<_>>()
        .join("\n\n")
}
