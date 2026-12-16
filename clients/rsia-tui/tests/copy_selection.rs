#![allow(dead_code, unused_imports)]
//! Table-driven copy selection suite (spec 60.13 AC-1, AC-3, AC-4, AC-5, AC-8).
//!
//! Every case goes through the public API only: `transcript_frame` for the
//! rows, `extract_text` for the copied text, and `render_buffer` plus
//! `last_frame_geometry` for the recorded document geometry.

use std::sync::atomic::{AtomicU64, Ordering};

use ratatui::text::Line;
use rsia_protocol::{AgentId, SessionId, Timestamp, WorkspaceId};
use rsia_tui::{
    DetailLevel, EffortPickerState, FrameRow, ModelPickerState, PanelState, ResumeStatus, RowBreak,
    SelectionPoint, SessionPickerState, SessionRef, TuiView, extract_text, last_frame_geometry,
    render_buffer, transcript_frame,
};
use rsia_ui_model::{UiBlock, UiFacts, UiNode, UiNodeId, UiNodeKind, UiPage};

/// Source of unique node ids.
///
/// The Markdown cache is keyed by `(node_id, revision, block_index, width)`, so
/// reusing an id across cases would let one case reuse another case's rows.
static NEXT_NODE: AtomicU64 = AtomicU64::new(0);

/// A view whose transcript is one assistant message holding `text` as a single
/// Markdown block.
///
/// One block keeps multi-line Markdown constructs (a fenced code block) intact;
/// use [`view_with_lines`] when each input line must become its own row.
fn view_with_assistant(text: &str) -> TuiView {
    view_with_blocks(vec![UiBlock::Text(text.to_string())])
}

/// A view whose transcript is one assistant message with one `Text` block per
/// input line, so Markdown never folds the soft breaks into a single paragraph.
fn view_with_lines(text: &str) -> TuiView {
    view_with_blocks(
        text.lines()
            .map(|line| UiBlock::Text(line.to_string()))
            .collect(),
    )
}

fn view_with_blocks(blocks: Vec<UiBlock>) -> TuiView {
    let serial = NEXT_NODE.fetch_add(1, Ordering::Relaxed);
    let page = UiPage {
        session_id: SessionId::new(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        title: "copy selection".to_string(),
        security_profile: None,
        last_seq: 1,
        nodes: vec![UiNode {
            id: UiNodeId(format!("assistant:{serial}")),
            seq: 0,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision: 1,
            kind: UiNodeKind::AssistantMessage {
                blocks,
                streaming: false,
                error: None,
            },
        }],
        facts: UiFacts::default(),
        has_more: false,
        next_before_seq: None,
    };
    TuiView {
        session: SessionRef::from_page(&page),
        notes: Vec::new(),
        picker: SessionPickerState::default(),
        model_picker: ModelPickerState::default(),
        effort_picker: EffortPickerState::default(),
        session_effort: Default::default(),
        session_model: Default::default(),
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

/// A frame row with the given content text and break, for synthetic documents.
fn frame_row(id: &str, text: &str, row_break: RowBreak) -> FrameRow {
    FrameRow {
        node_id: UiNodeId(id.to_string()),
        line: Line::from(text.to_string()),
        soft_wrap: row_break != RowBreak::Hard,
        text: text.to_string(),
        row_break,
    }
}

/// The first row whose content is not whitespace only.
fn first_text_row(rows: &[FrameRow]) -> Option<usize> {
    rows.iter().position(|row| !row.text.trim().is_empty())
}

/// The last row whose content is not whitespace only.
fn last_text_row(rows: &[FrameRow]) -> Option<usize> {
    rows.iter().rposition(|row| !row.text.trim().is_empty())
}

/// The index of the first row of the node that owns `row`.
fn node_first_row(rows: &[FrameRow], row: usize) -> usize {
    let mut first = row;
    while first > 0 && rows[first - 1].node_id == rows[row].node_id {
        first -= 1;
    }
    first
}

/// A selection point at `row`, with `row_in_node` measured from the node's
/// first row (not from the first non-blank row).
fn point(rows: &[FrameRow], row: usize, column: usize) -> SelectionPoint {
    SelectionPoint {
        row,
        node_id: rows[row].node_id.clone(),
        row_in_node: row - node_first_row(rows, row),
        column,
    }
}

#[test]
fn geometry_and_text_match_the_table() {
    let cases = [
        ("hello world", 12_u16, "hello world"), // SoftSpace reinserted
        ("hello world", 8_u16, "hello world"),
        ("abcdefgh", 5_u16, "abcdefgh"), // SoftConcat, no space
        ("中中中", 8_u16, "中中中"),
        ("```\n    code\n```", 20_u16, "      code"), // 2-space decoration + 4-space indent
        ("a\u{200d}b", 20_u16, "a\u{200d}b"),         // ZWJ stays one cluster
    ];
    for (source, width, expected) in cases {
        let view = view_with_assistant(source);
        let frame = transcript_frame(&view, width);
        let first = first_text_row(&frame.rows).expect("a text row");
        let last = last_text_row(&frame.rows).expect("a text row");
        let start = point(&frame.rows, first, 0);
        let end = point(&frame.rows, last, usize::MAX);
        assert_eq!(
            extract_text(&frame.rows, &start, &end).as_deref(),
            Some(expected),
            "{source:?} @ {width}"
        );
    }
}

/// AC-4: a column that lands inside a cluster selects the whole cluster, and a
/// start column that lands inside a cluster snaps to its start.
#[test]
fn partial_columns_snap_to_cluster_boundaries() {
    let cases = [
        // End at column 1, inside the two-column glyph: the glyph is included.
        ("中x", 20_u16, 0_usize, 1_usize, "中"),
        // A ZWJ sequence is one cluster, so column 1 is still inside it.
        ("a\u{200d}b", 20_u16, 0, 1, "a\u{200d}b"),
        // Start at column 1 snaps back to the wide glyph's start; end at column
        // 2 sits on the next cluster's start and stays exclusive.
        ("中x", 20_u16, 1, 2, "中"),
    ];
    for (source, width, start_column, end_column, expected) in cases {
        let view = view_with_assistant(source);
        let frame = transcript_frame(&view, width);
        let first = first_text_row(&frame.rows).expect("a text row");
        let last = last_text_row(&frame.rows).expect("a text row");
        assert_eq!(first, last, "{source:?} @ {width} must stay on one row");
        let start = point(&frame.rows, first, start_column);
        let end = point(&frame.rows, last, end_column);
        assert_eq!(
            extract_text(&frame.rows, &start, &end).as_deref(),
            Some(expected),
            "{source:?} @ {width} columns {start_column}..{end_column}"
        );
    }
}

#[test]
fn whitespace_only_selection_returns_none() {
    let rows = vec![frame_row("blank", "      ", RowBreak::Hard)];
    let at = |column| SelectionPoint {
        row: 0,
        node_id: rows[0].node_id.clone(),
        row_in_node: 0,
        column,
    };
    assert_eq!(extract_text(&rows, &at(0), &at(6)), None);
}

#[test]
fn geometry_rows_are_padding_free_and_full_width() {
    let view = view_with_assistant("hello");
    let _ = render_buffer(&view, 40, 20);
    let geometry = last_frame_geometry().expect("geometry");
    assert!(!geometry.rows.is_empty(), "the frame must have rows");
    let width = usize::from(geometry.area.width);
    assert!(geometry.rows.iter().all(|row| row.line.width() == width));
    assert!(!geometry.rows.iter().any(|row| row.text.ends_with("  ")));
}

#[test]
fn scrolled_out_rows_are_still_part_of_the_copy_range() {
    let lines = (1..=40).map(|n| format!("line {n}")).collect::<Vec<_>>();
    let source = lines.join("\n");
    let view = view_with_lines(&source);
    let _ = render_buffer(&view, 40, 12);
    let geometry = last_frame_geometry().expect("geometry");
    assert!(geometry.rows.len() > usize::from(geometry.area.height));
    let first = first_text_row(&geometry.rows).expect("text");
    let last = last_text_row(&geometry.rows).expect("text");
    assert!(
        geometry.first_visible_row > first,
        "the first row must be scrolled out: visible {} first text {first}",
        geometry.first_visible_row
    );
    let start = point(&geometry.rows, first, 0);
    let end = point(&geometry.rows, last, usize::MAX);
    let text = extract_text(&geometry.rows, &start, &end).expect("text");
    assert_eq!(text, source);
}
