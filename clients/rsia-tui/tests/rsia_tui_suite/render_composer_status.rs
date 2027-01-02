#![allow(dead_code, unused_imports)]
//! The composer status line: runtime states, detail segment, animation input.

use crate::support;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use rsia_protocol::{Timestamp, TurnId};
use rsia_tui::layout::plan;
use rsia_tui::{DetailLevel, NoteKind, ResumeStatus, TuiState, render_buffer};
use rsia_ui_model::{ToolStatus, UiBlock, UiNode, UiNodeId, UiNodeKind};
use std::time::Duration;
use support::{notice, view_with_nodes};
use unicode_width::UnicodeWidthStr;

/// The composer row as text.
fn composer(view: &TuiState, width: u16) -> String {
    let height = 24;
    let rect = plan(Rect::new(0, 0, width, height), view)
        .composer_status
        .expect("the composer row must exist");
    let buffer = render_buffer(view, width, height);
    (0..width).map(|x| buffer[(x, rect.y)].symbol()).collect()
}

fn composer_cells(view: &TuiState, width: u16) -> (Buffer, u16) {
    let height = 24;
    let rect = plan(Rect::new(0, 0, width, height), view)
        .composer_status
        .expect("the composer row must exist");
    (render_buffer(view, width, height), rect.y)
}

fn base() -> TuiState {
    view_with_nodes(vec![notice("hello")])
}

fn active(mut view: TuiState) -> TuiState {
    view.page.facts.active_turn = Some(TurnId::new());
    view
}

fn tool_node(tool: &str, status: ToolStatus, seq: u64) -> UiNode {
    UiNode {
        id: UiNodeId(format!("call:{seq}")),
        seq,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::ToolCall {
            call_id: rsia_protocol::ToolCallId::new(),
            parent_call_id: None,
            tool: tool.to_string(),
            args_summary: "cat notes.txt".to_string(),
            status,
            elapsed_ms: None,
            result_summary: String::new(),
            truncated: false,
            receipt: None,
        },
    }
}

fn stream_node(text: &str, seq: u64) -> UiNode {
    UiNode {
        id: UiNodeId(format!("message:{seq}")),
        seq,
        turn_id: Some(TurnId::new()),
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: vec![UiBlock::Text(text.to_string())],
            streaming: true,
            error: None,
        },
    }
}

fn with_nodes(mut view: TuiState, nodes: Vec<UiNode>) -> TuiState {
    let base = view.page.nodes.len();
    for (index, node) in nodes.into_iter().enumerate() {
        let mut node = node;
        node.seq = u64::try_from(base + index).unwrap_or(u64::MAX);
        view.page.nodes.push(node);
    }
    view
}

#[test]
fn each_frozen_status_string_is_exact() {
    let cases: Vec<(RuntimeStateFixture, &str)> = vec![
        (RuntimeStateFixture::Connecting, "◌ connecting…"),
        (
            RuntimeStateFixture::Reconnecting,
            "◌ reconnecting in 2s · attempt 3",
        ),
        (
            RuntimeStateFixture::Disconnected,
            "○ disconnected · socket closed",
        ),
        (RuntimeStateFixture::Sending, "⠋ sending…"),
        (RuntimeStateFixture::RunningTool, "⠋ read running"),
        (RuntimeStateFixture::Thinking, "⠋ thinking…"),
        (RuntimeStateFixture::Streaming, "⠋ streaming…"),
        (RuntimeStateFixture::IdleWithNote, "server busy"),
        (RuntimeStateFixture::Idle, ""),
    ];
    for (fixture, expected) in cases {
        let view = fixture.view();
        let row = composer(&view, 80);
        if expected.is_empty() {
            assert!(row.trim_start().starts_with("detail: overview"), "{row:?}");
        } else {
            assert!(
                row.starts_with(expected),
                "{row:?} does not start with {expected:?}"
            );
        }
        assert!(row.ends_with("detail: overview"), "{row:?}");
        assert_eq!(row.width(), 80, "the row must fill the width");
    }
}

#[derive(Debug, Clone, Copy)]
enum RuntimeStateFixture {
    Connecting,
    Reconnecting,
    Disconnected,
    WaitingForApproval,
    Sending,
    RunningTool,
    Thinking,
    Streaming,
    IdleWithNote,
    Idle,
}

impl RuntimeStateFixture {
    fn view(self) -> TuiState {
        match self {
            Self::Connecting => {
                let mut view = base();
                view.connection = ResumeStatus::Connecting;
                view
            }
            Self::Reconnecting => {
                let mut view = base();
                view.connection = ResumeStatus::Reconnecting {
                    attempt: 3,
                    next_delay: Duration::from_millis(1400),
                };
                view
            }
            Self::Disconnected => {
                let mut view = base();
                view.connection = ResumeStatus::Failed {
                    reason: "socket closed".to_string(),
                };
                view
            }
            Self::WaitingForApproval => {
                let mut view = base();
                view.page.facts.pending_interaction = Some(support::interaction());
                view
            }
            Self::Sending => {
                let mut view = base();
                view.pending_submit = true;
                view
            }
            Self::RunningTool => active(with_nodes(
                base(),
                vec![tool_node("fs_read", ToolStatus::Running, 1)],
            )),
            Self::Thinking => active(base()),
            Self::Streaming => active(with_nodes(base(), vec![stream_node("hi", 1)])),
            Self::IdleWithNote => {
                let mut view = base();
                view.show_note(rsia_tui::NoteKind::Info, "server busy");
                view
            }
            Self::Idle => base(),
        }
    }
}

#[test]
fn thinking_is_the_busy_default_without_an_assistant_node() {
    let view = active(base());
    assert!(
        view.page
            .nodes
            .iter()
            .all(|node| !matches!(node.kind, UiNodeKind::AssistantMessage { .. }))
    );
    let row = composer(&view, 80);
    assert!(row.starts_with("⠋ thinking…"), "{row:?}");
}

#[test]
fn connection_and_sending_outrank_turn_states() {
    let mut view = active(with_nodes(
        base(),
        vec![tool_node("fs_read", ToolStatus::Running, 1)],
    ));
    view.pending_submit = true;
    assert!(composer(&view, 80).starts_with("⠋ sending…"));

    view.connection = ResumeStatus::Reconnecting {
        attempt: 1,
        next_delay: Duration::from_secs(1),
    };
    assert!(composer(&view, 80).starts_with("◌ reconnecting"));
}

#[test]
fn the_latest_running_tool_wins_and_uses_the_display_name() {
    let view = active(with_nodes(
        base(),
        vec![
            tool_node("fs_read", ToolStatus::Running, 1),
            tool_node("shell_exec", ToolStatus::Running, 2),
        ],
    ));
    let row = composer(&view, 80);
    assert!(row.starts_with("⠋ bash running"), "{row:?}");
    assert!(!row.contains("read running"), "{row:?}");

    let finished = active(with_nodes(
        base(),
        vec![tool_node("fs_read", ToolStatus::Ok, 1)],
    ));
    assert!(composer(&finished, 80).starts_with("⠋ thinking…"));
}

#[test]
fn detail_levels_drop_the_hint_at_every_width() {
    for (level, text) in [
        (DetailLevel::Overview, "detail: overview"),
        (DetailLevel::Details, "detail: details"),
        (DetailLevel::All, "detail: all"),
    ] {
        let mut view = base();
        view.detail = level;
        for width in [40_u16, 59, 60, 100] {
            let row = composer(&view, width);
            assert!(row.ends_with(text), "width {width}: {row:?}");
            assert!(!row.contains("ctrl"), "width {width}: {row:?}");
        }
    }
}

#[test]
fn the_right_group_is_flush_and_separated_from_the_left() {
    let view = active(with_nodes(
        base(),
        vec![tool_node("fs_read", ToolStatus::Running, 1)],
    ));
    let row = composer(&view, 80);
    assert_eq!(row.width(), 80);
    assert!(row.ends_with("overview"), "{row:?}");
    let right_start = row.find("detail:").expect("detail");
    assert!(row.starts_with("⠋ read running"), "{row:?}");
    assert_eq!(
        &row[right_start - 1..right_start],
        " ",
        "at least one separator column: {row:?}"
    );
}

#[test]
fn the_spinner_frame_changes_only_the_active_prefix() {
    let mut view = active(with_nodes(
        base(),
        vec![tool_node("fs_read", ToolStatus::Running, 1)],
    ));
    view.spinner_frame = 0;
    let zero = composer(&view, 80);
    assert!(zero.starts_with('⠋'));
    view.spinner_frame = 1;
    let one = composer(&view, 80);
    assert!(one.starts_with('⠙'), "{one:?}");
    assert_eq!(
        zero.strip_prefix('⠋'),
        one.strip_prefix('⠙'),
        "only the prefix changes"
    );
    assert_eq!(composer(&view, 80), one, "the same frame is byte-identical");
    assert_eq!(view.spinner_frame, 1, "rendering never advances the frame");
}

#[test]
fn idle_without_tokens_keeps_the_right_group_and_nothing_else() {
    let row = composer(&base(), 80);
    let right = "detail: overview";
    assert!(row.ends_with(right));
    assert!(row[..row.len() - right.len()].chars().all(|c| c == ' '));
}

#[test]
fn the_runtime_and_detail_styles_follow_the_table() {
    // A running tool wears the same dim grey as `thinking…`: the row carries no
    // colour of its own, so a coloured running tool would be the one thing that
    // shouts (amended 2026-11-23).
    let running = RuntimeStateFixture::RunningTool.view();
    let thinking = RuntimeStateFixture::Thinking.view();
    let (running_cells, running_y) = composer_cells(&running, 80);
    let (thinking_cells, thinking_y) = composer_cells(&thinking, 80);
    assert_eq!(
        running_cells[(0, running_y)].style(),
        thinking_cells[(0, thinking_y)].style(),
        "a running tool must look like thinking"
    );
    // The buffer resolves "no foreground" to `Reset`, so that is what the
    // assertion must name: `None` never survives into a rendered cell.
    assert_eq!(
        running_cells[(0, running_y)].style().fg,
        Some(Color::Reset),
        "a running tool carries no colour"
    );

    // `streaming…` belongs to the same "model is working" family as
    // `thinking…`: it must wear the identical dim grey, not the plain default
    // style. The 2026-11-23 amendment dimmed `RunningTool` for the same reason
    // and left `Streaming` behind, so the parity is asserted whole rather than
    // per attribute.
    let streaming = RuntimeStateFixture::Streaming.view();
    let (streaming_cells, streaming_y) = composer_cells(&streaming, 80);
    assert_eq!(
        streaming_cells[(0, streaming_y)].style(),
        thinking_cells[(0, thinking_y)].style(),
        "streaming must look like thinking"
    );
    assert_eq!(
        streaming_cells[(0, streaming_y)].style().fg,
        Some(Color::Reset),
        "streaming carries no colour"
    );

    for (level, dim, bold) in [
        (DetailLevel::Overview, true, false),
        (DetailLevel::Details, false, false),
        (DetailLevel::All, false, true),
    ] {
        let mut view = base();
        view.detail = level;
        let (buffer, y) = composer_cells(&view, 80);
        let row = composer(&view, 80);
        let label = row.find("detail:").expect("label") as u16;
        let value = label + u16::try_from("detail: ".len()).expect("ascii");
        let label_style = buffer[(label, y)].style();
        assert!(
            label_style.add_modifier.contains(Modifier::DIM),
            "the label is dim at {level:?}"
        );
        let value_style = buffer[(value, y)].style();
        assert_eq!(
            value_style.add_modifier.contains(Modifier::DIM),
            dim,
            "dim mismatch at {level:?}"
        );
        assert_eq!(
            value_style.add_modifier.contains(Modifier::BOLD),
            bold,
            "bold mismatch at {level:?}"
        );
    }
}

#[test]
fn the_remaining_status_colours_follow_the_table() {
    for (fixture, colour, dim) in [
        (RuntimeStateFixture::Connecting, None, true),
        (
            RuntimeStateFixture::Reconnecting,
            Some(Color::Yellow),
            false,
        ),
        (RuntimeStateFixture::Disconnected, Some(Color::Red), false),
        (RuntimeStateFixture::Sending, None, false),
        (RuntimeStateFixture::Thinking, None, true),
        (RuntimeStateFixture::Streaming, None, true),
        (RuntimeStateFixture::IdleWithNote, None, true),
    ] {
        let view = fixture.view();
        let (buffer, y) = composer_cells(&view, 80);
        let style = buffer[(0, y)].style();
        assert_eq!(
            style.fg.unwrap_or(Color::Reset),
            colour.unwrap_or(Color::Reset),
            "{fixture:?}"
        );
        assert_eq!(
            style.add_modifier.contains(Modifier::DIM),
            dim,
            "dim mismatch at {fixture:?}"
        );
    }
}

#[test]
fn the_step_token_is_estimate_or_settled_never_cumulative() {
    let mut view = active(with_nodes(base(), vec![stream_node(&"a".repeat(180), 1)]));
    view.step_output_tokens = Some(0);
    let row = composer(&view, 80);
    assert!(row.contains(" ↓ ~120 tokens"), "{row:?}");

    view.page.nodes.truncate(1);
    view.step_output_tokens = Some(1900);
    let settled = composer(&view, 80);
    assert!(settled.contains(" ↓ 1.9K tokens"), "{settled:?}");
    assert!(!settled.contains('~'), "{settled:?}");
}

#[test]
fn the_estimate_counts_ascii_and_wide_characters_differently() {
    let mut view = active(with_nodes(base(), vec![stream_node(&"a".repeat(300), 1)]));
    view.step_output_tokens = Some(0);
    assert!(composer(&view, 80).contains(" ↓ ~200 tokens"));

    view.page.nodes[1].kind = UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text(format!(
            "{}{}",
            "a".repeat(300),
            "中".repeat(50)
        ))],
        streaming: true,
        error: None,
    };
    assert!(composer(&view, 80).contains(" ↓ ~250 tokens"));

    view.page.nodes[1].kind = UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text(String::new())],
        streaming: true,
        error: None,
    };
    let row = composer(&view, 80);
    assert!(!row.contains("tokens"), "{row:?}");
}

#[test]
fn the_abbreviation_rounds_half_up_and_omits_a_zero_fraction() {
    for (tokens, shown) in [
        (999_u64, "999"),
        (1234, "1.2K"),
        (1999, "2K"),
        (12_345, "12K"),
        (1_234_567, "1.2M"),
    ] {
        let mut view = base();
        view.step_output_tokens = Some(tokens);
        let row = composer(&view, 80);
        assert!(
            row.starts_with(&format!("↓ {shown} tokens")),
            "{row:?} wants {shown}"
        );
    }
}

#[test]
fn elapsed_shows_only_in_active_states() {
    for (fixture, active) in [
        (RuntimeStateFixture::Connecting, false),
        (RuntimeStateFixture::Reconnecting, false),
        (RuntimeStateFixture::Disconnected, false),
        (RuntimeStateFixture::WaitingForApproval, false),
        (RuntimeStateFixture::Sending, true),
        (RuntimeStateFixture::RunningTool, true),
        (RuntimeStateFixture::Thinking, true),
        (RuntimeStateFixture::Streaming, true),
        (RuntimeStateFixture::IdleWithNote, false),
        (RuntimeStateFixture::Idle, false),
    ] {
        let mut view = fixture.view();
        view.step_elapsed = Some(Duration::from_millis(3200));
        let row = composer(&view, 80);
        assert_eq!(row.contains("3.2s"), active, "{fixture:?}: {row:?}");
    }
}

#[test]
fn detail_drops_before_elapsed_and_tokens() {
    let mut view = active(with_nodes(
        base(),
        vec![tool_node("shell_exec", ToolStatus::Running, 1)],
    ));
    view.step_output_tokens = Some(1200);
    view.step_elapsed = Some(Duration::from_millis(12_300));

    let full = composer(&view, 80);
    assert!(full.contains("12.3s"), "{full:?}");
    assert!(full.contains("cat notes.txt"), "{full:?}");
    assert!(full.contains("↓ 1.2K tokens"), "{full:?}");

    let no_detail = composer(&view, 60);
    assert!(!no_detail.contains("cat notes.txt"), "{no_detail:?}");
    assert!(no_detail.contains("12.3s"), "{no_detail:?}");

    let no_time = composer(&view, 48);
    assert!(!no_time.contains("12.3s"), "{no_time:?}");
    assert!(no_time.contains("↓ 1.2K tokens"), "{no_time:?}");

    let no_tokens = composer(&view, 40);
    assert!(!no_tokens.contains("tokens"), "{no_tokens:?}");
    assert!(no_tokens.contains("bash running"), "{no_tokens:?}");
}

#[test]
fn repeated_rendering_is_identical_and_keeps_the_elapsed() {
    let mut view = active(base());
    view.step_elapsed = Some(Duration::from_millis(1200));
    let (first, row) = composer_cells(&view, 80);
    let (second, second_row) = composer_cells(&view, 80);
    assert_eq!(row, second_row);
    for x in 0..80 {
        assert_eq!(first[(x, row)].symbol(), second[(x, row)].symbol());
    }
    assert_eq!(view.step_elapsed, Some(Duration::from_millis(1200)));
}

#[test]
fn an_unknown_or_zero_total_renders_no_suffix() {
    let mut view = base();
    assert!(!composer(&view, 80).contains("tokens"));
    view.step_output_tokens = Some(0);
    view.page.facts.active_turn = Some(TurnId::new());
    assert!(!composer(&view, 80).contains("tokens"));
}

#[test]
fn an_unknown_total_hides_the_suffix_even_while_streaming() {
    let view = active(with_nodes(base(), vec![stream_node(&"a".repeat(300), 1)]));
    assert_eq!(view.step_output_tokens, None);
    let row = composer(&view, 80);
    assert!(!row.contains("tokens"), "{row:?}");
}

#[test]
fn l0_lays_out_both_segments_and_l1_drops_in_order() {
    let mut view = active(with_nodes(
        base(),
        vec![tool_node("shell_exec", ToolStatus::Running, 1)],
    ));
    view.step_output_tokens = Some(1200);

    let full = composer(&view, 80);
    assert!(
        full.contains("⠋ bash running · cat notes.txt · ↓ 1.2K tokens"),
        "{full:?}"
    );

    let narrow = composer(&view, 60);
    assert!(
        narrow.contains("⠋ bash running · ↓ 1.2K tokens"),
        "{narrow:?}"
    );
    assert!(!narrow.contains("cat notes.txt"), "{narrow:?}");

    let tighter = composer(&view, 46);
    assert!(!tighter.contains("tokens"), "{tighter:?}");
    assert!(tighter.contains("⠋ bash running"), "{tighter:?}");
}

#[test]
fn l3_keeps_only_the_detail_segment_below_forty_columns() {
    let view = active(with_nodes(
        base(),
        vec![tool_node("shell_exec", ToolStatus::Running, 1)],
    ));
    for width in [20_u16, 30, 39] {
        let row = composer(&view, width);
        assert_eq!(row.width(), usize::from(width));
        assert!(!row.contains("bash"), "width {width}: {row:?}");
        assert!(row.ends_with("detail: overview"), "width {width}: {row:?}");
    }
}

#[test]
fn a_wide_character_title_is_truncated_by_display_columns() {
    let mut view = base();
    view.show_note(rsia_tui::NoteKind::Info, "审批请求".repeat(30));
    let row = composer(&view, 40);
    // A wide glyph occupies one buffer cell in the joined text even though it
    // paints two columns, so bound the symbol count instead of its width.
    assert!(row.chars().count() <= 40, "{row:?}");
    assert!(row.ends_with("detail: overview"), "{row:?}");
    assert!(row.contains('…'), "{row:?}");
}

#[test]
fn ac3_the_left_segments_run_status_detail_elapsed_tokens_note() {
    let mut view = active(with_nodes(
        base(),
        vec![tool_node("shell_exec", ToolStatus::Running, 1)],
    ));
    view.step_elapsed = Some(Duration::from_millis(12_300));
    view.step_output_tokens = Some(920);
    view.show_note(NoteKind::Action, "copy failed: clipboard busy");
    let row = composer(&view, 100);
    let at = |needle: &str| {
        row.find(needle)
            .unwrap_or_else(|| panic!("{needle:?} missing from {row:?}"))
    };
    assert!(at("bash running") < at("cat notes.txt"), "{row:?}");
    assert!(at("cat notes.txt") < at("12.3s"), "{row:?}");
    assert!(at("12.3s") < at("↓ 920 tokens"), "{row:?}");
    assert!(at("↓ 920 tokens") < at("copy failed"), "{row:?}");
}

#[test]
fn ac3_an_empty_tool_detail_skips_only_that_segment() {
    let mut view = active(base());
    view.step_elapsed = Some(Duration::from_millis(8_700));
    view.step_output_tokens = Some(1_200);
    let row = composer(&view, 100);
    assert!(row.contains("thinking…"), "{row:?}");
    assert!(row.contains("8.7s"), "{row:?}");
    assert!(row.contains("↓ 1.2K tokens"), "{row:?}");
}

#[test]
fn ac11_the_detail_segment_is_flush_and_never_names_a_key() {
    for width in [40_u16, 60, 80, 100] {
        let view = base();
        let row = composer(&view, width);
        assert!(row.ends_with("detail: overview"), "width {width}: {row:?}");
        assert!(!row.contains("ctrl"), "width {width}: {row:?}");
    }
    let frame = support::headless_text(&base(), 100, 24);
    assert!(frame.contains("ctrl-o detail"), "{frame:?}");
}

#[test]
fn ac8_a_long_note_at_forty_columns_is_truncated_not_dropped() {
    let mut view = active(base());
    view.show_note(NoteKind::Info, "note ".repeat(100));
    for width in [40_u16, 41] {
        let row = composer(&view, width);
        assert_eq!(row.width(), usize::from(width), "width {width}: {row:?}");
        assert!(row.contains('…'), "width {width}: {row:?}");
        assert!(row.ends_with("detail: overview"), "width {width}: {row:?}");
    }
}

#[test]
fn a_queued_submission_shows_the_depth_marker() {
    let mut view = active(base());
    view.queued_inputs.push(rsia_tui::QueuedSubmit {
        message_id: rsia_protocol::MessageId::new(),
        depth: 2,
        recall: "hello".to_string(),
    });
    let row = composer(&view, 80);
    // The buffer records a wide glyph's second column as a blank cell, so
    // normalize whitespace before matching the marker as one phrase.
    let normalized = row.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(normalized.contains("⏳ queued 2"), "{row:?}");
    assert!(row.ends_with("detail: overview"), "{row:?}");
}
