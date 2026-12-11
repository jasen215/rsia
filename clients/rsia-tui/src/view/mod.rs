//! The transcript projection: semantic nodes to ratatui lines and cells.
//!
//! `p60.0` renders every node in `page.nodes` through [`node_lines`] into the
//! transcript rect from [`crate::layout::plan`]. It keeps no line cache and no
//! sparse window: long transcripts are bounded by the node page and by the
//! newest-200 tool-card fold, and cell diffing is ratatui's job (spec 60.0
//! §7.0 rules 3 and 4).

pub mod activity;
pub mod bottom;
pub mod card;
mod effort_picker;
pub(crate) mod geometry;
pub mod help;
pub(crate) mod highlight;
pub mod list;
mod markdown;
pub mod modal;
mod model_picker;
pub mod node;
pub mod panel;
pub mod picker;
mod surface;
pub mod todo;
pub mod tool;
pub mod top_bar;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Paragraph, Widget};
use rsia_ui_model::{UiBlock, UiNode, UiNodeId, UiNodeKind};

use crate::{DetailLevel, TuiView};

pub(crate) const SEPARATOR: &str = " · ";

pub use activity::render_strip;
pub(crate) use activity::strip_visible;
pub use bottom::{status_rows, status_rows_with_override, status_rows_with_session};
pub use card::LocalCard;
pub use effort_picker::{EffortPickerData, EffortPickerState, effort_picker_lines};
pub use geometry::{FrameGeometry, last_editor_rect, last_frame_geometry};
pub use help::help_panel_lines;
pub use list::{FOCUS_PREFIX, FOCUS_PREFIX_WIDTH, UNFOCUSED_PREFIX, focus_row, selection_style};
pub(crate) use markdown::{CopyTargetKind, render_markdown};
pub use modal::{MAX_ROWS as MODAL_MAX_ROWS, interaction_modal, modal_rule};
pub use model_picker::{ModelPickerState, model_picker_lines, model_picker_lines_with_override};
pub use node::node_lines;
use node::node_rows;
pub use panel::{
    PanelContent, PanelKind, PanelMode, PanelState, WriteAuthChoice, ensure_visible, hint,
    max_panel_height, overlay_bg, position_indicator, title_rule,
};
pub(crate) use picker::picker_trailing;
pub use picker::{SessionPickerState, picker_lines, relative_age};
pub use surface::RowBreak;
pub(crate) use surface::SURFACE_PAD;
pub use surface::truncate_display;
pub(crate) use surface::{
    clean_single_line, clean_text, cursor_cell, editor_line_bounds, editor_lines, editor_offset_at,
    editor_row_count, editor_vertical_offset, editor_vertical_position, next_cluster_end,
};
pub use tool::{MAX_TOOL_CARDS, bash_lines, status_glyph, tool_lines};

/// One display row and the node that produced it (spec 60.12 §4.1).
///
/// `line` is inset and padded to the frame width, so drawing a slice needs no
/// second wrapper. `text` is the unpadded content text that copy extracts, and
/// `row_break` says how the row joins the one before it (spec 60.13 §3.1).
#[derive(Debug, Clone)]
pub struct FrameRow {
    pub node_id: UiNodeId,
    pub line: Line<'static>,
    pub soft_wrap: bool,
    pub text: String,
    pub row_break: RowBreak,
}

/// Every transcript line plus the row metadata that p60.13 selects over.
#[derive(Clone)]
pub struct TranscriptFrame {
    pub lines: Vec<Line<'static>>,
    pub rows: Vec<FrameRow>,
}

/// Builds every transcript line for `view` at `width` in page order.
///
/// `UiPage.nodes` is already ascending by `seq` (spec 60.0 §4); the renderer
/// never reorders it. One blank line separates nodes from different turns, and
/// a visible assistant body also opens with one blank and keeps one blank
/// before a following tool card; a non-first user message also opens with one
/// blank. The turn break merges with that leading blank (spec 60.0 §7.2 rule 2).
/// Only the newest [`MAX_TOOL_CARDS`] tool cards render in full; older cards
/// collapse into one `… N earlier tool calls` line (spec 61 §3 rule 13).
///
/// A [`LocalCard`] with a watermark renders right before the first node whose
/// `seq` has passed it, so it keeps its place in the flow instead of staying
/// against the composer (spec 147 §4.6).
///
/// Every returned line is exactly `width` cells, including separators.
#[must_use]
pub fn transcript_frame(view: &TuiView, width: u16) -> TranscriptFrame {
    let nodes = &view.page.nodes;
    let frame_width = usize::from(width);
    let content_width = width
        .saturating_sub(u16::try_from(surface::SURFACE_PAD * 2).unwrap_or(u16::MAX))
        .max(1);
    // A tool card is capped at 80% of the composer text width so a long
    // command or path leaves a visible right margin instead of running to the
    // edge (spec 61.6). The cap counts the surface inset, so the card body
    // gets the cap minus the left pad. The row is still padded to the full
    // frame width.
    let tool_width = content_width.min(tool_body_width(width)).max(1);
    let cards = nodes.iter().filter(|node| is_tool_card(node)).count();
    let collapsed = cards.saturating_sub(MAX_TOOL_CARDS);
    let mut skipped = 0_usize;
    let mut marker_written = false;
    let mut previous_turn: Option<Option<rsia_protocol::TurnId>> = None;
    let mut after_visible_assistant = false;
    let default_id = nodes
        .first()
        .map(|node| node.id.clone())
        .unwrap_or_default();
    let mut last_id = default_id;
    let mut rows: Vec<FrameRow> = Vec::new();
    // Anchored cards bucket by watermark once per frame: a card belongs after
    // the last node whose `seq` is at or below its anchor, so the node loop
    // hands out every card the node before it has already passed.
    let mut anchored: Vec<usize> = (0..view.notes.len()).collect();
    anchored.retain(|index| view.notes[*index].anchor_seq.is_some());
    anchored.sort_by_key(|index| (view.notes[*index].anchor_seq, *index));
    let mut anchored_next = 0_usize;
    let mut placed = vec![false; view.notes.len()];
    let active_turn = view.page.facts.active_turn.as_ref();

    for node in nodes {
        // A card whose watermark this node has strictly passed renders above
        // it, so later nodes push the card up with the history instead of
        // leaving it against the composer. A card at or beyond this node's
        // `seq` waits, and one still waiting after the last node renders at the
        // tail below.
        while let Some(&index) = anchored.get(anchored_next) {
            let Some(anchor_seq) = view.notes[index].anchor_seq else {
                anchored_next += 1;
                continue;
            };
            if anchor_seq >= node.seq {
                break;
            }
            let anchor_id = last_id.clone();
            push_card(
                &mut rows,
                &view.notes[index],
                &anchor_id,
                frame_width,
                content_width,
            );
            placed[index] = true;
            anchored_next += 1;
        }
        let turn_break = previous_turn.is_some_and(|previous| {
            previous.is_some() && node.turn_id.is_some() && previous != node.turn_id
        });
        let visible_assistant = assistant_has_visible_body(node, view.detail);
        let assistant_leading = visible_assistant;
        let user_leading = matches!(node.kind, UiNodeKind::UserMessage { .. }) && !rows.is_empty();
        // An assistant body opens with one blank; a following tool card keeps
        // one blank after the body. A turn break already supplies the blank,
        // so the two never stack (spec 60.0 §7.2 rule 2).
        let tool_gap = after_visible_assistant && is_tool_card(node) && !turn_break;
        let blank = turn_break || assistant_leading || user_leading || tool_gap;

        if is_tool_card(node) && skipped < collapsed {
            if blank && !marker_written {
                frame_row(
                    &mut rows,
                    Line::from(""),
                    String::new(),
                    RowBreak::Hard,
                    &last_id,
                    frame_width,
                );
            }
            skipped += 1;
            if !marker_written {
                let marker = format!("… {collapsed} earlier tool calls");
                frame_inset(
                    &mut rows,
                    Line::from(marker.clone()),
                    marker,
                    frame_width,
                    RowBreak::Hard,
                    &last_id,
                );
                marker_written = true;
                after_visible_assistant = false;
            }
            previous_turn = Some(node.turn_id);
            continue;
        }

        if blank {
            frame_row(
                &mut rows,
                Line::from(""),
                String::new(),
                RowBreak::Hard,
                &last_id,
                frame_width,
            );
        }
        let expanded = view.expanded_tool.as_ref() == Some(&node.id);
        let user = matches!(node.kind, UiNodeKind::UserMessage { .. });
        let render_width = if user {
            width
        } else if is_tool_card(node) {
            tool_width
        } else {
            content_width
        };
        let rendered = node_rows(node, view.detail, render_width, expanded, active_turn);
        debug_assert!(
            rendered
                .iter()
                .all(|row| row.soft_wrap == (row.row_break != RowBreak::Hard))
        );
        if user {
            for row in rendered {
                frame_row(
                    &mut rows,
                    row.line,
                    row.text,
                    row.row_break,
                    &node.id,
                    frame_width,
                );
            }
        } else {
            for row in rendered {
                frame_inset(
                    &mut rows,
                    row.line,
                    row.text,
                    frame_width,
                    row.row_break,
                    &node.id,
                );
            }
        }
        last_id = node.id.clone();
        previous_turn = Some(node.turn_id);
        after_visible_assistant = visible_assistant;
    }

    // The transcript keeps one blank before the composer. A user block already
    // ends with its own padding row, so an existing trailing blank is enough.
    let ends_blank = rows.last().is_some_and(|row| row.text.trim().is_empty());
    // Notes being non-empty no longer implies a tail card: anchored cards
    // render mid-flow, so the pending check reads the placed marks instead.
    let tail_card_pending = placed.iter().any(|rendered| !rendered);
    if !tail_card_pending && !rows.is_empty() && !ends_blank {
        frame_row(
            &mut rows,
            Line::from(""),
            String::new(),
            RowBreak::Hard,
            &last_id,
            frame_width,
        );
    }

    // A card with no anchor, or whose anchor is at or past the newest node,
    // keeps its place at the tail, in note order.
    for (index, card) in view.notes.iter().enumerate() {
        if !placed[index] {
            push_card(&mut rows, card, &last_id, frame_width, content_width);
        }
    }

    let lines = rows.iter().map(|row| row.line.clone()).collect::<Vec<_>>();
    debug_assert_eq!(lines.len(), rows.len());
    TranscriptFrame { lines, rows }
}

/// The line-only view of [`transcript_frame`].
#[must_use]
pub fn transcript_lines(view: &TuiView, width: u16) -> Vec<Line<'static>> {
    transcript_frame(view, width).lines
}

fn frame_row(
    rows: &mut Vec<FrameRow>,
    mut line: Line<'static>,
    text: String,
    row_break: RowBreak,
    node_id: &UiNodeId,
    width: usize,
) {
    // AC-1: every row is exactly the frame width, so the draw path can slice
    // the tail without a second wrapper and a hit-test needs no edge case.
    let used = line.width();
    debug_assert!(used <= width, "row exceeds the frame: {used} > {width}");
    if used < width {
        line.spans.push(Span::raw(" ".repeat(width - used)));
    }
    rows.push(FrameRow {
        node_id: node_id.clone(),
        line,
        soft_wrap: row_break != RowBreak::Hard,
        text,
        row_break,
    });
}

/// Appends one card's rows, opening with a blank unless the frame already ends
/// in one (blanks never stack).
///
/// The transcript does not start with a blank: an empty page followed by two
/// cards must still fit a short terminal without hiding either card's last
/// rows. Cards are wrapped and inset like every other non-user line so the draw
/// path can slice the tail without a second wrapper.
fn push_card(
    rows: &mut Vec<FrameRow>,
    card: &LocalCard,
    node_id: &UiNodeId,
    frame_width: usize,
    content_width: u16,
) {
    let ends_blank = rows.last().is_some_and(|row| row.text.trim().is_empty());
    if !rows.is_empty() && !ends_blank {
        frame_row(
            rows,
            Line::from(""),
            String::new(),
            RowBreak::Hard,
            node_id,
            frame_width,
        );
    }
    for line in &card.lines {
        let line = surface::clean_text(line);
        for (chunk, row_break) in surface::wrap_line_with_breaks(&line, usize::from(content_width))
        {
            frame_inset(
                rows,
                Line::from(chunk.clone()),
                chunk,
                frame_width,
                row_break,
                node_id,
            );
        }
    }
}

fn frame_inset(
    rows: &mut Vec<FrameRow>,
    line: Line<'static>,
    text: String,
    width: usize,
    row_break: RowBreak,
    node_id: &UiNodeId,
) {
    for row in surface::inset_frame(line, text, width, row_break) {
        frame_row(rows, row.line, row.text, row.row_break, node_id, width);
    }
}

/// Draws the transcript lines into `area` of `buffer`.
///
/// The view follows new output: when the transcript is taller than `area`, the
/// oldest rows scroll out above and the newest rows stay visible. Every line is
/// already exactly `area.width` cells, so the tail slice needs no wrapping and
/// the drawn row count is exactly `area.height`.
///
/// This is the one place that records [`geometry::FrameGeometry`].
pub fn draw_transcript(view: &TuiView, area: Rect, buffer: &mut Buffer) {
    if area.width == 0 || area.height == 0 {
        geometry::invalidate();
        return;
    }
    let (mut frame, geometry) = geometry::build(view, area);
    // Highlight rewrites frame.lines only; geometry keeps the unhighlighted
    // rows, so a later extraction and this frame can never disagree (AC-7).
    // The copy range stays the whole document, not just this window.
    // `range` is the one range this highlight and every copy path read, so a
    // widened pointer end is highlighted and copied alike (AC-7).
    if let Some((start, end)) = view.copy.range(&geometry.rows) {
        highlight::apply(&mut frame, &geometry.rows, &start, &end);
    }
    let start = geometry.first_visible_row;
    let lines = frame.lines;
    Paragraph::new(lines[start..].to_vec()).render(area, buffer);
    geometry::record(geometry);
}

pub(crate) const fn is_tool_card(node: &UiNode) -> bool {
    matches!(
        &node.kind,
        UiNodeKind::ToolCall { .. } | UiNodeKind::BashExecution { .. }
    )
}

/// Whether an assistant node contributes at least one visible body row at
/// `detail` (spec 60.0 §7.2 rule 2).
fn assistant_has_visible_body(node: &UiNode, detail: DetailLevel) -> bool {
    let UiNodeKind::AssistantMessage { blocks, error, .. } = &node.kind else {
        return false;
    };
    error.is_some()
        || blocks.iter().any(|block| match block {
            UiBlock::Text(text) => !surface::clean_text(text).trim().is_empty(),
            UiBlock::Reasoning(text) => {
                detail == DetailLevel::All && !surface::clean_text(text).trim().is_empty()
            }
        })
}

/// The widest a tool card body renders: 80% of the composer's text width,
/// minus the left surface inset, in whole columns (spec 61.6).
fn tool_body_width(width: u16) -> u16 {
    let cap = surface::editor_text_width(usize::from(width)) * 4 / 5;
    u16::try_from(cap.saturating_sub(surface::SURFACE_PAD)).unwrap_or(0)
}
