//! Selection highlight (spec 60.13 §3.8).
//!
//! Highlight and clipboard must agree: both use the normalized `(start, end)`
//! range and the same cluster boundaries. This module therefore delegates the
//! cluster walk to [`crate::copy::selected_cluster_range`] instead of walking
//! clusters on its own, and offsets the text columns by the row inset so a
//! highlighted cell is exactly the cell the clipboard captured.

use ratatui::style::Modifier;
use ratatui::text::{Line, Span};
use unicode_width::UnicodeWidthStr;

use crate::copy::{SelectionPoint, selected_cluster_range};
use crate::theme::{ColorMode, theme};
use crate::view::surface::SURFACE_PAD;
use crate::view::{FrameRow, TranscriptFrame, clean_text, next_cluster_end};

/// Highlights the selection over `frame`'s lines.
///
/// `rows` are the unhighlighted geometry rows that `frame.lines` was built
/// from, so the cluster boundaries match [`crate::copy::extract_text`]. Only
/// rows inside the selection are touched; the copy range itself is already the
/// whole document and is not limited to the visible window.
pub(crate) fn apply(
    frame: &mut TranscriptFrame,
    rows: &[FrameRow],
    start: &SelectionPoint,
    end: &SelectionPoint,
) {
    let Some(last_row) = rows
        .len()
        .min(frame.lines.len())
        .checked_sub(1)
        .map(|last| end.row.min(last))
    else {
        return;
    };

    for (index, (row, line)) in rows
        .iter()
        .zip(frame.lines.iter_mut())
        .enumerate()
        .take(last_row + 1)
        .skip(start.row)
    {
        let text = clean_text(&row.text);
        if text.is_empty() {
            continue;
        }
        let lo_column = if index == start.row { start.column } else { 0 };
        let hi_column = if index == end.row {
            end.column
        } else {
            usize::MAX
        };
        let (lo, hi) = selected_cluster_range(&text, lo_column, hi_column);
        if lo >= hi {
            continue;
        }
        let inset = inset_of(line);
        let lo = inset.saturating_add(text[..lo].width());
        let hi = inset.saturating_add(text[..hi].width());
        *line = highlight_columns(line, lo, hi);
    }
}

/// The left inset of a drawn row.
///
/// Every producer pads content by [`SURFACE_PAD`] (`text_row`, `inset_frame`),
/// except blank separator rows built by `frame_row`, which have no content to
/// highlight. A frame narrower than the pad clamps like the producers do.
fn inset_of(line: &Line<'static>) -> usize {
    SURFACE_PAD.min(line.width())
}

/// Highlights display columns `start..end` of `line`, end exclusive.
///
/// Each span is walked by grapheme cluster. A cluster is selected when it
/// overlaps the range, so a boundary inside a wide cluster keeps the whole
/// cluster (the same rule as extraction). Only `bg` and `fg` change; every
/// other style attribute is preserved.
pub(crate) fn highlight_columns(line: &Line<'static>, start: usize, end: usize) -> Line<'static> {
    if start >= end {
        return line.clone();
    }

    let mut spans: Vec<Span<'static>> = Vec::with_capacity(line.spans.len() + 2);
    let mut column = 0usize;
    for span in &line.spans {
        let mut run = String::new();
        let mut run_selected = false;
        let mut offset = 0usize;
        while offset < span.content.len() {
            let next = next_cluster_end(&span.content, offset);
            if next <= offset {
                break;
            }
            let cluster = &span.content[offset..next];
            let width = cluster.width();
            let selected = column < end && column.saturating_add(width) > start;
            if !run.is_empty() && selected != run_selected {
                spans.push(span_of(std::mem::take(&mut run), span.style, run_selected));
            }
            run_selected = selected;
            run.push_str(cluster);
            column = column.saturating_add(width);
            offset = next;
        }
        if !run.is_empty() {
            spans.push(span_of(run, span.style, run_selected));
        }
    }
    let mut out = line.clone();
    out.spans = spans;
    out
}

/// One output run: the original style, or the selection colors when selected.
///
/// A `NoColor` terminal cannot port a background, so the selection is the
/// `REVERSED` modifier with no colours at all; every other mode paints the
/// theme's `selection_bg`/`selection_fg` pair (spec 60.22 §3.4).
fn span_of(content: String, style: ratatui::style::Style, selected: bool) -> Span<'static> {
    if !selected {
        return Span::styled(content, style);
    }
    let palette = theme();
    match palette.color_mode {
        ColorMode::NoColor => Span::styled(content, style.add_modifier(Modifier::REVERSED)),
        ColorMode::TrueColor => Span::styled(
            content,
            style.bg(palette.selection_bg).fg(palette.selection_fg),
        ),
    }
}

#[cfg(test)]
mod tests {
    use ratatui::style::{Color, Modifier, Style};
    use ratatui::text::{Line, Span};
    use rsia_protocol::{AgentId, SessionId, Timestamp, WorkspaceId};
    use rsia_ui_model::{UiBlock, UiFacts, UiNode, UiNodeId, UiNodeKind, UiPage};

    use crate::theme::{Theme, ThemeSource, install_for_test};

    use super::*;
    use crate::view::RowBreak;
    use crate::{ResumeStatus, SessionRef, TuiView};

    fn view_with_node(id: &str, kind: UiNodeKind) -> TuiView {
        let page = UiPage {
            session_id: SessionId::new(),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            title: "highlight".to_string(),
            security_profile: None,
            last_seq: 0,
            nodes: vec![UiNode {
                id: UiNodeId(id.to_string()),
                seq: 0,
                turn_id: None,
                created_at: Timestamp::from_millis(0),
                revision: 1,
                kind,
            }],
            facts: UiFacts::default(),
            has_more: false,
            next_before_seq: None,
        };
        TuiView {
            session: SessionRef::from_page(&page),
            notes: Vec::new(),
            picker: crate::SessionPickerState::default(),
            model_picker: crate::ModelPickerState::default(),
            effort_picker: crate::EffortPickerState::default(),
            session_model: Default::default(),
            session_effort: Default::default(),
            page,
            connection: ResumeStatus::Attached,
            draft: String::new(),
            draft_cursor: 0,
            draft_selection: None,
            shell_run: None,
            transcript_scroll: 0,
            detail: crate::DetailLevel::default(),
            spinner_frame: 0,
            panel: crate::PanelState::default(),
            expanded_tool: None,
            pending_load_older: false,
            approval: Default::default(),
            note: None,
            pending_submit: false,
            queued_inputs: Vec::new(),
            step_output_tokens: None,
            step_elapsed: None,
            copy: crate::CopyState::default(),
            completion: crate::state::CompletionState::default(),
            skills: Vec::new(),
            skills_available: false,
            mcp_configured: None,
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

    fn view_with_assistant(text: &str) -> TuiView {
        view_with_node(
            "assistant",
            UiNodeKind::AssistantMessage {
                blocks: vec![UiBlock::Text(text.to_string())],
                streaming: false,
                error: None,
            },
        )
    }

    fn view_with_bash(output: &str) -> TuiView {
        view_with_node(
            "bash",
            UiNodeKind::BashExecution {
                command: "run".to_string(),
                output_tail: output.to_string(),
                exit_code: Some(0),
                cancelled: false,
                truncated: false,
                full_output_path: None,
            },
        )
    }

    fn row(text: &str, line: &str) -> FrameRow {
        FrameRow {
            node_id: UiNodeId("a".to_string()),
            line: Line::from(line.to_string()),
            soft_wrap: false,
            text: text.to_string(),
            row_break: RowBreak::Hard,
        }
    }

    fn point(row: usize, column: usize) -> SelectionPoint {
        SelectionPoint {
            row,
            node_id: UiNodeId("a".to_string()),
            row_in_node: row,
            column,
        }
    }

    fn frame_of(rows: &[FrameRow]) -> TranscriptFrame {
        TranscriptFrame {
            lines: rows.iter().map(|row| row.line.clone()).collect(),
            rows: rows.to_vec(),
        }
    }

    /// Every cell of `line` as `(char, style)`.
    fn cells(line: &Line<'static>) -> Vec<(char, Style)> {
        line.spans
            .iter()
            .flat_map(|span| span.content.chars().map(move |ch| (ch, span.style)))
            .collect()
    }

    fn selected(style: Style) -> bool {
        style.bg == Some(theme().selection_bg) && style.fg == Some(theme().selection_fg)
    }

    #[test]
    fn selected_cells_get_the_highlight_background_and_readable_foreground() {
        let line = Line::from("abcdef");
        let highlighted = highlight_columns(&line, 2, 4);
        let cells: Vec<_> = highlighted
            .spans
            .iter()
            .flat_map(|span| span.content.chars().map(|ch| (ch, span.style)))
            .collect();
        assert_eq!(cells[1].1.bg, None);
        assert_eq!(cells[2].1.bg, Some(theme().selection_bg));
        assert_eq!(cells[2].1.fg, Some(theme().selection_fg));
        assert_eq!(cells[4].1.bg, None); // end is exclusive
    }

    #[test]
    fn a_boundary_inside_a_wide_cluster_highlights_the_whole_cluster() {
        let line = Line::from("中x");
        for (start, end) in [(0, 1), (1, 2)] {
            let cells = cells(&highlight_columns(&line, start, end));
            assert!(selected(cells[0].1), "中 stays selected for {start}..{end}");
        }
        let inside = cells(&highlight_columns(&line, 1, 2));
        assert!(!selected(inside[1].1), "x starts at the exclusive end");
    }

    #[test]
    fn highlighting_preserves_every_other_style_attribute() {
        let style = Style::default().fg(Color::Red).add_modifier(Modifier::BOLD);
        let line = Line::from(Span::styled("abc", style));
        let cells = cells(&highlight_columns(&line, 1, 2));
        assert_eq!(cells[0].1, style);
        assert_eq!(cells[1].1.fg, Some(theme().selection_fg));
        assert_eq!(cells[1].1.bg, Some(theme().selection_bg));
        assert!(cells[1].1.add_modifier.contains(Modifier::BOLD));
    }

    #[test]
    fn no_color_selection_is_reversed_without_colors() {
        let _guard = install_for_test(Theme::plain(), None, ThemeSource::Fallback);
        let style = span_of("x".to_string(), Style::default(), true).style;
        assert!(style.add_modifier.contains(Modifier::REVERSED));
        assert_eq!(style.bg, None);
        assert_eq!(style.fg, None);
    }

    #[test]
    fn highlighting_an_empty_range_returns_the_line_unchanged() {
        let line = Line::from("abc");
        assert_eq!(highlight_columns(&line, 2, 2), line);
    }

    #[test]
    fn apply_offsets_the_text_columns_by_the_row_inset() {
        let rows = vec![row("abcdef", "  abcdef  ")];
        let mut frame = frame_of(&rows);
        apply(&mut frame, &rows, &point(0, 2), &point(0, 4));
        let cells = cells(&frame.lines[0]);
        // Columns 0..2 are the inset; text column 2 is 'c'.
        for cell in &cells[..2] {
            assert!(!selected(cell.1));
        }
        assert!(selected(cells[4].1) && selected(cells[5].1));
        assert!(!selected(cells[6].1));
    }

    #[test]
    fn apply_spans_rows_from_the_start_column_to_the_end_column() {
        let rows = vec![row("abc", "  abc"), row("def", "  def")];
        let mut frame = frame_of(&rows);
        apply(&mut frame, &rows, &point(0, 1), &point(1, 1));
        let first = cells(&frame.lines[0]);
        assert!(!selected(first[2].1), "a is before the start column");
        assert!(selected(first[3].1) && selected(first[4].1));
        let second = cells(&frame.lines[1]);
        assert!(selected(second[2].1), "d is inside the end column");
        assert!(!selected(second[3].1), "e starts at the exclusive end");
    }

    #[test]
    fn apply_leaves_rows_outside_the_selection_untouched() {
        let rows = vec![row("abc", "  abc"), row("def", "  def")];
        let mut frame = frame_of(&rows);
        apply(&mut frame, &rows, &point(1, 0), &point(1, 1));
        assert_eq!(frame.lines[0], rows[0].line);
        assert!(selected(cells(&frame.lines[1])[2].1));
    }

    #[test]
    fn apply_uses_the_sanitized_text_width_of_a_tab_row() {
        // clean_text expands "a\tb" to "a   b" at the four-column stop.
        let rows = vec![row("a\tb", "  a   b  ")];
        let mut frame = frame_of(&rows);
        apply(&mut frame, &rows, &point(0, 0), &point(0, 5));
        let cells = cells(&frame.lines[0]);
        assert!(cells[2..7].iter().all(|cell| selected(cell.1)));
        assert!(!selected(cells[7].1));
    }

    #[test]
    fn apply_ignores_an_empty_document_and_a_range_past_the_frame() {
        let rows: Vec<FrameRow> = Vec::new();
        let mut frame = TranscriptFrame {
            lines: Vec::new(),
            rows: Vec::new(),
        };
        apply(&mut frame, &rows, &point(0, 0), &point(0, 4));

        let rows = vec![row("abc", "  abc")];
        let mut frame = frame_of(&rows);
        apply(&mut frame, &rows, &point(9, 0), &point(9, 1));
        assert_eq!(frame.lines[0], rows[0].line);
    }

    #[test]
    fn the_draw_path_highlights_the_selection_and_records_plain_rows() {
        let mut view = view_with_assistant("abcdef");
        let _ = crate::render_buffer(&view, 40, 20);
        let geometry = crate::view::last_frame_geometry().expect("geometry");
        let row = geometry
            .rows
            .iter()
            .position(|row| row.text == "abcdef")
            .expect("the assistant row");
        let y = geometry.area.y + u16::try_from(row - geometry.first_visible_row).expect("y");

        // `x(n)` is a terminal cell; a row's content starts at `SURFACE_PAD`,
        // so cell `SURFACE_PAD + n` is content column `n`. The keyboard
        // selection keeps the exclusive end at column 4, so 'e' is not
        // highlighted. A mouse selection would widen it (§3.3.1).
        let x = |column: usize| geometry.area.x + u16::try_from(SURFACE_PAD + column).expect("x");
        view.copy.anchor = Some(crate::copy::point_at(&geometry, x(2), y).expect("anchor"));
        view.copy.focus = Some(crate::copy::point_at(&geometry, x(4), y).expect("focus"));

        let buffer = crate::render_buffer(&view, 40, 20);
        let cell = |column: usize| {
            let x = geometry.area.x + u16::try_from(SURFACE_PAD + column).expect("x");
            buffer.cell((x, y)).expect("cell")
        };
        assert_ne!(cell(1).bg, theme().selection_bg);
        assert_eq!(cell(2).bg, theme().selection_bg);
        assert_eq!(cell(2).fg, theme().selection_fg);
        assert_eq!(cell(3).bg, theme().selection_bg);
        assert_ne!(cell(4).bg, theme().selection_bg);

        // Geometry keeps the unhighlighted rows, so copy still matches (AC-7).
        let recorded = crate::view::last_frame_geometry().expect("geometry");
        let recorded_row = &recorded.rows[row];
        assert_eq!(recorded_row.text, "abcdef");
        assert!(
            recorded_row
                .line
                .spans
                .iter()
                .all(|span| span.style.bg != Some(theme().selection_bg))
        );
    }

    /// AC-7 across the two real consumers: the drawn highlight and the copied
    /// text must cover the same cells. The draw path goes through
    /// `CopyState::range`, so a mouse end widened to include its cluster is
    /// highlighted and copied alike.
    #[test]
    fn the_draw_path_and_the_copy_range_agree_on_a_mouse_end() {
        let mut view = view_with_assistant("abcdef");
        let _ = crate::render_buffer(&view, 40, 20);
        let geometry = crate::view::last_frame_geometry().expect("geometry");
        let row = geometry
            .rows
            .iter()
            .position(|row| row.text == "abcdef")
            .expect("the assistant row");
        let y = geometry.area.y + u16::try_from(row - geometry.first_visible_row).expect("y");
        let x = |column: usize| geometry.area.x + u16::try_from(SURFACE_PAD + column).expect("x");

        // A mouse drag from 'a' (cell 0) to 'd' (cell 3). The widened end must
        // include 'd', so the copied text and the highlighted cells both stop
        // after it.
        view.copy
            .press(crate::copy::point_at(&geometry, x(0), y).expect("press"), 1);
        assert!(
            view.copy
                .drag(crate::copy::point_at(&geometry, x(3), y).expect("drag"))
        );

        let (start, end) = view.copy.range(&geometry.rows).expect("range");
        let copied = crate::extract_text(&geometry.rows, &start, &end).expect("text");
        assert_eq!(copied, "abcd", "the pointer's cluster is copied");

        let buffer = crate::render_buffer(&view, 40, 20);
        let cell = |column: usize| {
            let x = geometry.area.x + u16::try_from(SURFACE_PAD + column).expect("x");
            buffer.cell((x, y)).expect("cell")
        };
        for column in 0..=3 {
            assert_eq!(
                cell(column).bg,
                theme().selection_bg,
                "column {column} is highlighted"
            );
        }
        assert_ne!(
            cell(4).bg,
            theme().selection_bg,
            "the highlight stops where the copy stops"
        );
    }

    #[test]
    fn a_tab_and_control_row_copies_and_highlights_the_same_visible_characters() {
        let raw = "a\tb\u{1}c";
        let expected = "  a   b c";
        let mut view = view_with_bash(raw);
        let _ = crate::render_buffer(&view, 40, 20);
        let geometry = crate::view::last_frame_geometry().expect("geometry");
        let row = geometry
            .rows
            .iter()
            .position(|row| row.text == expected)
            .expect("the cleaned bash output row");
        let y = geometry.area.y + u16::try_from(row - geometry.first_visible_row).expect("y");
        let start = SelectionPoint {
            row,
            node_id: UiNodeId("bash".to_string()),
            row_in_node: row,
            column: 0,
        };
        let end = SelectionPoint {
            column: expected.width(),
            ..start.clone()
        };

        assert_eq!(
            crate::extract_text(&geometry.rows, &start, &end).as_deref(),
            Some(expected)
        );

        view.copy.anchor = Some(start);
        view.copy.focus = Some(end);
        let buffer = crate::render_buffer(&view, 40, 20);
        for (column, character) in expected.chars().enumerate() {
            let x = geometry.area.x + u16::try_from(SURFACE_PAD + column).expect("x");
            let cell = buffer.cell((x, y)).expect("cell");
            assert_eq!(
                cell.bg,
                theme().selection_bg,
                "background at column {column}"
            );
            assert_eq!(cell.symbol(), character.to_string(), "cell {column}");
        }
        let x = geometry.area.x + u16::try_from(SURFACE_PAD + expected.width()).expect("x");
        assert_ne!(
            buffer.cell((x, y)).expect("padding cell").bg,
            theme().selection_bg,
            "the selection stops at the text width"
        );
    }
}
