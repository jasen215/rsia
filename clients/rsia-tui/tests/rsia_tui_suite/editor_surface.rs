#![allow(dead_code, unused_imports)]
//! The editor surface (spec 60.3, 60.23): a line above and below the draft, no
//! surface background, and a visible terminal caret at the draft position. The
//! block cursor is gone: selection is the only reversed span.

use crate::support;

use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use rsia_tui::{TuiView, layout, render_buffer};
use unicode_segmentation::UnicodeSegmentation;

const WIDTH: u16 = 40;
const HEIGHT: u16 = 24;

fn view(draft: &str, cursor: usize) -> TuiView {
    let mut view = support::view();
    view.draft = draft.to_string();
    view.draft_cursor = cursor;
    view
}

fn editor_rect(view: &TuiView) -> Rect {
    layout::plan(Rect::new(0, 0, WIDTH, HEIGHT), view).editor
}

fn cell(buffer: &Buffer, x: u16, y: u16) -> &ratatui::buffer::Cell {
    buffer.cell((x, y)).expect("cell inside the buffer")
}

fn caret(view: &TuiView) -> (u16, u16) {
    rsia_tui::editor_cursor_position(view, Rect::new(0, 0, WIDTH, HEIGHT))
        .expect("the composer caret is visible")
}

/// The grapheme cluster that starts at `cursor_chars`, if the cursor is on one.
fn grapheme_at(draft: &str, cursor_chars: usize) -> Option<&str> {
    let byte = draft
        .char_indices()
        .nth(cursor_chars)
        .map_or(draft.len(), |(index, _)| index);
    draft[byte..].graphemes(true).next()
}

/// Every character offset that starts a grapheme, plus the draft end.
fn grapheme_boundaries(draft: &str) -> Vec<usize> {
    let mut boundaries = vec![0];
    let mut chars = 0;
    for grapheme in draft.graphemes(true) {
        chars += grapheme.chars().count();
        boundaries.push(chars);
    }
    boundaries
}

/// Asserts the caret cell contains the glyph at `cursor`, or a space at the end.
fn assert_caret_matches_draft(draft: &str, cursor: usize) {
    let view = view(draft, cursor);
    let (x, y) = caret(&view);
    let rect = editor_rect(&view);
    assert!(
        x >= rect.left() && x < rect.right(),
        "caret column {x} escapes {rect:?} for {draft:?} at {cursor}"
    );
    assert!(
        y > rect.top() && y + 1 < rect.bottom(),
        "caret row {y} is not a content row of {rect:?} for {draft:?} at {cursor}"
    );
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let symbol = cell(&buffer, x, y).symbol();
    let expected = grapheme_at(draft, cursor).unwrap_or(" ");
    assert_eq!(
        symbol, expected,
        "caret cell at ({x}, {y}) is {symbol:?}, not {expected:?}, for {draft:?} at {cursor}"
    );
}

#[test]
fn editor_rows_keep_the_terminal_background() {
    let view = view("hello", 5);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    for y in rect.top()..rect.bottom() {
        for x in rect.left()..rect.right() {
            assert_eq!(
                cell(&buffer, x, y).bg,
                Color::Reset,
                "editor cell ({x}, {y}) is not on the terminal background"
            );
        }
    }
}

#[test]
fn the_prompt_sits_after_the_left_padding() {
    let view = view("hi", 2);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    let row: String = (rect.left()..rect.right())
        .map(|x| cell(&buffer, x, rect.top() + 1).symbol())
        .collect();
    assert!(row.starts_with(" >  hi"), "editor row: {row:?}");
}

#[test]
fn no_block_cursor_is_drawn() {
    for (draft, cursor) in [("", 0), ("hi", 1), ("hi", 2), ("宽x", 0)] {
        let view = view(draft, cursor);
        let buffer = render_buffer(&view, WIDTH, HEIGHT);
        for y in 0..HEIGHT {
            for x in 0..WIDTH {
                assert!(
                    !cell(&buffer, x, y).modifier.contains(Modifier::REVERSED),
                    "{draft:?} at {cursor} still reverses ({x}, {y})"
                );
            }
        }
    }
}

#[test]
fn the_caret_sits_on_the_character_under_it() {
    for (draft, cursor) in [
        ("", 0),
        ("hi", 1),
        ("hi", 2),
        ("ab\ncd", 4),
        ("宽x", 0),
        ("宽x", 1),
        ("宽x", 2),
    ] {
        assert_caret_matches_draft(draft, cursor);
    }
}

#[test]
fn a_multiline_draft_puts_the_caret_on_its_own_row() {
    let view = view("ab\ncd", 4);
    let rect = editor_rect(&view);
    let (x, y) = caret(&view);
    assert_eq!(y, rect.top() + 2);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    assert_eq!(cell(&buffer, x, y).symbol(), "d");
}

#[test]
fn a_wide_character_caret_marks_its_lead_cell() {
    let view = view("宽x", 0);
    let (x, y) = caret(&view);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    assert_eq!(cell(&buffer, x, y).symbol(), "宽");
}

#[test]
fn every_grapheme_boundary_keeps_the_caret_on_its_glyph() {
    for draft in [
        "宽".repeat(40),
        "hello world ".repeat(8),
        " ".repeat(80),
        "a宽b ".repeat(20),
        "x".repeat(120),
        "e\u{301}".repeat(50),
        "👨‍👩‍👧‍👦".repeat(20),
        "🇨🇳".repeat(30),
    ] {
        for cursor in grapheme_boundaries(&draft) {
            assert_caret_matches_draft(&draft, cursor);
        }
    }
}

#[test]
fn a_cursor_below_the_editor_cap_scrolls_into_view() {
    for (draft, cursor) in [
        ("0\n1\n2\n3\n4\n5\n6".to_string(), 13),
        ("line\n".repeat(12), 60),
        ("x".repeat(300), 300),
    ] {
        assert_caret_matches_draft(&draft, cursor);
    }
}

#[test]
fn selected_characters_are_reversed_without_a_cursor() {
    let mut view = view("hello", 5);
    view.draft_selection = Some((1, 4));
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    for (x, symbol) in [
        (rect.left() + 5, "e"),
        (rect.left() + 6, "l"),
        (rect.left() + 7, "l"),
    ] {
        let selected = cell(&buffer, x, rect.top() + 1);
        assert_eq!(selected.symbol(), symbol);
        assert!(
            selected.modifier.contains(Modifier::REVERSED),
            "{symbol} should be highlighted"
        );
    }
    let before = cell(&buffer, rect.left() + 4, rect.top() + 1);
    assert_eq!(before.symbol(), "h");
    assert!(!before.modifier.contains(Modifier::REVERSED));
    let after = cell(&buffer, rect.left() + 8, rect.top() + 1);
    assert_eq!(after.symbol(), "o");
    assert!(!after.modifier.contains(Modifier::REVERSED));
    assert_eq!(
        caret(&view),
        (rect.left() + 9, rect.top() + 1),
        "the caret sits after the draft even inside a selection"
    );
}

#[test]
fn a_long_draft_wraps_and_grows_the_editor() {
    let view = view(&"x".repeat(60), 60);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    assert_eq!(rect.height, 4, "two visual rows plus the two rules");

    let first: String = (rect.left()..rect.right())
        .map(|x| cell(&buffer, x, rect.top() + 1).symbol())
        .collect();
    let second: String = (rect.left()..rect.right())
        .map(|x| cell(&buffer, x, rect.top() + 2).symbol())
        .collect();
    assert!(first.starts_with(" >  "), "first row: {first:?}");
    assert_eq!(first.chars().filter(|ch| *ch == 'x').count(), 34);
    assert!(second.starts_with("   "), "wrapped row: {second:?}");
    assert_eq!(second.chars().filter(|ch| *ch == 'x').count(), 26);

    let (_, y) = caret(&view);
    assert_eq!(y, rect.top() + 2, "the caret follows the wrapped row");
}

#[test]
fn a_long_draft_wraps_at_the_content_width() {
    let view = view("hello world foo", 15);
    let area = Rect::new(0, 0, 20, HEIGHT);
    let plan = layout::plan(area, &view);
    let buffer = render_buffer(&view, area.width, area.height);
    assert_eq!(plan.editor.height, 4, "two visual rows plus the two rules");

    let row = |y: u16| -> String {
        (plan.editor.left()..plan.editor.right())
            .map(|x| cell(&buffer, x, y).symbol())
            .collect()
    };
    assert!(row(plan.editor.top() + 1).contains("hello world fo"));
    assert_eq!(row(plan.editor.top() + 2).trim(), "o");
}

#[test]
fn the_box_has_a_rule_above_and_below_the_draft() {
    let view = view("hi", 2);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    assert_eq!(rect.height, 3, "two rules plus one content row");
    let rule = "─".repeat(usize::from(rect.width));
    for y in [rect.top(), rect.bottom() - 1] {
        let row: String = (rect.left()..rect.right())
            .map(|x| cell(&buffer, x, y).symbol())
            .collect();
        assert_eq!(row, rule, "row {y} is not a full-width rule");
        assert!(
            cell(&buffer, rect.left(), y)
                .modifier
                .contains(Modifier::DIM),
            "row {y} is not dim like detail:overview"
        );
        assert_eq!(
            cell(&buffer, rect.left(), y).fg,
            Color::DarkGray,
            "row {y} is not the lighter gray rule"
        );
    }
}

#[test]
fn overlays_and_modals_hide_the_hardware_cursor() {
    let mut help = view("hi", 2);
    assert!(help.show_help());
    assert_eq!(
        rsia_tui::editor_cursor_position(&help, Rect::new(0, 0, WIDTH, HEIGHT)),
        None
    );

    let mut picker = view("hi", 2);
    picker.picker.open = true;
    assert_eq!(
        rsia_tui::editor_cursor_position(&picker, Rect::new(0, 0, WIDTH, HEIGHT)),
        None
    );
}

#[test]
fn the_prompt_glyph_sits_one_column_from_the_editor_edge() {
    let view = view("hi", 2);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    assert_eq!(cell(&buffer, rect.left(), rect.top() + 1).symbol(), " ");
    assert_eq!(cell(&buffer, rect.left() + 1, rect.top() + 1).symbol(), ">");
    assert_eq!(cell(&buffer, rect.left() + 2, rect.top() + 1).symbol(), " ");
    assert_eq!(cell(&buffer, rect.left() + 4, rect.top() + 1).symbol(), "h");
}

#[test]
fn the_shell_placeholder_starts_after_the_caret_cell() {
    let view = view("!", 1);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    let (x, y) = caret(&view);
    assert_eq!(x, rect.left() + 4, "the caret follows the `! ` prompt");
    assert_eq!(y, rect.top() + 1);
    assert_eq!(
        cell(&buffer, x, y).symbol(),
        " ",
        "the caret cell must stay blank so a block cursor does not cover the placeholder"
    );
    assert_eq!(cell(&buffer, x + 1, y).symbol(), "R");
}

#[test]
fn a_shell_command_keeps_the_text_caret_after_the_prompt() {
    let view = view("!cargo", 6);
    let buffer = render_buffer(&view, WIDTH, HEIGHT);
    let rect = editor_rect(&view);
    let (x, y) = caret(&view);
    assert_eq!(cell(&buffer, rect.left() + 1, y).symbol(), "!");
    let text: String = (rect.left() + 4..rect.right())
        .map(|x| cell(&buffer, x, y).symbol())
        .collect();
    assert!(text.starts_with("cargo"), "shell row: {text:?}");
    assert_eq!(cell(&buffer, x, y).symbol(), " ");
    assert_eq!(x, rect.left() + 9);
}

#[test]
fn both_prompts_put_the_caret_in_the_same_column() {
    let normal = view("", 0);
    let shell = view("!", 1);
    assert_eq!(
        caret(&normal).0,
        caret(&shell).0,
        "`> ` and `! ` must occupy the same two columns"
    );
}
