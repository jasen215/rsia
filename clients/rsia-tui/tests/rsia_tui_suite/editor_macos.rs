#![allow(dead_code, unused_imports)]
//! Composer macOS editing chords and click-to-caret (spec 60.14).

use crate::support;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use rsia_tui::{CopyMode, FrameGeometry, InputEvent, last_editor_rect};
use support::harness::{Harness, Recorded};

fn key(code: KeyCode, modifiers: KeyModifiers) -> InputEvent {
    InputEvent::Key(KeyEvent::new(code, modifiers))
}

fn click(column: u16, row: u16) -> InputEvent {
    InputEvent::Mouse(MouseEvent {
        kind: MouseEventKind::Down(MouseButton::Left),
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

fn mouse(kind: MouseEventKind, column: u16, row: u16) -> InputEvent {
    InputEvent::Mouse(MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

/// The first visible cell whose geometry row has non-whitespace content.
fn text_cell(geometry: &FrameGeometry) -> (u16, u16) {
    for (offset, row) in geometry
        .rows
        .iter()
        .enumerate()
        .skip(geometry.first_visible_row)
    {
        if row.text.trim().is_empty() {
            continue;
        }
        if offset - geometry.first_visible_row >= usize::from(geometry.area.height) {
            break;
        }
        let y = geometry.area.y + u16::try_from(offset - geometry.first_visible_row).unwrap();
        return (geometry.area.x + 1, y);
    }
    panic!("no text row in the frame");
}

async fn paste(harness: &mut Harness, text: &str) {
    harness.push(InputEvent::Paste(text.to_string()));
    harness.run_until_quiet().await;
}

fn last(harness: &Harness) -> Recorded {
    harness.snapshot().last().cloned().expect("a frame")
}

fn cursor(harness: &Harness) -> usize {
    last(harness).draft_cursor
}

async fn composer() -> Harness {
    let mut harness = Harness::first_page(40, 24);
    harness.prime_frame(40, 24);
    harness.run_until_draw().await;
    harness
}

#[tokio::test(start_paused = true)]
async fn cmd_backspace_deletes_to_the_visual_line_start() {
    let mut harness = composer().await;
    paste(&mut harness, "one\ntwo").await;
    assert_eq!(cursor(&harness), 7);
    harness.press(KeyCode::Backspace, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "one\n");
    assert_eq!(cursor(&harness), 4);
}

#[tokio::test(start_paused = true)]
async fn cmd_backspace_walks_soft_wrapped_rows() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    assert_eq!(cursor(&harness), 40);
    harness.press(KeyCode::Backspace, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft.chars().count(), 34);
    assert_eq!(cursor(&harness), 34);
    harness.press(KeyCode::Backspace, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");
    assert_eq!(cursor(&harness), 0);
}

#[tokio::test(start_paused = true)]
async fn cmd_backspace_at_a_soft_wrap_seam_deletes_the_previous_row() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness.press(KeyCode::Left, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 34);
    harness.press(KeyCode::Backspace, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "aaaaaa");
    assert_eq!(cursor(&harness), 0);
    harness.press(KeyCode::Right, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 6);
    harness.press(KeyCode::Backspace, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");
    assert_eq!(cursor(&harness), 0);
}

#[tokio::test(start_paused = true)]
async fn cmd_left_crosses_a_soft_wrap_seam() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness.press(KeyCode::Left, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 34);
    harness.press(KeyCode::Left, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 0);
}

#[tokio::test(start_paused = true)]
async fn cmd_right_walks_to_each_visual_line_end() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness.press(KeyCode::Left, KeyModifiers::SUPER).await;
    harness.press(KeyCode::Left, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 0);
    harness.press(KeyCode::Right, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 34);
    harness.press(KeyCode::Right, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 40);
}

#[tokio::test(start_paused = true)]
async fn ghostty_cmd_arrows_arrive_as_ctrl_a_and_ctrl_e() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness
        .press(KeyCode::Char('a'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 34);
    harness
        .press(KeyCode::Char('a'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 0);
    harness
        .press(KeyCode::Char('e'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 34);
    harness
        .press(KeyCode::Char('e'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 40);
}

#[tokio::test(start_paused = true)]
async fn ghostty_cmd_backspace_arrives_as_ctrl_u() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness
        .press(KeyCode::Char('u'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft.chars().count(), 34);
    assert_eq!(cursor(&harness), 34);
    harness
        .press(KeyCode::Char('u'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");
    assert_eq!(cursor(&harness), 0);
}

#[tokio::test(start_paused = true)]
async fn ctrl_k_deletes_to_the_visual_line_end() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    harness
        .press(KeyCode::Char('a'), KeyModifiers::CONTROL)
        .await;
    harness
        .press(KeyCode::Char('a'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 0);
    harness
        .press(KeyCode::Char('k'), KeyModifiers::CONTROL)
        .await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "aaaaaa");
    assert_eq!(cursor(&harness), 0);
}

#[tokio::test(start_paused = true)]
async fn up_and_down_move_across_soft_wrapped_rows() {
    let mut harness = composer().await;
    paste(&mut harness, &"a".repeat(40)).await;
    assert_eq!(cursor(&harness), 40);
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 6);
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 40);
}

#[tokio::test(start_paused = true)]
async fn up_and_down_move_across_hard_lines() {
    let mut harness = composer().await;
    paste(&mut harness, "one\ntwo").await;
    assert_eq!(cursor(&harness), 7);
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 3);
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 7);
}

#[tokio::test(start_paused = true)]
async fn up_moves_to_line_start_when_the_draft_has_content() {
    let mut harness = composer().await;
    harness.type_text("second prompt").await;
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 13);
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
    assert_eq!(cursor(&harness), 0);
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
    assert_eq!(cursor(&harness), 13);
}

#[tokio::test(start_paused = true)]
async fn up_and_down_never_recall_history_while_the_draft_has_content() {
    let mut harness = composer().await;
    harness.type_text("first prompt").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");

    harness.type_text("second prompt").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
    assert_eq!(cursor(&harness), 0);
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
    assert_eq!(cursor(&harness), 13);
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
    assert_eq!(cursor(&harness), 0);

    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "second prompt");
}

#[tokio::test(start_paused = true)]
async fn command_enter_does_not_submit() {
    let mut harness = composer().await;
    harness.type_text("hello").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Enter, KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "hello");
}

#[tokio::test(start_paused = true)]
async fn command_letters_are_swallowed() {
    let mut harness = composer().await;
    harness.type_text("hello").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Char('c'), KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "hello");
    assert_eq!(cursor(&harness), 5);
}

#[tokio::test(start_paused = true)]
async fn cmd_c_copies_the_composer_draft() {
    let mut harness = Harness::first_page(40, 24);
    harness.prime_frame(40, 24);
    harness.run_until_draw().await;
    harness.type_text("hello").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Char('c'), KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert_eq!(frame.draft, "hello");
    assert!(
        frame.text.contains("Copied"),
        "Cmd+C should copy the composer draft: {}",
        frame.text
    );
}

#[tokio::test(start_paused = true)]
async fn a_mouse_drag_copies_the_composer_selection_on_release() {
    let mut harness = composer().await;
    paste(&mut harness, "hello").await;
    let rect = last_editor_rect().expect("editor rect");
    let y = rect.y + 1;
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        rect.x + 5,
        y,
    ));
    harness.push(mouse(
        MouseEventKind::Drag(MouseButton::Left),
        rect.x + 8,
        y,
    ));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), rect.x + 8, y));
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert_eq!(frame.draft, "hello");
    assert!(
        frame.text.contains("3 cha"),
        "release should copy the selected `ell`: {}",
        frame.text
    );

    // The release cleared the selection, so Cmd+C falls back to the whole draft.
    harness.press(KeyCode::Char('c'), KeyModifiers::SUPER).await;
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert!(
        frame.text.contains("5 cha"),
        "Cmd+C after release should copy the whole draft: {}",
        frame.text
    );
}

#[tokio::test(start_paused = true)]
async fn a_plain_composer_click_does_not_copy() {
    let mut harness = composer().await;
    paste(&mut harness, "hello").await;
    let rect = last_editor_rect().expect("editor rect");
    let y = rect.y + 1;
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        rect.x + 6,
        y,
    ));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), rect.x + 6, y));
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert_eq!(frame.draft, "hello");
    assert!(
        !frame.text.contains("Copied"),
        "a plain click without a drag should not copy: {}",
        frame.text
    );
}

#[tokio::test(start_paused = true)]
async fn a_composer_click_moves_the_caret() {
    let mut harness = composer().await;
    paste(&mut harness, "hello").await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 6, rect.y + 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 2);
}

#[tokio::test(start_paused = true)]
async fn a_composer_click_does_not_start_a_transcript_selection() {
    let mut harness = composer().await;
    paste(&mut harness, "hello").await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 6, rect.y + 1));
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert!(frame.copy.anchor.is_none());
    assert_eq!(frame.copy.mode, CopyMode::Off);
}

#[tokio::test(start_paused = true)]
async fn a_composer_click_clears_an_existing_transcript_selection() {
    let mut harness = Harness::first_page_with_clipboard(40, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last(&harness).copy.anchor.is_some());

    let rect = last_editor_rect().expect("editor rect");
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        rect.x + 4,
        rect.y + 1,
    ));
    harness.run_until_quiet().await;
    let frame = last(&harness);
    assert!(frame.copy.anchor.is_none());
    assert!(!frame.copy.has_selection());
    assert_eq!(frame.draft_cursor, 0);
}

#[tokio::test(start_paused = true)]
async fn clicking_a_wide_character_uses_its_lead_cell() {
    let mut harness = composer().await;
    paste(&mut harness, "a宽b").await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 5, rect.y + 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 1);
    harness.push(click(rect.x + 6, rect.y + 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 1);
    harness.push(click(rect.x + 7, rect.y + 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 2);
}

#[tokio::test(start_paused = true)]
async fn clicking_a_scrolled_composer_maps_the_visible_row() {
    let mut harness = composer().await;
    paste(&mut harness, "l0\nl1\nl2\nl3\nl4\nl5\nl6\nl7").await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 4, rect.y + 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 6);
}

#[tokio::test(start_paused = true)]
async fn rule_rows_do_not_move_the_caret() {
    let mut harness = composer().await;
    paste(&mut harness, "hello").await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 4, rect.y));
    harness.push(click(rect.x + 4, rect.y + rect.height - 1));
    harness.run_until_quiet().await;
    assert_eq!(cursor(&harness), 5);
}

#[tokio::test(start_paused = true)]
async fn approval_blocks_command_keys_and_composer_clicks() {
    let mut harness = Harness::approval(40, 24);
    harness.prime_frame(40, 24);
    harness.run_until_draw().await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 6, rect.y + 1));
    harness.push(key(KeyCode::Char('c'), KeyModifiers::SUPER));
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "");
    assert!(last(&harness).copy.anchor.is_none());
}

#[tokio::test(start_paused = true)]
async fn help_blocks_command_keys_and_composer_clicks() {
    let mut harness = composer().await;
    harness.type_text("hi").await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::F(1), KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    let rect = last_editor_rect().expect("editor rect");
    harness.push(click(rect.x + 5, rect.y + 1));
    harness.push(key(KeyCode::Char('c'), KeyModifiers::SUPER));
    harness.run_until_quiet().await;
    assert_eq!(last(&harness).draft, "hi");
    assert_eq!(cursor(&harness), 2);
}
