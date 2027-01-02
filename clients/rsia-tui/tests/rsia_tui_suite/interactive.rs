#![allow(dead_code, unused_imports)]
//! The interactive loop: input priority, burst coalescing, slow reconnect, and
//! bounded shutdown.

use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers, MouseButton, MouseEvent, MouseEventKind};
use ratatui::layout::Rect;
use ratatui::text::Line;
use rsia_protocol::{EventId, NotificationEnvelope, Timestamp};
use rsia_tui::stream::EventQueue;
use rsia_tui::{
    CopyMode, CopyState, DrawMode, FrameGeometry, FrameRow, InputEvent, ResumeStatus, RowBreak,
    SelectionPoint, SpanKind, draw_mode, extract_text, last_frame_geometry, line_span, word_span,
};
use rsia_ui_model::UiNodeId;
use tokio::sync::mpsc;

/// Keep the paging fixture at two full windows after write-auth was removed:
/// 13 canonical commands, one alias candidate, and two ordinary skills.
fn paging_harness() -> support::harness::Harness {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_skills(&["bar", "foo"]);
    support::harness::Harness::with_daemon(factory, daemon, 80, 24)
}
use unicode_width::UnicodeWidthStr;

use support::fake_daemon::{fake_vanishing_page, fake_with_burst, fake_with_page_text};
use support::harness::Harness;

fn key(code: KeyCode, modifiers: KeyModifiers) -> InputEvent {
    InputEvent::Key(crossterm::event::KeyEvent::new(code, modifiers))
}

fn mouse(kind: MouseEventKind, column: u16, row: u16) -> InputEvent {
    InputEvent::Mouse(MouseEvent {
        kind,
        column,
        row,
        modifiers: KeyModifiers::NONE,
    })
}

// -- Tests -----------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn input_draws_before_the_gate_expires() {
    let mut harness = Harness::first_page(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;
    assert_eq!(harness.draws(), 1);
    assert_eq!(harness.draw_mode(0), DrawMode::Full);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn esc_with_an_empty_draft_does_not_redraw() {
    let mut harness = Harness::first_page(80, 24);
    // Ctrl+O changes only view state, so the draft stays empty.
    harness.push(key(KeyCode::Char('o'), KeyModifiers::CONTROL));
    harness.run_until_draw().await;
    let before = harness.draws();

    // Esc with no panel, replay, turn, or draft is the ladder's `nothing` step;
    // it must not bypass the frame gate.
    harness.push(key(KeyCode::Esc, KeyModifiers::NONE));
    harness.run_until_quiet().await;
    assert_eq!(harness.draws(), before);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_burst_draws_once_with_every_event_applied() {
    // The top bar's attach-time count queries would add their own frames;
    // transient failures publish no notice, so this test measures the burst.
    let (factory, daemon) = fake_with_burst(100);
    let daemon = daemon.with_quiet_counts();
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    assert_eq!(harness.draws(), 1);
    // Every one of the 100 `"all"` deltas landed, in order.
    assert_eq!(harness.assistant_len(0), 300);
    assert!(harness.last_frame().contains("all"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_long_reconnect_draws_only_the_status_rows() {
    let mut harness = Harness::flaky(80, 24);
    // The first attach drops; a frame reports the reconnect immediately.
    harness.wait_for_reconnect().await;

    // Walk the clock past the 30s threshold, one second at a time, so the
    // loop sees the reconnect age grow rather than jumping straight to the end.
    harness.advance_seconds(31).await;
    let baseline_page = harness.page(0);
    let checkpoint = harness.draws();

    // The heartbeat lands on the episode's 5s grid. A reconnect status update
    // in between is `dirty` and draws a full frame; those are not heartbeats.
    for _ in 0..15 {
        if harness.snapshot()[checkpoint..]
            .iter()
            .any(|frame| frame.is_slow_status())
        {
            break;
        }
        tokio::time::advance(Duration::from_secs(1)).await;
        harness.run_until_quiet().await;
    }
    let frames = harness.snapshot();
    let slow: Vec<_> = frames[checkpoint..]
        .iter()
        .filter(|frame| frame.is_slow_status())
        .collect();
    assert!(
        !slow.is_empty(),
        "a slow reconnect must draw a named status frame"
    );
    for frame in slow {
        assert_eq!(frame.page, baseline_page, "a status frame redrew the page");
    }
    harness.close_input();
}

#[test]
fn draw_mode_prioritises_input_and_slow_reconnects() {
    assert_eq!(
        draw_mode(false, Some(Duration::from_secs(30))),
        DrawMode::StatusOnly
    );
    assert_eq!(
        draw_mode(false, Some(Duration::from_secs(31))),
        DrawMode::StatusOnly
    );
    assert_eq!(
        draw_mode(true, Some(Duration::from_secs(31))),
        DrawMode::Full
    );
    assert_eq!(
        draw_mode(false, Some(Duration::from_secs(29))),
        DrawMode::Full
    );
    assert_eq!(draw_mode(false, None), DrawMode::Full);
}

#[tokio::test(start_paused = true)]
async fn closing_the_input_channel_exits_zero_without_detaching() {
    let mut harness = Harness::first_page(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;

    let code = harness.finish().await;
    assert_eq!(code, 0);
    assert_eq!(harness.daemon.detach_requests(), 0);
    // The daemon answered startup and is still serving.
    assert!(harness.daemon.ui_page_requests() >= 1);
}

#[tokio::test(start_paused = true)]
async fn ctrl_c_with_no_active_turn_exits_zero_without_detaching() {
    let mut harness = Harness::first_page(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;

    harness.push(key(KeyCode::Char('c'), KeyModifiers::CONTROL));
    let code = harness.finish().await;
    assert_eq!(code, 0);
    assert_eq!(harness.daemon.detach_requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn ctrl_c_cancelling_a_turn_does_not_exit_on_a_timer() {
    let mut harness = Harness::active_turn(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;

    let before = harness.draws();
    harness.push(key(KeyCode::Char('c'), KeyModifiers::CONTROL));
    harness.run_until_draws(before + 1).await;
    harness.wait_for_cancels(1).await;

    // The first press cancels. Two seconds passing must not exit the loop.
    tokio::time::advance(Duration::from_secs(2)).await;
    harness.run_until_quiet().await;
    assert!(
        !harness.is_finished(),
        "the loop must not exit on a cancel deadline"
    );
    assert_eq!(harness.daemon.cancel_requests(), 1);

    // A press after the window is a new first press: cancel again, stay alive.
    let before = harness.draws();
    harness.push(key(KeyCode::Char('c'), KeyModifiers::CONTROL));
    harness.run_until_draws(before + 1).await;
    harness.wait_for_cancels(2).await;
    assert!(
        !harness.is_finished(),
        "a press after the window must cancel again, not exit"
    );

    let code = harness.finish().await;
    assert_eq!(code, 0);
    assert_eq!(harness.daemon.detach_requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_second_ctrl_c_within_two_seconds_exits() {
    let mut harness = Harness::active_turn(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;

    harness.push(key(KeyCode::Char('c'), KeyModifiers::CONTROL));
    harness.wait_for_cancels(1).await;
    tokio::time::advance(Duration::from_millis(500)).await;
    harness.push(key(KeyCode::Char('c'), KeyModifiers::CONTROL));

    let code = harness.finish().await;
    assert_eq!(code, 130);
    assert_eq!(harness.daemon.detach_requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn the_render_state_tracks_the_editor_cursor() {
    let mut harness = Harness::first_page(80, 24);
    harness.push(key(KeyCode::Char('a'), KeyModifiers::NONE));
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "a");
    assert_eq!(frame.draft_cursor, 1);

    harness.push(key(KeyCode::Left, KeyModifiers::NONE));
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft_cursor, 0, "Left moves the rendered cursor");

    harness.push(key(KeyCode::End, KeyModifiers::NONE));
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft_cursor, 1, "End returns it to the draft end");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_left_drag_and_release_copies_visible_text() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    // A drag over the whole row must include the first character *and* the
    // last one, so the end cell comes from the row's own width rather than a
    // magic offset. The char count is the only end-to-end evidence that
    // neither edge dropped a character.
    let last = row_last_cell(&geometry, y);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), last, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), last, y));
    harness.run_until_draw().await;
    let frame = harness.last_frame();
    assert!(
        frame.contains("Copied 1 lines · 11 chars"),
        "a full-row drag copies every character: {frame}"
    );
}

#[tokio::test(start_paused = true)]
async fn alt_y_enters_copy_mode_and_y_copies_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    harness.push(key(KeyCode::Char('y'), KeyModifiers::ALT));
    harness.push(key(KeyCode::Down, KeyModifiers::SHIFT));
    harness.push(key(KeyCode::Char('y'), KeyModifiers::NONE));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));
    assert_eq!(
        harness.snapshot().last().expect("a frame").copy.mode,
        CopyMode::Off,
        "a successful copy leaves copy mode"
    );
}

#[tokio::test(start_paused = true)]
async fn slash_copy_copies_the_last_assistant_message() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/copy").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));
    assert!(
        harness.last_frame().contains("11 chars"),
        "the assistant text was copied in full"
    );
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "",
        "a successful /copy clears the editor"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn slash_copy_rejects_an_unknown_target() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/copy foo").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    assert!(
        harness.last_frame().contains("usage: copy [message|code]"),
        "the usage line names both accepted values"
    );
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "/copy foo",
        "a rejected value keeps the typed line"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_printable_key_in_copy_mode_never_reaches_the_draft() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    harness.push_key(KeyCode::Char('y'), KeyModifiers::ALT);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;

    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.copy.mode, CopyMode::Keyboard);
    assert_eq!(frame.draft, "", "copy mode must not type into the editor");
}

#[tokio::test(start_paused = true)]
async fn esc_in_copy_mode_exits_without_walking_the_escape_ladder() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    harness.push_key(KeyCode::Char('z'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "z",
        "the draft starts non-empty"
    );

    harness.push_key(KeyCode::Char('y'), KeyModifiers::ALT);
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;

    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.copy.mode, CopyMode::Off);
    assert_eq!(frame.draft, "z", "Esc closed copy mode, not the ladder");
    assert!(harness.is_running(), "Esc must not quit the loop");
}

async fn press_key(harness: &mut Harness, code: KeyCode, modifiers: KeyModifiers) {
    harness.push_key(code, modifiers);
    harness.run_until_quiet().await;
}

fn last_copy(harness: &Harness) -> CopyState {
    harness.snapshot().last().expect("a frame").copy.clone()
}

#[tokio::test(start_paused = true)]
async fn copy_mode_shift_down_extends_across_rows_and_copies_joined_text() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    // Move up two rows unshifted, then extend back down twice.
    press_key(&mut harness, KeyCode::Up, KeyModifiers::NONE).await;
    press_key(&mut harness, KeyCode::Up, KeyModifiers::NONE).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;

    let copy = last_copy(&harness);
    let anchor = copy.anchor.as_ref().expect("anchor");
    let focus = copy.focus.as_ref().expect("focus");
    assert!(
        focus.row >= anchor.row + 2,
        "two Shift+Down presses span at least two rows: {anchor:?}..{focus:?}"
    );
    assert!(copy.has_selection());

    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::NONE).await;
    assert!(harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn unshifted_movement_collapses_a_keyboard_selection() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Up, KeyModifiers::NONE).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    assert!(last_copy(&harness).has_selection());

    press_key(&mut harness, KeyCode::Down, KeyModifiers::NONE).await;
    let copy = last_copy(&harness);
    assert!(
        !copy.has_selection(),
        "unshifted movement re-anchors at the focus: {copy:?}"
    );
    assert_eq!(copy.mode, CopyMode::Keyboard, "the mode stays open");
}

#[tokio::test(start_paused = true)]
async fn a_selects_the_visible_window_and_y_copies_it() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Char('a'), KeyModifiers::NONE).await;

    let copy = last_copy(&harness);
    let anchor = copy.anchor.as_ref().expect("anchor");
    let focus = copy.focus.as_ref().expect("focus");
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    assert_eq!(anchor.row, geometry.first_visible_row);
    assert_eq!(
        focus.row,
        (geometry.first_visible_row + usize::from(geometry.area.height) - 1)
            .min(geometry.rows.len() - 1)
    );
    assert!(copy.has_selection());

    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::NONE).await;
    assert!(harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn g_then_shift_up_selects_backwards_from_the_document_end() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_draw().await;
    harness.push(InputEvent::Scroll(10));
    let before = harness.draws();
    harness.run_until_draws(before + 1).await;

    let last_row = rsia_tui::last_frame_geometry()
        .expect("geometry")
        .rows
        .len()
        - 1;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    assert!(
        last_copy(&harness).focus.as_ref().expect("focus").row < last_row,
        "the scrolled viewport does not start at the document end"
    );

    // A terminal may report uppercase `G` without SHIFT.
    press_key(&mut harness, KeyCode::Char('G'), KeyModifiers::NONE).await;
    let copy = last_copy(&harness);
    assert_eq!(copy.focus.as_ref().expect("focus").row, last_row);

    press_key(&mut harness, KeyCode::Up, KeyModifiers::SHIFT).await;
    let copy = last_copy(&harness);
    assert_eq!(copy.focus.as_ref().expect("focus").row, last_row - 1);
    assert_eq!(copy.anchor.as_ref().expect("anchor").row, last_row);
    assert!(copy.has_selection());
}

#[tokio::test(start_paused = true)]
async fn an_empty_keyboard_selection_keeps_the_mode_for_retry() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::NONE).await;

    let copy = last_copy(&harness);
    assert_eq!(
        copy.mode,
        CopyMode::Keyboard,
        "a failed copy keeps copy mode open"
    );
    assert!(harness.last_frame().contains("Selection is empty"));
}

#[tokio::test(start_paused = true)]
async fn ctrl_c_copy_in_keyboard_mode_leaves_no_dead_mode() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    press_key(&mut harness, KeyCode::Char('c'), KeyModifiers::CONTROL).await;

    let copy = last_copy(&harness);
    assert_eq!(copy.mode, CopyMode::Off);
    assert!(copy.anchor.is_none() && copy.focus.is_none());
    assert!(harness.last_frame().contains("Copied"));

    // Movement after the copy must not land in a keyboard mode with no focus.
    press_key(&mut harness, KeyCode::Down, KeyModifiers::NONE).await;
    let copy = last_copy(&harness);
    assert_eq!(copy.mode, CopyMode::Off);
    assert!(harness.is_running());
}

#[tokio::test(start_paused = true)]
async fn a_same_cell_drag_is_a_click_and_does_not_copy() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x, y));
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn a_down_outside_the_transcript_or_under_help_never_starts_a_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    // The top bar is above the transcript area.
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        geometry.area.x + 1,
        0,
    ));
    harness.push(mouse(
        MouseEventKind::Drag(MouseButton::Left),
        geometry.area.x + 6,
        geometry.area.y + 1,
    ));
    harness.push(mouse(
        MouseEventKind::Up(MouseButton::Left),
        geometry.area.x + 6,
        geometry.area.y + 1,
    ));
    // Help owns input; a drag across the transcript must be ignored too.
    harness.push_key(KeyCode::F(1), KeyModifiers::NONE);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn ctrl_c_copies_a_selection_and_does_not_arm_the_exit_window() {
    let mut harness = Harness::active_turn_with_text(80, 24, "hello world");
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    // No `Up`: the selection stays live for Ctrl+C.
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));
    assert!(harness.is_running());
    assert_eq!(harness.daemon.cancel_requests(), 0);
    assert!(!harness.last_frame().contains("cancelled"));
    // A copy is not an interrupt: no exit window was armed, so a later
    // Ctrl-C still cancels rather than exiting.
    assert!(!harness.last_frame().contains("press ctrl-c again to exit"));
    tokio::time::advance(Duration::from_secs(3)).await;
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    assert_eq!(harness.daemon.cancel_requests(), 0);

    // With the selection consumed by the copy, Ctrl+C is an interrupt again:
    // exactly one cancel, and the turn keeps the loop alive (AC-14).
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness.wait_for_cancels(1).await;
    assert_eq!(harness.daemon.cancel_requests(), 1);
    assert!(harness.is_running());

    // The loop still takes input after the copy.
    harness.push_key(KeyCode::Char('z'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "z");
}

#[tokio::test(start_paused = true)]
async fn holding_at_the_bottom_edge_scrolls_and_extends_the_selection() {
    // A long transcript is required for the window to have somewhere to
    // scroll.
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_quiet().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    assert!(
        geometry.first_visible_row > 0,
        "the transcript must overflow the window"
    );

    // The default view follows the newest row, so the bottom edge has nowhere
    // newer to go. Scroll up first: the bottom edge then has older content to
    // move away from, which is the direction autoscroll walks.
    harness.push(InputEvent::Scroll(40));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;
    let scrolled = rsia_tui::last_frame_geometry().expect("geometry");
    assert!(scrolled.first_visible_row < geometry.first_visible_row);

    let (x, y) = text_cell(&scrolled);
    let bottom = scrolled.area.y + scrolled.area.height - 1;
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(
        MouseEventKind::Drag(MouseButton::Left),
        x + 3,
        bottom,
    ));
    // Entering the edge nudges one row immediately.
    harness.run_until_quiet().await;
    let nudged = rsia_tui::last_frame_geometry().expect("geometry");
    assert!(
        nudged.first_visible_row > scrolled.first_visible_row,
        "entering the edge must nudge the window one row"
    );

    // The next nudge is one full interval away: half of it moves nothing,
    // even though the loop may wake for other deadlines.
    let before_interval = harness.draws();
    tokio::time::advance(Duration::from_millis(25)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        harness.draws(),
        before_interval,
        "no nudge may happen before the 50ms deadline"
    );

    // The rest of the interval moves exactly one row.
    tokio::time::advance(Duration::from_millis(25)).await;
    harness.run_until_draws(before_interval + 1).await;
    let ticked = rsia_tui::last_frame_geometry().expect("geometry");
    assert_eq!(
        ticked.first_visible_row,
        nudged.first_visible_row + 1,
        "one nudge moves exactly one row"
    );

    // Holding at the edge keeps nudging once per interval.
    for _ in 0..2 {
        let before = harness.draws();
        tokio::time::advance(Duration::from_millis(50)).await;
        harness.run_until_draws(before + 1).await;
    }
    let held = rsia_tui::last_frame_geometry().expect("geometry");
    assert!(
        held.first_visible_row > ticked.first_visible_row,
        "holding at the edge must keep scrolling"
    );
    // The focus sits at the bottom row of the moved window, so the selection
    // reaches rows that were outside the window the drag started in.
    assert!(
        held.first_visible_row + usize::from(held.area.height - 1)
            > scrolled.first_visible_row + usize::from(scrolled.area.height - 1)
    );

    // Releasing copies the extended selection; the drag now spans content
    // that was scrolled out from under the pointer.
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x + 3, bottom));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn dragging_back_to_the_press_cell_collapses_to_a_click() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x, y));
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn releasing_on_the_press_cell_repaints_the_collapsed_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 1, y));
    harness.run_until_quiet().await;
    assert!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .copy
            .has_selection(),
        "the drag painted a selection"
    );

    // The release lands back on the press cell, which collapses the
    // selection; that Up must repaint instead of leaving the highlight up.
    let before_up = harness.draws();
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x, y));
    harness.run_until_draws(before_up + 1).await;
    assert!(
        !harness
            .snapshot()
            .last()
            .expect("a frame")
            .copy
            .has_selection(),
        "a release on the press cell collapses the selection"
    );
    assert!(!harness.last_frame().contains("Copied"));
}

#[tokio::test(start_paused = true)]
async fn a_page_reload_clears_the_selection_before_ctrl_c() {
    let (factory, daemon) = fake_vanishing_page("hello world");
    let (events, rx) = mpsc::channel(16);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.prime_frame(80, 24);
    harness.run_until_draw().await;
    assert_eq!(harness.daemon.ui_page_requests(), 1);

    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .copy
            .has_selection()
    );

    // A replay reset asks for a fresh page; this daemon answers it with no
    // nodes. A page reload clears the selection (spec 60.13 §3.8, AC-9).
    let page = harness.page(0);
    let rewind = NotificationEnvelope::session(
        "event.appended",
        "1.0",
        EventId::new(),
        page.session_id,
        page.last_seq + 1,
        Timestamp::from_millis(0),
        serde_json::json!({ "kind": "rewind" }),
    );
    events.send(rewind).await.expect("send the rewind");
    harness
        .wait_until("the emptied page", |frames, daemon| {
            daemon.ui_page_requests() >= 2
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.nodes.is_empty())
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .last()
            .expect("a frame")
            .copy
            .has_selection(),
        "a page reload clears the selection"
    );

    // With no selection and no active turn, Ctrl-C exits instead of copying
    // or cancelling.
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    assert_eq!(harness.wait_exit().await, 0);
    assert_eq!(harness.daemon.cancel_requests(), 0);
}

#[tokio::test(start_paused = true)]
async fn a_page_reload_clears_a_keyboard_selection_and_closes_the_mode() {
    let (factory, daemon) = fake_vanishing_page("hello world");
    let (events, rx) = mpsc::channel(16);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.prime_frame(80, 24);
    harness.run_until_draw().await;

    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    assert!(last_copy(&harness).has_selection());

    // The reload empties the page, so the anchors no longer address a node.
    let page = harness.page(0);
    let rewind = NotificationEnvelope::session(
        "event.appended",
        "1.0",
        EventId::new(),
        page.session_id,
        page.last_seq + 1,
        Timestamp::from_millis(0),
        serde_json::json!({ "kind": "rewind" }),
    );
    events.send(rewind).await.expect("send the rewind");
    harness
        .wait_until("the emptied page", |frames, daemon| {
            daemon.ui_page_requests() >= 2
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.nodes.is_empty())
        })
        .await;

    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(
        frame.copy.mode,
        CopyMode::Off,
        "a reloaded keyboard selection must not leave a dead mode"
    );
    assert!(!frame.copy.has_selection());

    press_key(&mut harness, KeyCode::Down, KeyModifiers::NONE).await;
    assert_eq!(last_copy(&harness).mode, CopyMode::Off);
}

#[tokio::test(start_paused = true)]
async fn wheel_scrolling_keeps_a_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 5, y));
    harness.push(InputEvent::Scroll(3));
    harness.run_until_draw().await;
    assert!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .copy
            .has_selection(),
        "the wheel must not clear a selection"
    );
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness.run_until_draw().await;
    assert!(harness.last_frame().contains("Copied"));
    assert!(harness.is_running());
}

#[tokio::test(start_paused = true)]
async fn a_wheel_step_past_the_top_draws_nothing() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_quiet().await;

    harness.push(InputEvent::Scroll(10_000));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;
    assert_eq!(
        rsia_tui::last_frame_geometry()
            .expect("geometry")
            .first_visible_row,
        0,
        "the far scroll must land on the first row"
    );

    let draws = harness.draws();
    harness.push(InputEvent::Scroll(3));
    harness.advance_seconds(1).await;
    assert_eq!(
        draws,
        harness.draws(),
        "a wheel step at the top must not redraw"
    );
}

#[tokio::test(start_paused = true)]
async fn reversing_at_the_top_moves_the_window_at_once() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_quiet().await;

    harness.push(InputEvent::Scroll(10_000));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;

    harness.push(InputEvent::Scroll(-3));
    let target = harness.draws() + 1;
    harness.run_until_draws(target).await;
    assert_eq!(
        rsia_tui::last_frame_geometry()
            .expect("geometry")
            .first_visible_row,
        3,
        "reversing at the top must move immediately, not unwind a phantom offset"
    );
}

#[tokio::test(start_paused = true)]
async fn a_wheel_step_past_the_bottom_draws_nothing() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_quiet().await;

    harness.push(InputEvent::Scroll(-10_000));
    harness.advance_seconds(1).await;

    let draws = harness.draws();
    harness.push(InputEvent::Scroll(-3));
    harness.advance_seconds(1).await;
    assert_eq!(
        draws,
        harness.draws(),
        "a wheel step at the bottom must not redraw"
    );
}

#[tokio::test(start_paused = true)]
async fn scroll_bottom_at_the_bottom_draws_nothing() {
    let mut harness = Harness::tall_transcript(80, 24);
    harness.run_until_quiet().await;

    let draws = harness.draws();
    harness.push_key(KeyCode::Char('g'), KeyModifiers::ALT);
    harness.advance_seconds(1).await;
    assert_eq!(
        draws,
        harness.draws(),
        "Alt+G at the bottom must not redraw"
    );
}

#[tokio::test(start_paused = true)]
async fn resizing_clears_a_selection_so_ctrl_c_exits() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 5, y));
    harness.push(InputEvent::Resize(100, 30));
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    // With no selection and no active turn, Ctrl+C exits the loop.
    assert_eq!(harness.wait_exit().await, 0);
}

#[tokio::test(start_paused = true)]
async fn typing_a_character_clears_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(
        !last_copy(&harness).has_selection(),
        "editor input clears the selection"
    );
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "x",
        "the typed character still lands in the draft"
    );
}

#[tokio::test(start_paused = true)]
async fn pasting_clears_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    harness.push(InputEvent::Paste("pasted".to_string()));
    harness.run_until_quiet().await;
    assert!(!last_copy(&harness).has_selection());
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "pasted",
        "the paste still reaches the editor"
    );
}

#[tokio::test(start_paused = true)]
async fn esc_clears_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    // The ladder's `nothing` step still clears the highlight.
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(!last_copy(&harness).has_selection());
    assert!(harness.is_running(), "Esc must not quit the loop");
}

#[tokio::test(start_paused = true)]
async fn a_session_switch_leaves_no_selection() {
    let (factory, daemon) = fake_with_page_text("hello world");
    let daemon = daemon.with_created_session();
    let created = daemon.created_session_id().expect("created session id");
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.prime_frame(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    // The switch rebinds the view to a new page; no anchor may survive it.
    harness.type_text("/new").await;
    harness.enter().await;
    harness
        .wait_until("the switched session", |frames, daemon| {
            daemon.create_requests().len() == 1
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.session_id == created)
        })
        .await;
    assert!(
        !last_copy(&harness).has_selection(),
        "a session switch clears the selection"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_copy_mode_key_does_not_clear_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    press_key(&mut harness, KeyCode::Char('y'), KeyModifiers::ALT).await;
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    assert!(last_copy(&harness).has_selection());

    // Copy-mode navigation is not editor input: the highlight stays.
    press_key(&mut harness, KeyCode::Down, KeyModifiers::SHIFT).await;
    let copy = last_copy(&harness);
    assert_eq!(copy.mode, CopyMode::Keyboard);
    assert!(copy.has_selection(), "a copy-mode key must not clear it");
}

#[tokio::test(start_paused = true)]
async fn tab_completion_clears_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    // `/cop` has exactly one candidate, so Tab rewrites the token.
    harness.type_text("/cop").await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    press_key(&mut harness, KeyCode::Tab, KeyModifiers::NONE).await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(
        frame.draft, "/copy ",
        "the completion still rewrites the draft"
    );
    assert!(
        !frame.copy.has_selection(),
        "completion is editor input and clears the selection"
    );
}

#[tokio::test(start_paused = true)]
async fn history_recall_clears_the_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    // Esc over a non-empty draft records it in history.
    harness.type_text("hello").await;
    press_key(&mut harness, KeyCode::Esc, KeyModifiers::NONE).await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "");

    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    press_key(&mut harness, KeyCode::Up, KeyModifiers::NONE).await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "hello", "Up still recalls the prompt");
    assert!(
        !frame.copy.has_selection(),
        "history recall edits the draft and clears the selection"
    );
}

#[tokio::test(start_paused = true)]
async fn a_submitted_prompt_is_recalled_with_up_from_an_empty_draft() {
    let mut harness = Harness::first_page(80, 24);
    harness.type_text("first prompt").await;
    harness.enter().await;
    harness
        .wait_until("the cleared draft", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft.is_empty())
        })
        .await;

    press_key(&mut harness, KeyCode::Up, KeyModifiers::NONE).await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "first prompt"
    );
    press_key(&mut harness, KeyCode::Down, KeyModifiers::NONE).await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(
        frame.draft, "first prompt",
        "Down with content moves the cursor, it does not restore an empty draft"
    );
    assert_eq!(frame.draft_cursor, 12);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn non_editor_events_keep_a_selection() {
    let (factory, daemon) = fake_with_page_text("hello world");
    let (events, rx) = mpsc::channel(16);
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.prime_frame(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    // A pointer move never touches the selection.
    harness.push(mouse(MouseEventKind::Moved, x + 1, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    // A view key shares the non-editor keymap path: no clear.
    press_key(&mut harness, KeyCode::Char('o'), KeyModifiers::CONTROL).await;
    assert!(last_copy(&harness).has_selection());

    // A streaming delta changes the transcript (a new node, no removal), and
    // the selection relocates by `(node_id, row_in_node)` instead of clearing.
    let message_id = rsia_protocol::MessageId::new();
    let delta = NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        rsia_protocol::SessionId::new(),
        rsia_protocol::TurnId::new(),
        message_id,
        1,
        Timestamp::from_millis(0),
        serde_json::json!({ "offset": 0, "text": "more" }),
    );
    events.send(delta).await.expect("send the delta");
    harness
        .wait_until("the streamed node", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.nodes.len() == 2)
        })
        .await;
    assert!(
        last_copy(&harness).has_selection(),
        "a streaming revision must not clear the selection"
    );

    // The unified panel owns the keys while it is open, so opening Help turns
    // copy mode off by design (spec 60.18).
    press_key(&mut harness, KeyCode::F(1), KeyModifiers::NONE).await;
    assert!(!last_copy(&harness).has_selection());
}

#[tokio::test(start_paused = true)]
async fn a_down_outside_the_transcript_drops_an_existing_selection() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    // The top bar is outside the transcript area: a press there clears.
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        geometry.area.x + 1,
        0,
    ));
    harness.run_until_quiet().await;
    assert!(
        !last_copy(&harness).has_selection(),
        "a Down outside the transcript clears an existing selection"
    );
}

#[tokio::test(start_paused = true)]
async fn a_copy_note_is_shown_from_inside_a_reconnect() {
    let mut harness = Harness::flaky_with_text(80, 24);
    harness.push(key(KeyCode::Char('x'), KeyModifiers::NONE));
    harness.run_until_draw().await;

    // The first attach drops; keep input flowing until the loop observes the
    // reconnect, which the status piece renders on its own.
    let mut reconnecting = false;
    for _ in 0..50 {
        let before = harness.draws();
        harness.push(key(KeyCode::Char('a'), KeyModifiers::NONE));
        harness.run_until_draws(before + 1).await;
        if matches!(
            harness.connection(harness.draws() - 1),
            ResumeStatus::Reconnecting { .. }
        ) {
            reconnecting = true;
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(reconnecting, "the fake daemon never forced a reconnect");

    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;

    // No connection note shadows the copy note any more: the connection state
    // lives in the status piece, and the note segment carries the copy result.
    let frame = harness.last_frame();
    assert!(frame.contains("Copied"), "frame: {frame}");
    assert!(frame.contains("reconnecting"), "frame: {frame}");
}

#[test]
fn dragging_back_past_the_anchor_keeps_the_word_span() {
    let mut state = CopyState::default();
    let rows = vec![frame_row("a", "one two three", RowBreak::Hard)];
    let span = word_span(&rows, &point(0, 5)).expect("word");
    state.press(point(0, 5), 2);
    state.set_span(Some(span));
    state.drag(point(0, 0));
    assert_eq!(
        state.anchor_span.as_ref().map(|span| span.kind),
        Some(SpanKind::Word)
    );
    let start = state.anchor.clone().expect("start");
    let end = state.focus.clone().expect("end");
    assert_eq!(
        extract_text(&rows, &start, &end).as_deref(),
        Some("one two")
    );

    state.drag(point(0, 13));
    let start = state.anchor.clone().expect("start");
    let end = state.focus.clone().expect("end");
    assert_eq!(
        extract_text(&rows, &start, &end).as_deref(),
        Some("two three")
    );
}

#[test]
fn dragging_back_to_the_press_cell_shrinks_the_word_span() {
    let mut state = CopyState::default();
    let rows = vec![frame_row("a", "one two three", RowBreak::Hard)];
    let p = point(0, 5);
    state.press(p.clone(), 2);
    state.set_span(word_span(&rows, &p));
    state.drag(point(0, 13));
    assert!(state.has_selection());

    // Coming back to the press cell reduces the union to the span again, so
    // the highlight shrinks instead of keeping the wider range.
    assert!(state.drag(point(0, 5)));
    let start = state.anchor.clone().expect("start");
    let end = state.focus.clone().expect("end");
    assert_eq!(extract_text(&rows, &start, &end).as_deref(), Some("two"));
}

#[tokio::test(start_paused = true)]
async fn a_copy_note_expires_after_two_seconds() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    let geometry = rsia_tui::last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.push(mouse(MouseEventKind::Up(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));

    // A keystroke does not dismiss it; only the deadline does.
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("Copied"));

    tokio::time::advance(Duration::from_millis(2_100)).await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("Copied"));
}

#[test]
fn a_second_click_selects_a_word_and_a_third_selects_the_logical_line() {
    let rows = vec![
        frame_row("a", "one two", RowBreak::Hard),
        frame_row("a", "three", RowBreak::SoftSpace),
    ];
    let mut state = CopyState::default();
    let p = point(0, 5);
    state.press(p.clone(), 2);
    state.set_span(word_span(&rows, &p));
    assert_eq!(
        state.anchor_span.as_ref().map(|span| span.kind),
        Some(SpanKind::Word)
    );
    state.press(p.clone(), 3);
    state.set_span(line_span(&rows, &p));
    assert_eq!(
        state.anchor_span.as_ref().map(|span| span.kind),
        Some(SpanKind::Line)
    );
}

fn frame_row(id: &str, text: &str, row_break: RowBreak) -> FrameRow {
    FrameRow {
        node_id: UiNodeId(id.to_string()),
        line: Line::from(text.to_string()),
        soft_wrap: row_break != RowBreak::Hard,
        text: text.to_string(),
        row_break,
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

/// The surface inset every transcript row draws its content behind.
///
/// Mirrors the crate-private SURFACE_PAD in rsia_tui view: a row content
/// starts this many columns inside geometry.area.x.
const CONTENT_INSET: u16 = 2;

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
        return (geometry.area.x + CONTENT_INSET, y);
    }
    panic!("no text row in the frame");
}

/// The screen column of the last drawn cell of the content row at screen row
/// `y`.
///
/// `geometry.rows` is indexed from the top of the document, so the screen row
/// maps back through `first_visible_row`. The row's `text` is the content
/// without the surface inset, and the fixture rows carry no tabs or control
/// sequences, so its display width is the width the pointer reports.
fn row_last_cell(geometry: &FrameGeometry, y: u16) -> u16 {
    let offset = geometry.first_visible_row + usize::from(y - geometry.area.y);
    let row = geometry
        .rows
        .get(offset)
        .expect("the screen row maps onto a document row");
    let width = u16::try_from(row.text.width()).expect("the row fits a u16");
    geometry.area.x + CONTENT_INSET + width.saturating_sub(1)
}

#[tokio::test(start_paused = true)]
async fn ac4_an_active_turn_without_a_node_is_thinking_then_streams() {
    use rsia_protocol::{EventId, MessageId, TurnId};
    use rsia_tui::HeadlessDriver;
    use rsia_ui_model::UiPage;

    let page = UiPage {
        session_id: rsia_protocol::SessionId::new(),
        agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
        workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
        title: "thinking".to_string(),
        security_profile: None,
        last_seq: 0,
        nodes: Vec::new(),
        facts: rsia_ui_model::UiFacts {
            active_turn: Some(TurnId::new()),
            ..rsia_ui_model::UiFacts::default()
        },
        has_more: false,
        next_before_seq: None,
    };
    let mut driver = HeadlessDriver::new(page);
    driver.state.connection = ResumeStatus::Attached;
    driver.state.draft = "x".to_string();
    let thinking = driver.text(80, 24);
    assert!(thinking.contains("thinking…"), "{thinking}");

    let turn = TurnId::new();
    let message = MessageId::new();
    let delta = NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        driver.state.page.session_id,
        turn,
        message,
        1,
        Timestamp::from_millis(0),
        serde_json::json!({ "message_id": message.to_string(), "offset": 0, "text": "hi" }),
    );
    driver.apply(&delta);
    let streaming = driver.text(80, 24);
    assert!(streaming.contains("streaming…"), "{streaming}");
}

#[tokio::test(start_paused = true)]
async fn ac14_thinking_keeps_redrawing_at_the_animation_deadline() {
    let mut harness = Harness::active_turn(80, 24);
    // The composer row needs a node or a draft; the key gives it a draft.
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draw().await;
    assert!(harness.last_frame().contains("thinking…"));
    tokio::time::advance(Duration::from_millis(80)).await;
    let before = harness.draws();
    harness.run_until_draws(before + 1).await;
    assert!(harness.last_frame().contains("thinking…"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac14_approval_and_idle_do_not_animate() {
    let mut approval = Harness::approval(80, 24);
    approval.prime_frame(80, 24);
    approval.wait_for_top_bar_counts().await;
    approval.run_until_quiet().await;
    let before = approval.draws();
    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(
        approval.draws(),
        before,
        "waiting for a human must not animate"
    );
    approval.close_input();

    let mut idle = Harness::first_page(80, 24);
    idle.prime_frame(80, 24);
    idle.wait_for_top_bar_counts().await;
    idle.run_until_quiet().await;
    let before = idle.draws();
    tokio::time::advance(Duration::from_secs(1)).await;
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    assert_eq!(idle.draws(), before, "idle must not animate");
    idle.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_sending_state_shows_the_step_clock_from_submit() {
    let mut harness = Harness::new(
        support::fake_daemon::fake_slow_turn(Duration::from_secs(30)),
        100,
        24,
    );
    harness.run_until_quiet().await;
    harness.type_text("steady").await;
    harness.enter().await;

    tokio::time::advance(Duration::from_millis(2_100)).await;
    harness
        .wait_until("the sending clock", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("sending…") && frame.text.contains("2.1s"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_context_built_starts_the_step_clock_and_a_completion_settles_it() {
    use rsia_protocol::{EventId, MessageId, TurnId};
    use rsia_tui::stream::EventQueue;
    use tokio::sync::mpsc;

    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let (tx, rx) = mpsc::channel(64);
    let mut harness = Harness::with_queue(factory, daemon, 100, 24, EventQueue::from_receiver(rx));
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;

    let session = harness.daemon.session_id();
    let turn = TurnId::new();
    let mut seq = 1_u64;
    let session_event = |seq: u64, method: &str, payload: serde_json::Value| {
        NotificationEnvelope::session(
            method,
            "1.0",
            EventId::new(),
            session,
            seq,
            Timestamp::from_millis(0),
            payload,
        )
    };

    tx.send(session_event(
        seq,
        "turn.started",
        serde_json::json!({ "turn_id": turn.to_string() }),
    ))
    .await
    .unwrap();
    seq += 1;
    tx.send(session_event(
        seq,
        "event.appended",
        serde_json::json!({ "kind": "context.built" }),
    ))
    .await
    .unwrap();
    harness.run_until_quiet().await;

    tokio::time::advance(Duration::from_millis(3200)).await;
    harness
        .wait_until("the step clock", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("3.2s"))
        })
        .await;

    let message = MessageId::new();
    tx.send(NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        session,
        turn,
        message,
        1,
        Timestamp::from_millis(0),
        serde_json::json!({
            "message_id": message.to_string(),
            "offset": 0,
            "text": "a".repeat(300)
        }),
    ))
    .await
    .unwrap();
    harness
        .wait_until("the step estimate", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("↓ ~200 tokens"))
        })
        .await;

    seq += 1;
    tx.send(session_event(
        seq,
        "message.completed",
        serde_json::json!({
            "message_id": message.to_string(),
            "turn_id": turn.to_string(),
            "usage": { "budget": { "tokens_out": 500, "wall_time_ms": 1000 } }
        }),
    ))
    .await
    .unwrap();
    harness
        .wait_until("the settled step", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("↓ 500 tokens"))
        })
        .await;

    seq += 1;
    tx.send(session_event(
        seq,
        "turn.finished",
        serde_json::json!({ "turn_id": turn.to_string(), "reason": "completed" }),
    ))
    .await
    .unwrap();
    harness
        .wait_until("the finished turn", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.active_turn.is_none())
        })
        .await;
    assert!(
        !harness.last_frame().contains("↓ "),
        "{}",
        harness.last_frame()
    );
    assert!(
        harness.last_frame().contains("500 tok/s"),
        "{}",
        harness.last_frame()
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_duplicate_context_built_does_not_reset_the_step() {
    use rsia_protocol::{EventId, TurnId};
    use rsia_tui::stream::EventQueue;
    use tokio::sync::mpsc;

    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let (tx, rx) = mpsc::channel(64);
    let mut harness = Harness::with_queue(factory, daemon, 100, 24, EventQueue::from_receiver(rx));
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;

    let session = harness.daemon.session_id();
    let turn = TurnId::new();
    let event = |seq: u64, method: &str, payload: serde_json::Value| {
        NotificationEnvelope::session(
            method,
            "1.0",
            EventId::new(),
            session,
            seq,
            Timestamp::from_millis(0),
            payload,
        )
    };
    tx.send(event(
        1,
        "turn.started",
        serde_json::json!({ "turn_id": turn.to_string() }),
    ))
    .await
    .unwrap();
    tx.send(event(
        2,
        "event.appended",
        serde_json::json!({ "kind": "context.built" }),
    ))
    .await
    .unwrap();
    harness
        .wait_until("the active step", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("thinking…"))
        })
        .await;
    tokio::time::advance(Duration::from_secs(2)).await;
    // Same seq: the duplicate must not restart the clock.
    tx.send(event(
        2,
        "event.appended",
        serde_json::json!({ "kind": "context.built" }),
    ))
    .await
    .unwrap();
    tokio::time::advance(Duration::from_secs(1)).await;
    harness
        .wait_until("the advanced clock", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("3.0s"))
        })
        .await;
    assert!(
        harness.last_frame().contains("3.0s"),
        "{}",
        harness.last_frame()
    );
    harness.close_input();
}

// -- Completion overlay ----------------------------------------------------

async fn wait_for(harness: &mut Harness, needle: &'static str) {
    harness
        .wait_until(needle, |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains(needle))
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn the_overlay_opens_on_the_first_command_and_selects_the_first_row() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/");
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn up_and_down_stop_at_the_ends() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /new").await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /help").await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /help"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_accepts_the_highlight_without_submitting() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/he").await;
    wait_for(&mut harness, "› /help").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert_eq!(frame.draft, "/help ");
    assert!(harness.daemon.turn_requests().is_empty());
    assert!(!frame.text.contains("F1/Esc close"), "/help did not run");
    // `/help ` now offers its first-argument candidates; Esc dismisses that
    // overlay so Enter submits the
    // command instead of accepting the highlighted name.
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.enter().await;
    wait_for(&mut harness, "F1/Esc close").await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_appends_no_space_to_a_command_without_arguments() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/re").await;
    wait_for(&mut harness, "› /resume").await;
    harness.enter().await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/resume");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn tab_accepts_the_highlight_and_falls_back_when_the_overlay_is_closed() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/re").await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/resume");

    // The overlay is closed now; Esc clears the draft through the ladder.
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "");

    // Reopen it, close only the overlay, then let Tab fall back to 60.1.
    harness.type_text("/re").await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/resume");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn escape_closes_the_overlay_and_a_later_escape_clears_the_draft() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/re").await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/re");
    assert!(!harness.last_frame().contains("› /resume"));
    // The completion close arms the activation guard; an old terminal cannot
    // distinguish the next press from a held repeat until the window ends
    // (spec 60.15 §3.5).
    tokio::time::advance(Duration::from_millis(1_100)).await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn escape_after_closing_the_overlay_cancels_an_active_turn_once_the_window_ends() {
    let mut harness = Harness::active_turn_with_draft(80, 24, "/re");
    harness.run_until_quiet().await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("› /resume"));
    // The completion close arms the activation guard (spec 60.15 §3.5).
    tokio::time::advance(Duration::from_millis(1_100)).await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.wait_for_cancels(1).await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "/re");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_complete_single_match_does_not_open_the_overlay() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/help").await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("› /help"));
    harness.press(KeyCode::Left, KeyModifiers::NONE).await;
    harness.press(KeyCode::Left, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("› /help"));
    harness.enter().await;
    wait_for(&mut harness, "F1/Esc close").await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn cursor_movement_keeps_the_selection() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/co").await;
    wait_for(&mut harness, "› /config").await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /copy").await;
    harness.press(KeyCode::Left, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /copy"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn typing_resets_the_selection_and_the_window() {
    let mut harness = paging_harness();
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    wait_for(&mut harness, "1/16").await;
    harness.press(KeyCode::PageDown, KeyModifiers::NONE).await;
    // Sixteen matches in an eight-row window: the first page down moves a
    // whole window (row 8) and keeps the selection's window row.
    wait_for(&mut harness, "› /quit").await;
    assert_eq!(
        harness
            .snapshot()
            .last()
            .expect("a frame")
            .completion
            .window_start,
        8
    );
    harness.type_text("h").await;
    harness.run_until_quiet().await;
    let completion = harness
        .snapshot()
        .last()
        .expect("a frame")
        .completion
        .clone();
    assert_eq!(completion.selected, 0);
    assert_eq!(completion.window_start, 0);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn suppression_lasts_while_the_token_is_unchanged() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/re").await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.type_text("s").await;
    wait_for(&mut harness, "› /resume").await;
    harness.press(KeyCode::Backspace, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("› /resume"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_resize_keeps_the_selection() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /resume").await;
    harness.push(InputEvent::Resize(100, 30));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /resume"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn page_keys_move_a_whole_window() {
    let mut harness = paging_harness();
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    wait_for(&mut harness, "1/16").await;
    harness.press(KeyCode::PageDown, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /quit").await;
    assert!(harness.last_frame().contains("9/16"));
    harness.press(KeyCode::PageDown, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("9/16"));
    harness.press(KeyCode::PageUp, KeyModifiers::NONE).await;
    wait_for(&mut harness, "› /help").await;
    assert!(harness.last_frame().contains("1/16"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_multiline_draft_does_not_open_the_overlay() {
    let mut harness = Harness::first_page(80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/co").await;
    wait_for(&mut harness, "› /config").await;
    harness.press(KeyCode::Enter, KeyModifiers::SHIFT).await;
    harness.type_text("x").await;
    harness.run_until_quiet().await;
    assert!(!harness.last_frame().contains("› /config"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_click_on_the_overlay_dismisses_it_without_selecting() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    harness.type_text("/").await;
    harness.run_until_quiet().await;
    let geometry = last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.push(mouse(MouseEventKind::Drag(MouseButton::Left), x + 4, y));
    harness.run_until_quiet().await;
    assert!(last_copy(&harness).has_selection());

    let mut probe = support::view();
    probe.draft = "/".to_string();
    probe.draft_cursor = 1;
    let rect =
        rsia_tui::completion::overlay_rect(&probe, Rect::new(0, 0, 80, 24)).expect("an overlay");
    harness.push(mouse(
        MouseEventKind::Down(MouseButton::Left),
        rect.x + 3,
        rect.y + 1,
    ));
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert!(!frame.copy.has_selection());
    assert!(!frame.text.contains("› /help"));
    assert_eq!(frame.draft, "/");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_click_on_the_transcript_keeps_the_overlay() {
    let mut harness = Harness::first_page_with_clipboard(80, 24);
    harness.run_until_draw().await;
    harness.type_text("/").await;
    harness.run_until_quiet().await;
    let geometry = last_frame_geometry().expect("geometry");
    let (x, y) = text_cell(&geometry);
    harness.push(mouse(MouseEventKind::Down(MouseButton::Left), x, y));
    harness.run_until_quiet().await;
    assert!(harness.last_frame().contains("› /help"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_session_switch_resets_the_completion_suppression() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_created_session();
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.type_text("new").await;
    harness.enter().await;
    let created = harness
        .daemon
        .created_session_id()
        .expect("the created session id");
    harness
        .wait_until("the switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id == created)
        })
        .await;
    assert_eq!(harness.snapshot().last().expect("a frame").draft, "");
    harness.type_text("/").await;
    wait_for(&mut harness, "› /help").await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_key_does_not_clear_a_live_note() {
    let mut harness = Harness::active_turn_with_text(80, 24, "hello");
    harness.run_until_draw().await;
    harness.push_key(KeyCode::Char('c'), KeyModifiers::CONTROL);
    harness
        .wait_until("the cancel note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.status_note.as_deref() == Some("cancelled"))
        })
        .await;
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(
        harness
            .snapshot()
            .last()
            .and_then(|frame| frame.status_note.clone())
            .as_deref(),
        Some("cancelled"),
        "a key must not clear a live note"
    );
    harness.close_input();
}
