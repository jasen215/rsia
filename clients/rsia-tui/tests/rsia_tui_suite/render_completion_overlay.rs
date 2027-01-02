#![allow(dead_code, unused_imports)]
//! The slash-command completion overlay at the frame level (spec 61.5).

use crate::support;

use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier};
use rsia_tui::completion::{last_completion_rect, overlay_rect};
use rsia_tui::{CopyMode, TuiView, plan, render_buffer};
use support::{frame_text, view};

fn open(draft: &str) -> TuiView {
    let mut view = view();
    view.draft = draft.to_string();
    view.draft_cursor = draft.chars().count();
    view
}

fn open_skills(draft: &str, names: &[&str]) -> TuiView {
    let mut view = open(draft);
    view.skills = names.iter().map(|name| (*name).to_string()).collect();
    view.skills_available = true;
    view
}

fn first_overlay_row(text: &str) -> usize {
    text.lines()
        .position(|line| line.starts_with('›'))
        .expect("a selected completion row")
}

#[test]
fn a_bare_slash_draws_eight_rows_with_the_first_selected() {
    let text = frame_text(&open("/"), 80, 24);
    assert!(text.contains("› /help"));
    assert!(text.contains("  /new"));
    assert!(text.contains("  /permissions"));
    assert!(
        !text.contains("/copy"),
        "matches past the window are absent"
    );
    assert!(text.contains("1/14"));
    assert!(
        !text.contains("show help for keys and commands |"),
        "the inline hint is gone"
    );
}

#[test]
fn the_overlay_does_not_change_the_layout() {
    assert_eq!(
        plan(Rect::new(0, 0, 80, 24), &open("/")),
        plan(Rect::new(0, 0, 80, 24), &open("x"))
    );
}

#[test]
fn the_overlay_sits_directly_above_the_composer_line() {
    let view = open("/");
    let area = Rect::new(0, 0, 80, 24);
    let layout = plan(area, &view);
    let rect = overlay_rect(&view, area).expect("an overlay");
    assert_eq!(
        rect.y + rect.height,
        layout.composer_status.expect("the status row").y
    );
    assert_eq!((rect.x, rect.width, rect.height), (0, 80, 8));
}

#[test]
fn the_selected_row_uses_the_marker_and_the_highlight_style() {
    let view = open("/");
    let area = Rect::new(0, 0, 80, 24);
    let rect = overlay_rect(&view, area).expect("an overlay");
    let buffer = render_buffer(&view, 80, 24);
    let marker = &buffer[(0, rect.y)];
    assert_eq!(marker.symbol(), "›");
    assert_eq!(marker.style().fg, Some(Color::Cyan));
    assert!(marker.style().add_modifier.contains(Modifier::BOLD));
    assert_eq!(buffer[(0, rect.y + 1)].symbol(), " ");
    assert_eq!(
        first_overlay_row(&frame_text(&view, 80, 24)),
        usize::from(rect.y)
    );
    assert_eq!(last_completion_rect(), Some(rect));
}

#[test]
fn a_long_description_truncates_before_the_count() {
    let mut view = open("/");
    view.completion.selected = 2;
    // The count rides the last visible row, so with the default window the
    // long `/permissions` description and the `3/14` count share row 7.
    view.completion.window_start = 0;
    let text = frame_text(&view, 42, 24);
    assert!(text.contains('…'));
    assert!(text.lines().any(|line| line.ends_with("3/14")));
}

#[test]
fn below_forty_columns_the_description_is_dropped() {
    let mut view = open("/");
    view.completion.selected = 2;
    let text = frame_text(&view, 30, 24);
    assert!(!text.contains("choose a session"));
    assert!(text.contains("› /resume"));
}

#[test]
fn modal_layers_hide_the_overlay() {
    let hidden = |view: &TuiView| !frame_text(view, 80, 24).contains("› /help");
    let mut approval = open("/");
    approval.page.facts.pending_interaction = support::view_with_interaction()
        .page
        .facts
        .pending_interaction;
    assert!(hidden(&approval));
    let mut picker = open("/");
    picker.picker.open = true;
    assert!(hidden(&picker));
    let mut help = open("/");
    assert!(help.show_help());
    assert!(hidden(&help));
    let mut copy = open("/");
    copy.copy.mode = CopyMode::Keyboard;
    assert!(hidden(&copy));
    let mut replay = open("/");
    replay.replay_active = true;
    assert!(hidden(&replay));
}

#[test]
fn a_too_small_terminal_hides_the_overlay_and_restores_it() {
    let mut view = open("/");
    view.completion.selected = 1;
    assert!(!frame_text(&view, 30, 5).contains("› /new"));
    assert!(frame_text(&view, 80, 24).contains("› /new"));
}

#[test]
fn the_count_tracks_the_selection_and_the_window() {
    let mut view = open("/");
    view.completion.selected = 3;
    assert!(frame_text(&view, 80, 24).contains("4/14"));
    view.completion.window_start = 1;
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("› /todos"));
    let rect = overlay_rect(&view, Rect::new(0, 0, 80, 24)).expect("an overlay");
    let first = text.lines().nth(usize::from(rect.y)).expect("a row");
    assert!(
        first.starts_with("  /new"),
        "the window starts at the second match"
    );
}

#[test]
fn a_status_only_frame_keeps_the_overlay_rect() {
    let view = open("/");
    let _ = render_buffer(&view, 80, 24);
    let rect = last_completion_rect().expect("an overlay");
    let mut buffer = render_buffer(&view, 80, 24);
    rsia_tui::render_status_only(&view, &mut buffer, 80, 24);
    assert_eq!(
        last_completion_rect(),
        Some(rect),
        "the status-only frame leaves the overlay cells on screen"
    );
}

#[test]
fn skill_rows_follow_the_static_commands_and_carry_a_description() {
    let text = frame_text(&open_skills("/d", &["deploy"]), 80, 24);
    assert!(text.contains("› /deploy"));
    assert!(text.contains("use skill"));
}

#[test]
fn an_uppercase_prefix_still_shows_the_skill_row() {
    let text = frame_text(&open_skills("/DE", &["deploy"]), 80, 24);
    assert!(text.contains("› /deploy"));
}

#[test]
fn an_exact_static_command_with_a_longer_skill_is_closed() {
    let view = open_skills("/help", &["helper"]);
    assert_eq!(overlay_rect(&view, Rect::new(0, 0, 80, 24)), None);
}

#[test]
fn the_total_count_includes_skills() {
    let text = frame_text(&open_skills("/", &["deploy"]), 80, 24);
    assert!(text.contains("1/15"));
}

#[test]
fn both_families_are_reachable_in_the_same_list() {
    let mut view = open_skills("/", &["consolidate", "deploy"]);
    view.completion.selected = 15;
    view.completion.window_start = 9;
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("/consolidate"));
    assert!(text.contains("› /deploy"));
}

#[test]
fn an_unavailable_skill_list_adds_no_rows() {
    let mut view = open_skills("/d", &["deploy"]);
    view.skills_available = false;
    assert!(!frame_text(&view, 80, 24).contains("/deploy"));
}

#[tokio::test(start_paused = true)]
async fn accepting_a_skill_row_writes_the_slash_name_without_submitting() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;

    harness.type_text("/fo").await;
    harness
        .wait_until("the skill row", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("› /foo"))
        })
        .await;
    harness.enter().await;
    harness
        .wait_until("the accepted draft", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "/foo ")
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}
