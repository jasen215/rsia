//! The slash-command completion overlay at the frame level (spec 61.5).

mod support;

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
    assert!(text.contains("1/15"));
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
    // long `/permissions` description and the `3/15` count share row 7.
    view.completion.window_start = 0;
    let text = frame_text(&view, 42, 24);
    assert!(text.contains('…'));
    assert!(text.lines().any(|line| line.ends_with("3/15")));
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
    assert!(frame_text(&view, 80, 24).contains("4/15"));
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
fn skill_rows_are_names_only() {
    let text = frame_text(&open_skills("/skill ", &["consolidate", "deploy"]), 80, 24);
    assert!(text.contains("› consolidate"));
    assert!(text.contains("  deploy"));
    assert!(!text.contains("/deploy"));
    assert!(!text.contains("/consolidate"));
}

#[test]
fn an_empty_skill_list_renders_the_empty_state_row() {
    let text = frame_text(&open_skills("/skill ", &[]), 80, 24);
    assert!(text.contains("no available skills"));
}

#[test]
fn an_unavailable_skill_list_draws_nothing() {
    let mut view = open_skills("/skill ", &["deploy"]);
    view.skills_available = false;
    assert!(!frame_text(&view, 80, 24).contains("› deploy"));
}
