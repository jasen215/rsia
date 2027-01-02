#![allow(dead_code, unused_imports)]
use ratatui::style::{Modifier, Style};
use rsia_tui::view::focus_row;
use rsia_tui::view::panel::{
    PanelMode, ensure_visible, hint, max_panel_height, position_indicator, title_rule,
};

#[test]
fn focus_rows_use_the_single_arrow_marker() {
    let focused = focus_row("x", true, Style::default());
    assert_eq!(focused.to_string(), "› x");
    assert!(focused.style.add_modifier.contains(Modifier::BOLD));
    assert!(!focused.style.add_modifier.contains(Modifier::REVERSED));
    assert_eq!(focus_row("x", false, Style::default()).to_string(), "  x");
}

#[test]
fn the_title_rule_fills_the_width() {
    assert_eq!(
        title_rule("sessions", 20).to_string(),
        "--- sessions -------"
    );
    assert_eq!(title_rule("help", 4).to_string(), "--- ");
    assert_eq!(title_rule("help", 3).to_string(), "---");
    assert_eq!(title_rule("help", 0).to_string(), "");
}

#[test]
fn the_panel_never_exceeds_sixty_percent() {
    assert_eq!(max_panel_height(24), 14);
    assert_eq!(max_panel_height(10), 6);
    assert_eq!(max_panel_height(0), 0);
}

#[test]
fn the_window_keeps_the_anchor_visible() {
    assert_eq!(ensure_visible(0, 5, 10, 3), 3);
    assert_eq!(ensure_visible(3, 2, 10, 3), 2);
    assert_eq!(ensure_visible(4, 9, 10, 3), 7);
    assert_eq!(ensure_visible(0, 0, 0, 3), 0);
}

#[test]
fn the_position_indicator_is_one_based() {
    assert_eq!(position_indicator(0, 5), "1/5");
    assert_eq!(position_indicator(4, 5), "5/5");
}

#[test]
fn the_title_rule_never_splits_a_wide_character() {
    for width in 1..=12 {
        let line = title_rule("帮助帮助", width);
        assert!(line.width() <= usize::from(width), "{width}: {line}");
    }
    assert_eq!(title_rule("帮助", 10).to_string(), "--- 帮助 -");
}

#[test]
fn hints_name_the_shared_picker_actions() {
    assert_eq!(
        hint(rsia_keymap::DEFAULT_BINDINGS, PanelMode::Info),
        "up/down scroll · Esc close"
    );
    assert_eq!(
        hint(rsia_keymap::DEFAULT_BINDINGS, PanelMode::Picker),
        "up/down move · Enter select · Esc close"
    );
}

use crate::support;

use rsia_tui::view::panel::{self, PanelContent, PanelKind, PanelState};
use rsia_ui_model::{TodoItemView, TodoStatus, TodoView};

#[test]
fn a_status_panel_draws_a_rule_content_and_hint() {
    let mut view = support::view();
    assert!(view.open_panel(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["agent a".into(), "turn idle".into()],
    )));
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("--- status "), "{text}");
    assert!(text.contains("agent a"), "{text}");
    assert!(text.contains("up/down scroll · Esc close"), "{text}");
}

#[test]
fn a_long_panel_caps_at_sixty_percent_and_is_opaque() {
    let mut view = support::view();
    view.page
        .nodes
        .push(support::notice_node("SECRET-TRANSCRIPT"));
    let lines: Vec<String> = (0..40).map(|index| format!("row {index}")).collect();
    view.open_panel(PanelContent::info(PanelKind::Help, "help", lines));
    let frame = support::frame_text(&view, 80, 24);
    let rows: Vec<&str> = frame.lines().collect();
    let title = rows
        .iter()
        .position(|row| row.starts_with("--- help "))
        .unwrap();
    let hint = rows
        .iter()
        .position(|row| row.contains("up/down scroll · Esc close"))
        .unwrap();
    assert_eq!(hint - title + 1, 14, "80x24 must cap at 14 rows");
    assert!(
        rows[title..=hint]
            .iter()
            .all(|row| !row.contains("SECRET-TRANSCRIPT")),
        "no panel row shows transcript text: {}",
        rows[title..=hint].join("\n")
    );
    assert!(rows[title + 1].contains("row 0"));
}

#[test]
fn an_empty_static_panel_is_title_and_hint_only() {
    let mut view = support::view();
    view.open_panel(PanelContent::info(PanelKind::Status, "status", Vec::new()));
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("--- status "), "{text}");
    let rows: Vec<&str> = text.lines().collect();
    let title = rows
        .iter()
        .position(|row| row.starts_with("--- status "))
        .unwrap();
    assert!(
        rows[title + 1].contains("up/down scroll · Esc close"),
        "{text}"
    );
}

#[test]
fn a_todo_panel_derives_its_title_and_every_item() {
    let mut view = support::view();
    view.page.facts.todo = Some(TodoView {
        version: 3,
        items: (0..12)
            .map(|index| TodoItemView {
                content: format!("item {index}"),
                status: if index == 10 {
                    TodoStatus::InProgress
                } else {
                    TodoStatus::Pending
                },
            })
            .collect(),
        fingerprint: "fixture".into(),
    });
    view.open_panel(PanelContent::info(PanelKind::Todos, "todos", Vec::new()));
    let text = support::frame_text(&view, 80, 24);
    assert!(text.contains("--- todos · v3 · 0/12 "), "{text}");
    for index in 0..12 {
        assert!(text.contains(&format!("item {index}")), "{text}");
    }
}

#[test]
fn a_panel_does_not_open_below_three_content_rows() {
    let mut view = support::view();
    panel::record_content_height(2);
    assert!(!view.open_panel(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["x".into()]
    )));
    assert!(!view.panel.open);
    panel::record_content_height(u16::MAX);
}

#[test]
fn reopening_the_same_panel_keeps_the_scroll_and_a_new_kind_resets_it() {
    let mut state = PanelState::default();
    state.open(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["x".into()],
    ));
    state.scroll_by(5, 40, 10);
    state.open(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["x".into()],
    ));
    assert_eq!(state.scroll, 5);
    state.open(PanelContent::info(
        PanelKind::Config,
        "config",
        vec!["x".into()],
    ));
    assert_eq!(state.scroll, 0);
}

#[test]
fn info_scroll_stops_at_both_ends() {
    let mut state = PanelState::default();
    state.open(PanelContent::info(PanelKind::Status, "status", vec![]));
    state.scroll_by(1, 20, 5);
    assert_eq!(state.scroll, 1);
    for _ in 0..30 {
        state.scroll_by(1, 20, 5);
    }
    assert_eq!(state.scroll, 15);
    state.scroll_by(-1, 20, 5);
    assert_eq!(state.scroll, 14);
    state.scroll_by(-100, 20, 5);
    assert_eq!(state.scroll, 0);
}
