#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_tui::command::{CommandError, config_panel_lines, status_panel_lines};
use rsia_tui::view::panel::{PanelContent, PanelKind};

#[test]
fn status_panel_lines_keep_every_field() {
    let mut view = support::view();
    view.page.facts.model = Some(rsia_ui_model::UiModel {
        provider: "p".into(),
        id: "m".into(),
        effort: Some("high".into()),
    });
    view.page.facts.usage = Some(rsia_ui_model::UsageView {
        context_tokens: Some(100),
        context_window: Some(1_000),
        output_tokens: Some(5),
        cached_tokens: None,
        cost_micros: Some(1_234_567),
        cache: None,
        step_output_tokens: None,
        step_wall_time_ms: None,
    });
    let lines = status_panel_lines(&view);
    assert_eq!(
        lines[0],
        format!("{:<10} {}", "agent", view.session.agent_id)
    );
    assert_eq!(
        lines[2],
        format!("{:<10} {}  seq 0", "session", view.session.session_id)
    );
    assert_eq!(lines[3], format!("{:<10} p/m  effort high", "model"));
    assert_eq!(lines[4], format!("{:<10} 100/1000 (10%)", "context"));
    assert_eq!(lines[5], format!("{:<10} -", "cache"));
    assert_eq!(lines[6], format!("{:<10} $1.23", "cost"));
    assert_eq!(lines[7], format!("{:<10} idle", "turn"));
    assert_eq!(lines[8], format!("{:<10} attached", "connection"));
    assert_eq!(lines[9], format!("{:<10} -/-  current none", "todo"));
}

#[test]
fn missing_fields_print_a_dash_and_percent_rounds() {
    let mut view = support::view();
    view.page.facts.usage = Some(rsia_ui_model::UsageView {
        context_tokens: Some(1),
        context_window: Some(3),
        output_tokens: None,
        cached_tokens: None,
        cost_micros: None,
        cache: None,
        step_output_tokens: None,
        step_wall_time_ms: None,
    });
    let lines = status_panel_lines(&view);
    assert_eq!(lines[3], format!("{:<10} -  effort default", "model"));
    assert_eq!(lines[4], format!("{:<10} 1/3 (33%)", "context"));
    assert_eq!(lines[6], format!("{:<10} -", "cost"));

    view.page.facts.usage = Some(rsia_ui_model::UsageView {
        context_tokens: None,
        context_window: Some(0),
        output_tokens: None,
        cached_tokens: None,
        cost_micros: None,
        cache: None,
        step_output_tokens: None,
        step_wall_time_ms: None,
    });
    let lines = status_panel_lines(&view);
    assert_eq!(lines[4], format!("{:<10} -/- (-)", "context"));
}

#[test]
fn todo_counts_exclude_cancelled_items() {
    let mut view = support::view();
    view.page.facts.todo = Some(rsia_ui_model::TodoView {
        version: 1,
        items: vec![
            rsia_ui_model::TodoItemView {
                content: "done".into(),
                status: rsia_ui_model::TodoStatus::Completed,
            },
            rsia_ui_model::TodoItemView {
                content: "now".into(),
                status: rsia_ui_model::TodoStatus::InProgress,
            },
            rsia_ui_model::TodoItemView {
                content: "gone".into(),
                status: rsia_ui_model::TodoStatus::Cancelled,
            },
        ],
        fingerprint: "f".into(),
    });
    let lines = status_panel_lines(&view);
    assert_eq!(lines[9], format!("{:<10} 1/2  current now", "todo"));
}

fn cached_usage(
    session: Option<rsia_ui_model::CacheCountsView>,
    turn: Option<rsia_ui_model::CacheCountsView>,
) -> rsia_ui_model::UsageView {
    rsia_ui_model::UsageView {
        cache: Some(rsia_ui_model::CacheUsageView { session, turn }),
        ..rsia_ui_model::UsageView::default()
    }
}

#[test]
fn the_status_panel_shows_session_then_last() {
    let mut view = support::view();
    view.page.facts.usage = Some(cached_usage(
        rsia_ui_model::CacheCountsView::new(Some(2_400), Some(300), 2_600),
        rsia_ui_model::CacheCountsView::new(Some(1_200), None, 1_250),
    ));
    let lines = status_panel_lines(&view);
    assert_eq!(
        lines[5],
        format!(
            "{:<10} session 92% (2.4K/2.6K, w 300) · last 96% (1.2K/1.3K)",
            "cache"
        )
    );
}

#[test]
fn only_one_scope_is_shown_without_a_placeholder() {
    let mut view = support::view();
    view.page.facts.usage = Some(cached_usage(
        rsia_ui_model::CacheCountsView::new(Some(500), None, 1_000),
        None,
    ));
    let lines = status_panel_lines(&view);
    assert_eq!(lines[5], format!("{:<10} session 50% (500/1K)", "cache"));
}

#[test]
fn a_turn_scope_alone_renders_only_last() {
    let mut view = support::view();
    view.page.facts.usage = Some(cached_usage(
        None,
        rsia_ui_model::CacheCountsView::new(Some(1_200), None, 1_250),
    ));
    let lines = status_panel_lines(&view);
    assert_eq!(lines[5], format!("{:<10} last 96% (1.2K/1.3K)", "cache"));
}

#[test]
fn a_zero_write_and_an_unknown_scope_are_omitted() {
    let mut view = support::view();
    view.page.facts.usage = Some(cached_usage(
        rsia_ui_model::CacheCountsView::new(Some(500), Some(0), 1_000),
        None,
    ));
    let lines = status_panel_lines(&view);
    assert_eq!(lines[5], format!("{:<10} session 50% (500/1K)", "cache"));

    view.page.facts.usage = Some(rsia_ui_model::UsageView {
        cache: Some(rsia_ui_model::CacheUsageView {
            session: None,
            turn: None,
        }),
        ..rsia_ui_model::UsageView::default()
    });
    let lines = status_panel_lines(&view);
    assert_eq!(lines[5], format!("{:<10} -", "cache"));
}

#[test]
fn config_panel_lines_drop_the_card_header() {
    let lines = config_panel_lines(&rsia_protocol::ConfigStatusView {
        saved: "a".into(),
        applied: "a".into(),
        generation: "1".into(),
        restart_required: false,
        cold_paths: Vec::new(),
        overridden_paths: Vec::new(),
        error: None,
    });
    assert_eq!(lines[0], "  generation  1");
    assert!(!lines.iter().any(|line| line == "config"));
    assert_eq!(lines.last().unwrap(), "read-only; use rsia config apply");
}

#[test]
fn a_second_open_replaces_the_current_panel() {
    let mut view = support::view();
    view.show_help();
    view.open_panel(PanelContent::info(
        PanelKind::Status,
        "status",
        vec!["late".into()],
    ));
    assert_eq!(view.panel.kind, PanelKind::Status);
    assert!(view.notes.is_empty());
}

#[test]
fn command_errors_become_one_line_notes() {
    assert_eq!(
        CommandError::UnknownCommand("x".into()).note(),
        "unknown command: /x (type /help)"
    );
    assert_eq!(
        CommandError::BadArguments("/help [command]".into()).note(),
        "usage: /help [command]"
    );
    assert_eq!(
        CommandError::Unavailable("stop first".into()).note(),
        "stop first"
    );
}
