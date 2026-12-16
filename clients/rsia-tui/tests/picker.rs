#![allow(dead_code, unused_imports)]
use ratatui::style::{Color, Modifier, Style};
use rsia_protocol::{AgentId, Cursor, SessionId, SessionSummary, Timestamp, WorkspaceId};
use rsia_tui::SessionPickerState;
use rsia_tui::view::focus_row;
use rsia_tui::view::picker::{picker_lines, relative_age};

fn summary(id: &str, created_at: i64, turns: u32, workspace: WorkspaceId) -> SessionSummary {
    SessionSummary {
        session_id: SessionId::parse(id).unwrap(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: workspace.to_string(),
        created_at: Timestamp::from_millis(created_at),
        last_seq: 3,
        turn_count: turns,
        archived: false,
        origin: None,
        security_profile: None,
    }
}

#[test]
fn relative_ages_use_the_largest_unit() {
    assert_eq!(relative_age(10_000, 5_000), "5s");
    assert_eq!(relative_age(120_000, 0), "2m");
    assert_eq!(relative_age(7_200_000, 0), "2h");
    assert_eq!(relative_age(172_800_000, 0), "2d");
    assert_eq!(relative_age(0, 5_000), "0s");
}

#[test]
fn the_list_shows_short_ids_ages_turns_workspace_and_current() {
    let current = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace.clone()),
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1C", 0, 5, workspace),
            ],
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        120_000,
    );
    let lines: Vec<String> = picker_lines(&state, current, 80)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(lines[0].starts_with("› 01JCE7Y8  2m  2 turns  ") && lines[0].ends_with("[current]"));
    assert!(lines[1].starts_with("  01JCE7Y8  2m  5 turns  "));
    assert_eq!(lines.last().unwrap(), "  load more");
}

#[test]
fn the_list_has_no_header_row() {
    let current = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace.clone()),
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1C", 0, 5, workspace),
            ],
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        120_000,
    );
    let lines: Vec<String> = picker_lines(&state, current, 80)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert!(lines[0].starts_with("› 01JCE7Y8"));
    assert!(!lines.iter().any(|line| line == "sessions"));
    assert_eq!(lines.last().unwrap(), "  load more");
}

#[test]
fn the_window_slides_one_row_when_the_selection_leaves_it() {
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let items = (0..20)
        .map(|index| {
            summary(
                &format!("01JCE7Y8Z6QK4M2N8V3T5B9X{index:02}"),
                0,
                1,
                workspace.clone(),
            )
        })
        .collect();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items,
            next_cursor: None,
            has_more: false,
        },
        0,
    );
    assert_eq!(state.window_start, 0);
    state.selected = 4;
    state.sync_window(5);
    assert_eq!(state.window_start, 0);
    state.selected = 5;
    state.sync_window(5);
    assert_eq!(state.window_start, 1);
    state.selected = 6;
    state.sync_window(5);
    assert_eq!(state.window_start, 2);
    state.selected = 1;
    state.sync_window(5);
    assert_eq!(state.window_start, 1);
}

#[test]
fn the_last_row_reports_that_a_next_page_is_needed() {
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace)],
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        0,
    );
    assert!(state.next());
    assert_eq!(state.selected, 0);
    state.has_more = false;
    assert!(!state.next());
}

#[test]
fn a_failed_page_keeps_loaded_items_and_shows_the_failure() {
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace)],
            next_cursor: Some(Cursor::new("next")),
            has_more: true,
        },
        0,
    );
    state.loading_more = true;
    state.load_more_failed = true;
    let lines: Vec<String> = picker_lines(&state, state.items[0].session_id, 80)
        .iter()
        .map(ToString::to_string)
        .collect();
    assert_eq!(lines.len(), 2);
    assert_eq!(lines[1], "  load more failed");
    assert_eq!(state.items.len(), 1);
}

#[test]
fn a_focused_row_gets_the_marker_and_bold_without_inversion() {
    let line = focus_row("x", true, Style::default());
    assert_eq!(line.to_string(), "› x");
    assert!(line.style.add_modifier.contains(Modifier::BOLD));
    assert!(!line.style.add_modifier.contains(Modifier::REVERSED));
}

#[test]
fn an_unfocused_row_keeps_the_caller_style() {
    let line = focus_row("x", false, Style::default().fg(Color::Red));
    assert_eq!(line.to_string(), "  x");
    assert_eq!(line.style.fg, Some(Color::Red));
    assert!(!line.style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn a_focused_row_takes_the_shared_selection_style() {
    let line = focus_row("x", true, Style::default().fg(Color::Red));
    assert_eq!(line.style.fg, Some(Color::Cyan));
    assert!(line.style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn picker_rows_use_the_shared_focus_marker() {
    let current = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace.clone()),
                summary("01JCE7Y8Z6QK4M2N8V3T5B9X1C", 0, 5, workspace),
            ],
            next_cursor: None,
            has_more: false,
        },
        120_000,
    );
    let lines = picker_lines(&state, current, 80);
    assert!(lines[0].to_string().starts_with("› 01JCE7Y8"));
    assert!(lines[0].style.add_modifier.contains(Modifier::BOLD));
    assert!(!lines[0].style.add_modifier.contains(Modifier::REVERSED));
    assert!(lines[1].to_string().starts_with("  01JCE7Y8"));
    assert!(!lines[1].style.add_modifier.contains(Modifier::BOLD));
}

#[test]
fn picker_rows_never_exceed_the_width_and_need_two_columns() {
    let current = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap();
    let workspace = WorkspaceId::parse("workspace-a").unwrap();
    let mut state = SessionPickerState::default();
    state.open_page(
        rsia_protocol::Page {
            items: vec![summary("01JCE7Y8Z6QK4M2N8V3T5B9X1B", 0, 2, workspace)],
            next_cursor: None,
            has_more: false,
        },
        0,
    );
    for line in picker_lines(&state, current, 20) {
        assert!(line.width() <= 20, "{line:?}");
    }
    assert!(
        picker_lines(&state, current, 1).is_empty(),
        "one column has no item rows"
    );
}
