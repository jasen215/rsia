#![allow(dead_code, unused_imports)]
//! Acceptance for spec 62: the strip, the panel, Reset, and layout edges.

use crate::support;

use ratatui::layout::Rect;
use rsia_protocol::{EventId, NotificationEnvelope, Timestamp};
use rsia_tui::layout::plan;
use rsia_tui::stream::EventQueue;
use rsia_tui::view::todo::panel_rows;
use rsia_tui::{DetailLevel, ToolStatus, render_buffer, render_strip, tool_lines};
use rsia_ui_model::{TodoItemView, TodoStatus, TodoView, UiDelta, apply};
use serde_json::json;
use support::fake_daemon::fake_with_page;
use support::harness::Harness;
use support::{frame_text, view, view_with_todo};

fn todo(version: u64, items: &[(&str, TodoStatus)]) -> TodoView {
    TodoView {
        version,
        items: items
            .iter()
            .map(|(content, status)| TodoItemView {
                content: (*content).to_string(),
                status: *status,
            })
            .collect(),
        fingerprint: format!("fixture-{version}"),
    }
}

#[tokio::test(start_paused = true)]
async fn ac1_a_complete_todo_event_updates_the_next_frame_without_a_page_query() {
    let (factory, daemon) = fake_with_page(0);
    let (tx, rx) = tokio::sync::mpsc::channel(8);
    // A headless loop draws when the queue has something new; one warning at
    // seq 1 gives the startup its first frame without touching the page.
    tx.try_send(NotificationEnvelope::session(
        "session.warning",
        "1.0",
        EventId::new(),
        rsia_protocol::SessionId::new(),
        1,
        Timestamp::from_millis(0),
        json!({"message": "ready"}),
    ))
    .expect("queue capacity");
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness
        .wait_until("the first frame", |frames, _| !frames.is_empty())
        .await;

    let page = harness.last_page().expect("the first page");
    let before = harness.daemon.ui_page_requests();
    let event = NotificationEnvelope::session(
        "todo.updated",
        "1.0",
        EventId::new(),
        page.session_id,
        page.last_seq + 1,
        Timestamp::from_millis(0),
        json!({
            "version": 4,
            "fingerprint": "f",
            "item_count": 2,
            "todos": [
                {"content": "write", "status": "in_progress"},
                {"content": "review", "status": "pending"}
            ]
        }),
    );
    tx.send(event).await.expect("the injected queue is open");

    harness
        .wait_until("the activity strip", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("[todo] 0/2"))
        })
        .await;
    assert_eq!(
        harness.daemon.ui_page_requests(),
        before,
        "a complete todo.updated must not request the page"
    );
    harness.close_input();
}

#[test]
fn ac3_reset_replaces_the_whole_list_even_when_the_version_drops() {
    let mut view = view();
    view.page.facts.todo = Some(todo(7, &[("old", TodoStatus::Pending)]));
    let mut replacement = view.page.clone();
    replacement.facts.todo = Some(todo(2, &[("new", TodoStatus::InProgress)]));
    view.page = apply(view.page.clone(), UiDelta::Reset { page: replacement });

    let text = frame_text(&view, 80, 24);
    assert!(text.contains("[todo] 0/1"), "frame: {text}");
    assert!(!text.contains("old"), "frame: {text}");
    assert!(!text.contains("v7"), "frame: {text}");
}

#[test]
fn ac4_the_strip_and_panel_track_the_same_facts() {
    let mut view = view_with_todo();
    view.page.facts.todo = Some(todo(
        1,
        &[
            ("work", TodoStatus::InProgress),
            ("rest", TodoStatus::Pending),
        ],
    ));
    let closed = frame_text(&view, 80, 24);
    assert!(closed.contains("[todo] 0/2"));
    assert!(!closed.contains("todos · v1"));

    view.show_todos();
    let open = frame_text(&view, 80, 24);
    // 60.18 v1.6: the open panel owns the content area, so the strip yields
    // to it and comes back when the panel closes.
    assert!(!open.contains("[todo] 0/2"));
    assert!(open.contains("todos · v1 · 0/2"));
    assert!(open.contains("▶ work"));

    view.panel.close();
    let closed_again = frame_text(&view, 80, 24);
    assert!(closed_again.contains("[todo] 0/2"));
}

#[test]
fn ac7_clearing_the_fact_removes_the_strip() {
    let mut view = view_with_todo();
    rsia_ui_model::apply_facts(
        &mut view.page.facts,
        rsia_ui_model::UiFactsPatch {
            todo: rsia_ui_model::UiPatch::Clear,
            ..Default::default()
        },
    );
    assert!(render_strip(&view.page, 80).is_none());
    assert!(view.page.facts.todo.is_none());
}

#[test]
fn ac7_an_open_empty_panel_shows_no_todos() {
    let mut view = view();
    view.show_todos();
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("No todos"), "frame: {text}");
}

#[test]
fn ac11_a_fresh_view_starts_closed() {
    let view = view();
    assert!(!view.panel.open);
}

#[test]
fn ac12_the_panel_never_starves_the_transcript_or_panics_on_zero_area() {
    let mut view = view_with_todo();
    view.show_todos();
    for (width, height) in [(40_u16, 10_u16), (80, 24)] {
        let plan = plan(Rect::new(0, 0, width, height), &view);
        assert!(!plan.too_small);
        assert!(plan.transcript.height >= 3, "{width}x{height}");
        let frame = render_buffer(&view, width, height);
        assert_eq!(frame.area.width, width);
        assert_eq!(frame.area.height, height);
    }
    assert!(render_strip(&view.page, 0).is_none());
}

#[test]
fn p621_ac3_todo_glyphs_and_colours_follow_the_tool_status_palette() {
    let list = todo(
        1,
        &[
            ("p", TodoStatus::Pending),
            ("i", TodoStatus::InProgress),
            ("c", TodoStatus::Completed),
            ("x", TodoStatus::Cancelled),
        ],
    );
    let rows = panel_rows(Some(&list), 80);
    for (row, tool_status) in [
        (0, ToolStatus::Queued),
        (1, ToolStatus::Running),
        (2, ToolStatus::Ok),
        (3, ToolStatus::Denied),
    ] {
        let card = support::tool_card(tool_status, None, "bash", "", false, None);
        let line = tool_lines(&card, DetailLevel::Details, 80, false);
        let todo_glyph = rows[row].spans[0].content.trim_end();
        // `□` is deliberately not in the tool symbol set (spec 62.1 §3.1.4),
        // so Pending shares Queued's dim modifier and colour, not its glyph.
        if tool_status != ToolStatus::Queued {
            assert_eq!(todo_glyph, line[0].spans[0].content, "glyph mismatch");
        }
        assert_eq!(
            rows[row].spans[0].style.fg, line[0].spans[0].style.fg,
            "colour mismatch for {tool_status:?}"
        );
        assert_eq!(
            rows[row].spans[0].style.add_modifier, line[0].spans[0].style.add_modifier,
            "modifier mismatch for {tool_status:?}"
        );
    }
}

#[test]
fn p621_ac6_a_finished_list_frees_the_strip_row() {
    let mut view = view();
    view.page.facts.todo = Some(todo(
        1,
        &[("a", TodoStatus::Completed), ("b", TodoStatus::Completed)],
    ));
    assert!(
        plan(Rect::new(0, 0, 80, 24), &view)
            .activity_strip
            .is_none()
    );

    view.page.facts.todo = Some(todo(
        1,
        &[("a", TodoStatus::Completed), ("b", TodoStatus::Pending)],
    ));
    assert!(
        plan(Rect::new(0, 0, 80, 24), &view)
            .activity_strip
            .is_some()
    );
}

#[test]
fn p621_ac7_a_finished_panel_still_lists_every_item() {
    let mut view = view();
    view.page.facts.todo = Some(todo(
        5,
        &[
            ("a", TodoStatus::Completed),
            ("b", TodoStatus::Completed),
            ("c", TodoStatus::Completed),
        ],
    ));
    view.show_todos();
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("todos · v5 · 3/3"), "frame: {text}");
    assert!(text.contains("✓ a"), "frame: {text}");
    assert!(text.contains("✓ b"), "frame: {text}");
    assert!(text.contains("✓ c"), "frame: {text}");
}
