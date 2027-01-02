#![allow(dead_code, unused_imports)]
//! The single-column layout plan and its height/width degradation.

use crate::support;

use ratatui::layout::Rect;
use rsia_protocol::Timestamp;
use rsia_tui::layout::plan;
use rsia_tui::{ResumeStatus, TuiView};
use rsia_ui_model::{
    NoticeLevel, TodoItemView, TodoStatus, TodoView, UiNode, UiNodeId, UiNodeKind,
};
use support::{notice, view, view_with_nodes, view_with_todo};

#[test]
fn composer_status_exists_exactly_with_content_or_draft() {
    let empty = plan(Rect::new(0, 0, 80, 24), &view());
    assert!(empty.composer_status.is_none());

    let mut draft = view();
    draft.draft = "x".to_string();
    assert_eq!(composer_status_of(&draft, 80), Some(1));

    let mut note = view();
    note.show_note(rsia_tui::NoteKind::Info, "note");
    assert_eq!(composer_status_of(&note, 80), Some(1));

    let mut empty = view();
    // A blank note is rejected at write time, so the row stays hidden.
    empty.show_note(rsia_tui::NoteKind::Info, "   ");
    assert!(composer_status_of(&empty, 80).is_none());

    let node = view_with_nodes(vec![notice("hello")]);
    assert_eq!(composer_status_of(&node, 80), Some(1));

    let mut disconnected = view();
    disconnected.connection = ResumeStatus::Failed {
        reason: "socket closed".to_string(),
    };
    assert_eq!(composer_status_of(&disconnected, 80), Some(1));
    let text = support::headless_text(&disconnected, 80, 24);
    assert!(text.contains("disconnected · socket closed"), "{text}");
}

fn composer_status_of(view: &TuiView, width: u16) -> Option<u16> {
    plan(Rect::new(0, 0, width, 24), view)
        .composer_status
        .map(|rect| rect.height)
}

#[test]
fn a_normal_screen_has_every_region() {
    let plan = plan(Rect::new(0, 0, 120, 40), &view());
    assert!(plan.hints.is_some());
    assert!(plan.transcript.height > 3);
    assert!(!plan.too_small);
}

#[test]
fn a_fully_decorated_screen_shows_every_region() {
    let plan = plan(Rect::new(0, 0, 120, 40), &decorated(5, 8));
    assert!(plan.hints.is_some());
    assert_eq!(plan.activity_strip.map(|rect| rect.height), Some(1));
    assert!(plan.composer_status.is_some());
    assert_eq!(plan.editor.height, 8);
    assert!(plan.transcript.height > 3);
    assert!(!plan.too_small);
}

#[test]
fn height_compression_hides_hints_then_merges_status_then_drops_context() {
    let full = plan(Rect::new(0, 0, 80, 24), &view());
    assert!(full.hints.is_some());
    let tight = plan(Rect::new(0, 0, 80, 14), &view());
    assert!(tight.hints.is_none());
    let tighter = plan(Rect::new(0, 0, 80, 12), &view_with_todo());
    assert!(tighter.activity_strip.is_some());
    assert!(tighter.transcript.height >= 3);
    assert!(tighter.transcript.height < full.transcript.height);
}

#[test]
fn decorated_compression_hides_hints_before_dropping_context() {
    let view = decorated(5, 8);

    let full = plan(Rect::new(0, 0, 120, 23), &view);
    assert!(full.hints.is_some());
    assert_eq!(full.status.height, 1);
    assert!(full.activity_strip.is_some());
    assert!(full.composer_status.is_some());

    // Hints go first, while status, the strip, and the context survive.
    let hints_dropped = plan(Rect::new(0, 0, 120, 15), &view);
    assert!(hints_dropped.hints.is_none());
    assert_eq!(hints_dropped.status.height, 1);
    assert!(hints_dropped.activity_strip.is_some());
    assert!(hints_dropped.composer_status.is_some());
    assert!(hints_dropped.transcript.height >= 3);

    // Then the composer status row goes.
    let tightest = plan(Rect::new(0, 0, 120, 13), &view);
    assert!(tightest.composer_status.is_none());
    assert!(tightest.transcript.height >= 3);
    assert!(tightest.activity_strip.is_some());
}

#[test]
fn below_the_minimum_reports_too_small_and_never_underflows() {
    let small = plan(Rect::new(0, 0, 19, 9), &view());
    assert!(small.too_small);
    assert_eq!(small.transcript.height, 0);
    assert_eq!(small.editor.height, 0);

    // Either dimension alone below the threshold is enough.
    let too_narrow = plan(Rect::new(0, 0, 19, 24), &view());
    assert!(too_narrow.too_small);
    let too_short = plan(Rect::new(0, 0, 120, 9), &view());
    assert!(too_short.too_small);

    let degraded = plan(Rect::new(0, 0, 39, 24), &view());
    assert!(!degraded.too_small);
    assert_eq!(degraded.status.height, 1);

    let narrow_view = view_with_todo();
    let narrow_plan = plan(Rect::new(0, 0, 19, 24), &narrow_view);
    assert!(narrow_plan.too_small);
    assert!(narrow_plan.activity_strip.is_none());
    let narrow = support::headless_text(&narrow_view, 19, 24);
    assert!(!narrow.contains("[todo]"), "{narrow}");
}

#[test]
fn an_open_todo_panel_does_not_reserve_layout_rows() {
    let closed = plan(Rect::new(0, 0, 80, 24), &view());
    let mut open_view = view();
    open_view.show_todos();
    let open = plan(Rect::new(0, 0, 80, 24), &open_view);
    assert_eq!(open, closed);
}

#[test]
fn the_layout_strip_matches_the_strip_width_floor() {
    let view = view_with_todo();
    assert!(
        plan(Rect::new(0, 0, 20, 24), &view)
            .activity_strip
            .is_some()
    );
    assert!(
        plan(Rect::new(0, 0, 40, 24), &view)
            .activity_strip
            .is_some()
    );
}

#[test]
fn the_status_row_is_one_line_at_every_width() {
    assert_eq!(plan(Rect::new(0, 0, 60, 24), &view()).status.height, 1);
    assert_eq!(plan(Rect::new(0, 0, 39, 24), &view()).status.height, 1);
}

#[test]
fn the_minimum_screen_keeps_one_status_row_and_drops_hints() {
    let plan = plan(Rect::new(0, 0, 40, 10), &view());
    assert!(!plan.too_small);
    assert_eq!(plan.status.height, 1);
    assert!(plan.hints.is_none());
    assert!(plan.transcript.height >= 3);
}

#[test]
fn the_editor_grows_with_draft_lines_up_to_the_cap() {
    for (lines, expected) in [(0, 3), (1, 3), (3, 5), (6, 8), (12, 8)] {
        let mut view = view();
        view.draft = (0..lines)
            .map(|line| format!("line {line}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(
            plan(Rect::new(0, 0, 120, 40), &view).editor.height,
            expected,
            "draft with {lines} lines"
        );
    }
}

#[test]
fn the_editor_grows_with_wrapped_rows() {
    let mut view = view();
    view.draft = "x".repeat(60);
    view.draft_cursor = 60;
    assert_eq!(plan(Rect::new(0, 0, 40, 40), &view).editor.height, 4);

    view.draft = "x".repeat(200);
    view.draft_cursor = 200;
    assert_eq!(plan(Rect::new(0, 0, 40, 40), &view).editor.height, 8);

    // The same draft needs two visual rows when the terminal is wider.
    assert_eq!(plan(Rect::new(0, 0, 120, 40), &view).editor.height, 4);
}

#[test]
fn a_decorated_minimum_screen_still_tiles_and_keeps_the_transcript_floor() {
    let mut view = view_with_todo();
    view.draft = "one\ntwo\nthree\nfour\nfive\nsix\nseven\neight".to_string();
    let area = Rect::new(0, 0, 70, 10);
    let plan = plan(area, &view);
    assert!(!plan.too_small);
    assert!(plan.transcript.height >= 3);

    let regions = [
        Some(plan.top_bar),
        Some(plan.transcript),
        plan.activity_strip,
        plan.composer_status,
        Some(plan.editor),
        Some(plan.status),
        plan.hints,
    ];
    let mut y = area.y;
    for rect in regions.into_iter().flatten() {
        assert_eq!(rect.y, y);
        assert_eq!(rect.width, area.width);
        y = y.saturating_add(rect.height);
    }
    assert_eq!(y, area.y + area.height);
}

/// A view with an activity strip, a transcript node, and a long draft.
fn decorated(items: usize, draft_lines: usize) -> TuiView {
    let mut view = view();
    view.page.facts.todo = Some(TodoView {
        version: 1,
        items: (0..items)
            .map(|index| TodoItemView {
                content: format!("task {index}"),
                status: TodoStatus::Pending,
            })
            .collect(),
        fingerprint: "decorated".to_string(),
    });
    view.page.nodes.push(UiNode {
        id: UiNodeId("node-1".to_string()),
        seq: 1,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 0,
        kind: UiNodeKind::Notice {
            level: NoticeLevel::Info,
            text: "hello".to_string(),
        },
    });
    view.draft = (0..draft_lines)
        .map(|line| format!("line {line}"))
        .collect::<Vec<_>>()
        .join("\n");
    view
}
