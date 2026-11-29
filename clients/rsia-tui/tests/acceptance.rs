//! Headless acceptance for the p60.0 TUI contract.
//!
//! Every frame goes through `render_buffer`, directly or through
//! `render_frame`, so these tests observe exactly the cells a terminal shows.

mod support;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
use rsia_tui::{TuiView, render_buffer, render_frame, render_strip};
use rsia_ui_model::{
    ApplyReport, Mapper, TodoItemView, TodoStatus, TodoView, UiDelta, UiNodeId, UiPage, apply,
};
use support::{frame_text, view, view_with_todo, view_with_unknown_middle};

/// A view whose transcript is one `Notice` per `(id, text)` entry, in order.
fn notice_view(items: &[(&str, &str)]) -> TuiView {
    let mut view = view();
    view.page.nodes = items
        .iter()
        .enumerate()
        .map(|(index, (id, text))| {
            let mut node = support::notice(text);
            node.id = UiNodeId((*id).to_string());
            node.seq = u64::try_from(index).unwrap_or(u64::MAX);
            node
        })
        .collect();
    view.page.last_seq = u64::try_from(items.len()).unwrap_or(u64::MAX);
    view
}

fn todo(version: u64, content: &str, status: TodoStatus) -> TodoView {
    TodoView {
        version,
        items: vec![TodoItemView {
            content: content.to_string(),
            status,
        }],
        fingerprint: format!("fixture-{version}"),
    }
}

#[test]
fn ac11_three_sizes_follow_the_compression_order() {
    let at_120 = frame_text(&view(), 120, 40);
    assert!(at_120.contains("esc/ctrl-c cancel"));
    let at_80 = frame_text(&view(), 80, 24);
    assert!(at_80.contains("RSIA"));
    let at_40 = frame_text(&view(), 40, 10);
    assert!(at_40.contains("RSIA"));
    assert!(at_40.lines().count() <= 10);
}

#[test]
fn ac11_the_hint_row_is_what_compresses_first() {
    let tall = frame_text(&view(), 80, 24);
    assert!(tall.contains("esc/ctrl-c cancel"));
    let short = frame_text(&view(), 80, 14);
    assert!(!short.contains("esc/ctrl-c cancel"));
    assert!(short.contains("RSIA"));
}

#[test]
fn ac13_an_unknown_node_is_a_placeholder_between_its_neighbours() {
    let text = frame_text(&view_with_unknown_middle(), 80, 24);
    let before = text.find("before").unwrap();
    let placeholder = text.find("[unsupported node]").unwrap();
    let after = text.find("after").unwrap();
    assert!(before < placeholder && placeholder < after);
}

#[test]
fn ac20_terminal_and_headless_use_the_same_buffer() {
    // The headless path reads `render_buffer`; the terminal path starts from
    // `render_frame`, which copies exactly that buffer into the frame.
    let headless = render_buffer(&view(), 80, 24);
    let backend = TestBackend::new(80, 24);
    let mut terminal = Terminal::new(backend).unwrap();
    terminal.draw(|frame| render_frame(&view(), frame)).unwrap();
    assert_eq!(headless.content, terminal.backend().buffer().content);
}

#[test]
fn ac7_a_todo_notification_without_todos_leaves_the_strip_empty_until_a_page_arrives() {
    let mut view = view();
    assert!(render_strip(view.page.facts.todo.as_ref(), 80).is_none());

    let mut mapper = Mapper::new();
    // A partial `todo.updated` payload has no `todos` array at all.
    let envelope = todo_envelope_without_todos(4);
    assert_eq!(
        mapper.apply(&mut view.page, &envelope),
        ApplyReport::NeedsPage
    );
    assert!(
        render_strip(view.page.facts.todo.as_ref(), 80).is_none(),
        "a partial todo event must not render a partial strip"
    );

    // The follow-up page carries the complete facts.
    view.page = view_with_todo().page;
    let strip = render_strip(view.page.facts.todo.as_ref(), 80).unwrap();
    assert!(strip.to_string().contains("[todo] 0/1"), "strip: {strip}");
}

#[test]
fn ac17_reset_rewinds_the_transcript_and_the_todo_facts() {
    let mut view = notice_view(&[("old-1", "old one"), ("old-2", "old two")]);
    view.page.facts.todo = Some(todo(5, "old task", TodoStatus::Pending));

    let mut replacement = notice_view(&[("rewound", "rewound")]).page;
    replacement.facts.todo = Some(todo(1, "restart", TodoStatus::InProgress));
    let replacement = UiPage {
        last_seq: 2,
        ..replacement
    };
    view.page = apply(view.page.clone(), UiDelta::Reset { page: replacement });

    assert_eq!(
        view.page
            .nodes
            .iter()
            .map(|node| node.id.0.as_str())
            .collect::<Vec<_>>(),
        ["rewound"]
    );
    assert_eq!(view.page.last_seq, 2);
    let text = frame_text(&view, 80, 24);
    assert!(text.contains("rewound"));
    assert!(!text.contains("old one") && !text.contains("old two"));

    let todo = view.page.facts.todo.as_ref().unwrap();
    assert_eq!(todo.version, 1, "rewind may lower the todo version");
    let strip = render_strip(Some(todo), 80).unwrap();
    assert!(strip.to_string().contains("[todo] 0/1 · restart"));
}

/// A `todo.updated` envelope whose payload omits the complete `todos` array.
fn todo_envelope_without_todos(seq: u64) -> NotificationEnvelope {
    NotificationEnvelope::session(
        "todo.updated",
        "2026-11-05",
        EventId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X02").expect("fixture event id"),
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id"),
        seq,
        Timestamp::from_millis(0),
        Default::default(),
    )
}
