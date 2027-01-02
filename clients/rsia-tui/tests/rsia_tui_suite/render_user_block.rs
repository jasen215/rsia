#![allow(dead_code, unused_imports)]
//! The user-message surface block (spec 60.3): a full-width background bar
//! with one background row of vertical padding above and below.

use crate::support;

use ratatui::text::Line;
use rsia_protocol::Timestamp;
use rsia_tui::theme::theme;
use rsia_tui::{DetailLevel, node_lines};
use rsia_ui_model::{UiAttachment, UiNode, UiNodeId, UiNodeKind};

fn user(text: &str, attachments: Vec<UiAttachment>) -> UiNode {
    UiNode {
        id: UiNodeId("user:fixture".to_string()),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::UserMessage {
            text: text.to_string(),
            producer: "user".to_string(),
            attachments,
        },
    }
}

fn attachment(name: &str, mime: &str) -> UiAttachment {
    UiAttachment {
        attachment_id: rsia_protocol::AttachmentId::new(),
        name: name.to_string(),
        mime: mime.to_string(),
        size_bytes: 1,
    }
}

fn lines(node: &UiNode, width: u16) -> Vec<Line<'static>> {
    node_lines(node, DetailLevel::Details, width, false, None)
}

fn text_of(line: &Line<'static>) -> String {
    line.spans
        .iter()
        .map(|span| span.content.as_ref())
        .collect()
}

fn width_of(line: &Line<'static>) -> usize {
    line.spans
        .iter()
        .map(|span| unicode_width::UnicodeWidthStr::width(span.content.as_ref()))
        .sum()
}

fn assert_surface(lines: &[Line<'static>], width: u16) {
    for line in lines {
        assert_eq!(width_of(line), usize::from(width), "row: {line:?}");
        for span in &line.spans {
            assert_eq!(
                span.style.bg,
                Some(theme().surface_bg),
                "span without the surface background: {span:?}"
            );
            assert_eq!(
                span.style.fg,
                Some(theme().surface_fg),
                "span without the surface foreground: {span:?}"
            );
        }
    }
}

#[test]
fn a_user_message_renders_as_a_full_width_surface_block() {
    let rows = lines(&user("Run a quick check.", Vec::new()), 40);
    assert_eq!(rows.len(), 3, "top pad, one content row, bottom pad");
    assert_surface(&rows, 40);
    assert_eq!(text_of(&rows[0]).trim(), "");
    assert_eq!(text_of(&rows[1]).trim(), "Run a quick check.");
    assert_eq!(text_of(&rows[2]).trim(), "");
}

#[test]
fn a_long_user_message_wraps_inside_the_block() {
    let text = "one two three four five six seven eight nine ten".to_string();
    let rows = lines(&user(&text, Vec::new()), 24);
    assert!(rows.len() > 3, "the text must wrap: {rows:?}");
    assert_surface(&rows, 24);
    for row in &rows[1..rows.len() - 1] {
        let text = text_of(row);
        assert!(text.len() <= 24);
        assert!(text.starts_with("  "), "content keeps the 2-column pad");
    }
}

#[test]
fn attachments_stay_inside_the_block() {
    let rows = lines(
        &user(
            "see these",
            vec![
                attachment("notes.md", "text/markdown"),
                attachment("shot.png", "image/png"),
            ],
        ),
        40,
    );
    assert_surface(&rows, 40);
    let text: String = rows.iter().map(text_of).collect::<Vec<_>>().join("\n");
    assert!(text.contains("[file notes.md]"));
    assert!(text.contains("[image #1]"));
}

#[test]
fn an_empty_user_message_still_draws_a_block() {
    let rows = lines(&user("", Vec::new()), 20);
    assert_eq!(rows.len(), 3);
    assert_surface(&rows, 20);
}

#[test]
fn narrow_widths_do_not_panic_or_overflow() {
    for width in 1..=3 {
        let rows = lines(&user("宽字符 wide", Vec::new()), width);
        assert!(!rows.is_empty());
        assert_surface(&rows, width);
    }
}

#[test]
fn an_assistant_message_has_no_surface_background() {
    let node = UiNode {
        id: UiNodeId("assistant:fixture".to_string()),
        seq: 1,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: vec![rsia_ui_model::UiBlock::Text("answer".to_string())],
            streaming: false,
            error: None,
        },
    };
    let rows = lines(&node, 40);
    assert!(!rows.iter().any(|line| {
        line.spans
            .iter()
            .any(|span| span.style.bg == Some(theme().surface_bg))
    }));
}

#[test]
fn assistant_and_tool_rows_share_the_message_column() {
    let mut assistant = UiNode {
        id: UiNodeId("assistant:fixture".to_string()),
        seq: 1,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: vec![rsia_ui_model::UiBlock::Text("answer".to_string())],
            streaming: false,
            error: None,
        },
    };
    assistant.seq = 0;
    let tool = support::tool_card(
        rsia_tui::ToolStatus::Ok,
        Some(49),
        "git branch",
        "",
        false,
        None,
    );
    let view = support::view_with_nodes(vec![assistant, tool]);
    let buffer = rsia_tui::render_buffer(&view, 60, 20);
    let width = usize::from(buffer.area.width);
    let rows: Vec<String> = buffer
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect())
        .collect();
    assert!(
        rows.iter().any(|row| row.starts_with("  answer")),
        "assistant row lost the message gutter: {rows:?}"
    );
    assert!(
        rows.iter().any(|row| row.starts_with("  ✓ bash")),
        "tool row lost the message gutter: {rows:?}"
    );
}

#[test]
fn a_local_user_echo_sorts_above_the_streaming_assistant_placeholder() {
    let user = user("hello", Vec::new());
    let mut local = user.clone();
    local.id = UiNodeId(format!("!local:user:{}", ulid::Ulid::new()));
    local.seq = 7;
    let mut assistant = UiNode {
        id: UiNodeId("message:01JCE7Y8Z6QK4M2N8V3T5B9X1C".to_string()),
        seq: 7,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks: vec![rsia_ui_model::UiBlock::Text("hi".to_string())],
            streaming: true,
            error: None,
        },
    };
    assistant.seq = 7;
    let mut nodes = vec![assistant, local];
    rsia_ui_model::sort_nodes(&mut nodes);
    assert!(
        matches!(nodes[0].kind, UiNodeKind::UserMessage { .. }),
        "the user echo must sort first: {nodes:?}"
    );
}
