#![allow(dead_code, unused_imports)]
//! Assistant Markdown wiring, row pairing, and the transcript frame (spec 60.12).

use crate::support;

use rsia_protocol::{Timestamp, TurnId};
use rsia_ui_model::{UiBlock, UiNode, UiNodeId, UiNodeKind};

fn assistant(text: &str, streaming: bool) -> UiNode {
    assistant_node(vec![UiBlock::Text(text.to_string())], streaming)
}

fn assistant_node(blocks: Vec<UiBlock>, streaming: bool) -> UiNode {
    UiNode {
        id: UiNodeId("assistant:fixture".to_string()),
        seq: 0,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision: 1,
        kind: UiNodeKind::AssistantMessage {
            blocks,
            streaming,
            error: None,
        },
    }
}

#[test]
fn assistant_text_renders_markdown_while_user_text_stays_raw() {
    let view = support::view_with_nodes(vec![assistant("# Title\n\n**bold**", false)]);
    let text = support::headless_text(&view, 80, 24);
    assert!(text.contains("Title"));
    assert!(!text.contains("# Title"));
    assert!(!text.contains("**bold**"));

    let mut view = view;
    view.page.nodes[0].kind = UiNodeKind::UserMessage {
        text: "# Title".to_string(),
        producer: "user".to_string(),
        attachments: Vec::new(),
    };
    assert!(support::headless_text(&view, 80, 24).contains("# Title"));
}

#[test]
fn reasoning_text_stays_plain_even_at_all_detail() {
    let node = assistant_node(vec![UiBlock::Reasoning("**raw**".to_string())], false);
    let mut view = support::view_with_nodes(vec![node]);
    view.detail = rsia_tui::DetailLevel::All;
    assert!(support::headless_text(&view, 40, 20).contains("**raw**"));
}

#[test]
fn repeated_renders_of_a_completed_node_are_identical() {
    let view = support::view_with_nodes(vec![assistant("wrapping words here", false)]);
    assert_eq!(
        support::headless_text(&view, 30, 20),
        support::headless_text(&view, 30, 20)
    );
}

#[test]
fn a_streaming_node_picks_up_every_change() {
    let mut view = support::view_with_nodes(vec![assistant("first", true)]);
    assert!(support::headless_text(&view, 40, 20).contains("first"));
    view.page.nodes[0].kind = UiNodeKind::AssistantMessage {
        blocks: vec![UiBlock::Text("second".to_string())],
        streaming: true,
        error: None,
    };
    view.page.nodes[0].revision += 1;
    let text = support::headless_text(&view, 40, 20);
    assert!(text.contains("second"));
    assert!(!text.contains("first"));
}

#[test]
fn two_text_blocks_use_distinct_block_indices() {
    let node = assistant_node(
        vec![
            UiBlock::Text("first block".to_string()),
            UiBlock::Text("second block".to_string()),
        ],
        false,
    );
    let view = support::view_with_nodes(vec![node]);
    let text = support::headless_text(&view, 40, 20);
    assert!(text.contains("first block"));
    assert!(text.contains("second block"));
}

#[test]
fn transcript_frame_pairs_every_line_with_a_row() {
    let mut view = support::view_with_nodes(vec![
        support::card("a", "alpha"),
        support::card("b", "beta"),
    ]);
    view.page.nodes[0].turn_id = Some(TurnId::new());
    view.page.nodes[1].turn_id = Some(TurnId::new());
    view.notes.push(rsia_tui::LocalCard {
        lines: vec!["note".into()],
        anchor_seq: None,
    });
    let frame = rsia_tui::transcript_frame(&view, 80);
    assert_eq!(frame.lines.len(), frame.rows.len());
    for (line, row) in frame.lines.iter().zip(&frame.rows) {
        assert_eq!(line, &row.line);
    }
    let blank = frame
        .rows
        .iter()
        .find(|row| row.line.to_string().trim().is_empty())
        .expect("turn separator");
    assert!(!blank.soft_wrap);
    assert!(blank.text.is_empty());
    assert_eq!(blank.line.width(), 80);
    assert_eq!(blank.node_id, view.page.nodes[0].id);
    let note = frame
        .rows
        .iter()
        .find(|row| row.line.to_string().contains("note"))
        .unwrap();
    assert_eq!(note.node_id, view.page.nodes[1].id);
}
