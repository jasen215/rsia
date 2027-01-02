#![allow(dead_code, unused_imports)]
//! The headless driver reads the one shared buffer the terminal draws.
//!
//! Both paths call `render_buffer`: the driver returns that buffer directly,
//! and the terminal copies it into a frame through `render_frame`. The tests
//! pin that equality so a headless consumer can never drift from the screen.

use crate::support;

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::buffer::Buffer;
use rsia_protocol::{EventId, MessageId, NotificationEnvelope, SessionId, Timestamp, TurnId};
use rsia_tui::HeadlessDriver;
use rsia_ui_model::UiNodeKind;
use serde_json::json;

/// Renders a buffer row by row, joining cells with their printable symbol.
fn buffer_text(buffer: &Buffer) -> String {
    let width = usize::from(buffer.area.width);
    if width == 0 {
        return String::new();
    }
    buffer
        .content()
        .chunks(width)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n")
}

/// One `message.delta` stream frame for a fixed message and turn.
///
/// Stream frames carry no `seq`; their `revision` is frame metadata and never
/// the node's own revision, which the mapper increments per applied delta.
fn delta_event(offset: u64, text: &str) -> NotificationEnvelope {
    NotificationEnvelope::stream(
        "message.delta",
        "1.0",
        EventId::new(),
        SessionId::new(),
        TurnId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1A").expect("fixture turn id"),
        MessageId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").expect("fixture message id"),
        1,
        Timestamp::from_millis(0),
        json!({ "offset": offset, "text": text }),
    )
}

#[test]
fn headless_reads_the_same_buffer_the_terminal_draws() {
    let driver = HeadlessDriver::new(support::view_with_nodes(vec![support::notice("hello")]).page);
    let mut terminal = Terminal::new(TestBackend::new(80, 24)).expect("test backend");
    terminal
        .draw(|frame| rsia_tui::render_frame(&driver.state, frame))
        .unwrap();
    assert_eq!(
        driver.text(80, 24),
        buffer_text(terminal.backend().buffer())
    );
}

#[test]
fn three_deltas_produce_one_node_with_revision_three() {
    let mut driver = HeadlessDriver::new(support::view().page);
    for (offset, text) in [(0, "a"), (1, "b"), (2, "c")] {
        driver.apply(&delta_event(offset, text));
    }
    let assistant: Vec<_> = driver
        .state
        .page
        .nodes
        .iter()
        .filter(|node| matches!(node.kind, UiNodeKind::AssistantMessage { .. }))
        .collect();
    assert_eq!(assistant.len(), 1);
    assert_eq!(assistant[0].revision, 3);
    assert!(driver.text(80, 24).contains("abc"));
}
