#![allow(dead_code, unused_imports)]
use crate::support;

use rsia_tui::{LocalCard, render_buffer, transcript_lines};

#[test]
fn local_cards_render_after_the_transcript_and_stay_out_of_the_page() {
    let mut view = support::view();
    let nodes = view.page.nodes.len();
    view.notes.push(LocalCard {
        lines: vec![
            "models (env override)".into(),
            "  no models configured".into(),
        ],
        anchor_seq: None,
    });
    let lines = transcript_lines(&view, 40);
    let text = lines.iter().map(ToString::to_string).collect::<Vec<_>>();
    assert!(
        text.iter()
            .any(|line| line.trim() == "models (env override)")
    );
    assert!(
        text.iter()
            .any(|line| line.contains("no models configured"))
    );
    assert_eq!(view.page.nodes.len(), nodes);

    let frame = render_buffer(&view, 40, 10);
    let rendered = frame
        .content()
        .chunks(40)
        .map(|row| row.iter().map(|cell| cell.symbol()).collect::<String>())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(rendered.contains("no models configured"));
}
