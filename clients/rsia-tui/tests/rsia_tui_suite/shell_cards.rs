#![allow(dead_code, unused_imports)]
//! The local shell card renders output safely (spec 147 AC-10 render half).

use crate::support;

use rsia_tui::{LocalCard, transcript_lines};

#[test]
fn a_shell_card_strips_control_sequences_before_rendering() {
    let mut view = support::view();
    view.notes.push(LocalCard {
        lines: vec!["$ printf".into(), "\u{1b}[31mred\u{1b}[0m".into()],
        anchor_seq: None,
    });
    let text = transcript_lines(&view, 40)
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        !text.contains('\u{1b}'),
        "control sequence leaked: {text:?}"
    );
    assert!(text.contains("red"), "cleaned text missing: {text:?}");
}
