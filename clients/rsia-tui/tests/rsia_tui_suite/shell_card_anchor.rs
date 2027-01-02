#![allow(dead_code, unused_imports)]
//! A local card takes its place at the transcript watermark when it was added
//! (spec 147 §4.6). Later nodes render below the card, so the card travels up
//! with the history instead of sitting against the composer, and it keeps that
//! place across a page reload that drops the node it followed.

use crate::support;

use rsia_tui::view::MAX_TOOL_CARDS;
use rsia_tui::{LocalCard, TuiView};
use rsia_ui_model::UiNode;

/// A notice node with a unique id, so a card's neighbourhood is observable.
fn node(text: &str) -> UiNode {
    support::notice(text)
}

/// A local card with explicit lines and a watermark.
fn local_card(lines: &[&str], anchor_seq: Option<u64>) -> LocalCard {
    LocalCard {
        lines: lines.iter().map(|line| (*line).to_string()).collect(),
        anchor_seq,
    }
}

/// The transcript rows as text at the test width.
fn text_rows(view: &TuiView) -> Vec<String> {
    support::transcript_rows(view, 80)
}

/// A view whose nodes carry `seq` 0.. so a watermark can be aimed between them.
fn view_with_sequences(count: usize) -> TuiView {
    let nodes = (0..count)
        .map(|index| node(&format!("node {index}")))
        .collect::<Vec<_>>();
    support::view_with_nodes(nodes)
}

#[test]
fn a_card_renders_after_the_last_node_at_or_below_its_watermark() {
    let mut view = view_with_sequences(3);
    // Watermark 0 is node 0's own seq, so the card follows node 0.
    view.page.last_seq = 0;
    view.notes.push(local_card(&["anchored card"], Some(0)));

    let rows = text_rows(&view);
    let first = support::row_at(&rows, "node 0");
    let card_row = support::row_at(&rows, "anchored card");
    assert!(
        first < card_row,
        "the card follows the node at its watermark: {rows:#?}"
    );
    assert!(
        card_row < support::row_at(&rows, "node 1"),
        "the next node renders below the card: {rows:#?}"
    );
}

#[test]
fn a_later_node_renders_below_the_card_and_pushes_it_up() {
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["anchored card"], Some(1)));
    let mut third = node("third node");
    third.seq = 2;
    view.page.nodes.push(third);

    let rows = text_rows(&view);
    let card_row = support::row_at(&rows, "anchored card");
    assert!(support::row_at(&rows, "node 1") < card_row);
    assert!(
        card_row < support::row_at(&rows, "third node"),
        "later output renders below the card: {rows:#?}"
    );
}

#[test]
fn an_empty_transcript_still_places_the_card_above_later_output() {
    // The regression: `!cmd` as the first action of a session. The old node-id
    // anchor had nothing to name, so the card stayed at the tail against the
    // composer for the rest of the session.
    let mut view = support::view();
    view.page.last_seq = 0;
    view.notes.push(local_card(&["anchored card"], Some(0)));
    let mut first = node("first node");
    first.seq = 1;
    view.page.nodes.push(first);

    let rows = text_rows(&view);
    let card_row = support::row_at(&rows, "anchored card");
    assert!(
        card_row < support::row_at(&rows, "first node"),
        "the first node renders below a card placed against an empty transcript: {rows:#?}"
    );
}

#[test]
fn a_reload_that_drops_the_followed_node_keeps_the_card_in_place() {
    // A page reload rebuilds `nodes` but never rewrites the watermark, so a
    // card must not fall back to the tail just because its neighbour is gone.
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["anchored card"], Some(1)));
    view.page.nodes.retain(|node| node.seq != 1);
    let mut replacement = node("reloaded node");
    replacement.seq = 3;
    view.page.nodes.push(replacement);

    let rows = text_rows(&view);
    assert!(
        support::row_at(&rows, "node 0") < support::row_at(&rows, "anchored card"),
        "the card keeps its place: {rows:#?}"
    );
    assert!(
        support::row_at(&rows, "anchored card") < support::row_at(&rows, "reloaded node"),
        "the reloaded node renders below it: {rows:#?}"
    );
}

#[test]
fn an_unanchored_card_stays_at_the_transcript_tail() {
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["tail card"], None));

    let rows = text_rows(&view);
    let card_row = support::row_at(&rows, "tail card");
    assert!(
        support::row_at(&rows, "node 1") < card_row,
        "the card sits below the last node: {rows:#?}"
    );
    assert!(
        rows[card_row + 1..].iter().all(|row| row.trim().is_empty()),
        "nothing renders below an unanchored card: {rows:#?}"
    );
}

#[test]
fn a_card_past_every_node_renders_at_the_tail() {
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["pending card"], Some(99)));

    let rows = text_rows(&view);
    let card_row = support::row_at(&rows, "pending card");
    assert!(
        support::row_at(&rows, "node 1") < card_row,
        "a watermark nobody has reached leaves the card at the tail: {rows:#?}"
    );
}

#[test]
fn a_card_next_to_a_collapsed_tool_card_still_renders_in_flow() {
    // The old id anchor fell back to the tail when its node was folded away.
    // A watermark cannot miss: the fold only skips rows, not `seq`.
    let nodes = (0..=MAX_TOOL_CARDS)
        .map(|index| support::card(&format!("call:{index}"), &format!("result {index}")))
        .collect::<Vec<_>>();
    let mut view = support::view_with_nodes(nodes);
    view.detail = rsia_tui::DetailLevel::All;
    // Nodes carry seq 0.., so watermark 0 sits in front of every folded card.
    view.notes.push(local_card(&["flow card"], Some(0)));

    let rows = text_rows(&view);
    let marker = support::row_at(&rows, "earlier tool calls");
    let card_row = support::row_at(&rows, "flow card");
    let last = support::row_at(&rows, &format!("result {MAX_TOOL_CARDS}"));
    assert!(
        marker < card_row,
        "the folded marker precedes the card: {rows:#?}"
    );
    assert!(
        card_row < last,
        "a folded neighbour does not push the card to the tail: {rows:#?}"
    );
}

#[test]
fn cards_with_the_same_watermark_keep_their_push_order() {
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["older card"], Some(0)));
    view.notes.push(local_card(&["newer card"], Some(0)));

    let rows = text_rows(&view);
    let older = support::row_at(&rows, "older card");
    let newer = support::row_at(&rows, "newer card");
    assert!(older < newer, "push order is kept: {rows:#?}");
    assert!(
        newer < support::row_at(&rows, "node 1"),
        "both cards precede the next node: {rows:#?}"
    );
}

#[test]
fn the_frame_keeps_a_blank_above_the_composer_after_anchored_cards() {
    // With every card placed mid-flow there is no tail card left, and the
    // composer guard must still keep one blank under the last node.
    let mut view = view_with_sequences(2);
    view.notes.push(local_card(&["anchored card"], Some(0)));

    let rows = text_rows(&view);
    assert!(
        rows.last().is_some_and(|row| row.trim().is_empty()),
        "the frame ends with a blank above the composer: {rows:#?}"
    );
}
