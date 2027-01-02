//! The node half of the pure reducer: identity, revisions, ordering, reset.

use crate::support;

use rsia_protocol::Timestamp;
use rsia_ui_model::*;
use support::{empty_page, empty_page_with_todo};

fn node(id: &str, seq: u64, revision: u32) -> UiNode {
    UiNode {
        id: UiNodeId(id.into()),
        seq,
        turn_id: None,
        created_at: Timestamp::from_millis(0),
        revision,
        kind: UiNodeKind::Unsupported {
            kind: "test".into(),
        },
    }
}

#[test]
fn three_deltas_for_one_message_keep_one_node_with_rising_revision() {
    let mut page = empty_page();
    for revision in 1..=3 {
        page = apply_node(page, node("m-1", 1, revision));
    }
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(page.nodes[0].revision, 3);
    assert_eq!(page.last_seq, 1);
}

#[test]
fn a_lower_revision_is_dropped() {
    let page = apply_node(empty_page(), node("m-1", 1, 3));
    let page = apply_node(page, node("m-1", 1, 2));
    assert_eq!(page.nodes[0].revision, 3);
}

#[test]
fn an_equal_revision_is_dropped() {
    let page = apply_node(empty_page(), node("m-1", 1, 3));
    let page = apply_node(page, node("m-1", 1, 3));
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(page.nodes[0].revision, 3);
}

#[test]
fn newer_nodes_sort_after_older_nodes_even_when_delivered_out_of_order() {
    let page = apply_node(empty_page(), node("b", 2, 1));
    let page = apply_node(page, node("a", 1, 1));
    assert_eq!(
        page.nodes
            .iter()
            .map(|n| n.id.0.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
}

#[test]
fn nodes_with_the_same_seq_sort_by_id() {
    let page = apply_node(empty_page(), node("b", 4, 1));
    let page = apply_node(page, node("a", 4, 1));
    assert_eq!(
        page.nodes
            .iter()
            .map(|n| n.id.0.as_str())
            .collect::<Vec<_>>(),
        ["a", "b"]
    );
}

#[test]
fn a_newer_revision_is_replaced_in_place_without_duplicating_the_node() {
    let page = apply_node(empty_page(), node("b", 2, 1));
    let page = apply_node(page, node("a", 1, 1));
    let page = apply_node(page, node("a", 1, 2));
    assert_eq!(
        page.nodes
            .iter()
            .map(|n| (n.id.0.as_str(), n.revision))
            .collect::<Vec<_>>(),
        [("a", 2), ("b", 1)]
    );
}

#[test]
fn the_delta_envelope_routes_a_node_upsert() {
    let page = apply(
        empty_page(),
        UiDelta::NodeUpsert {
            node: node("m-1", 7, 1),
        },
    );
    assert_eq!(page.nodes.len(), 1);
    assert_eq!(page.last_seq, 7);
}

#[test]
fn last_seq_advances_only_to_applied_node_seqs() {
    let page = apply_node(empty_page(), node("a", 5, 2));
    let page = apply_node(page, node("a", 9, 1));
    assert_eq!(page.last_seq, 5);
    let page = apply_node(page, node("b", 9, 1));
    assert_eq!(page.last_seq, 9);
}

#[test]
fn a_default_facts_patch_leaves_facts_unchanged() {
    let page = empty_page();
    let patched = apply(
        page.clone(),
        UiDelta::FactsPatch {
            patch: UiFactsPatch::default(),
        },
    );
    assert_eq!(patched, page);
}

#[test]
fn reset_replaces_nodes_and_facts_wholesale() {
    let mut page = apply_node(empty_page(), node("old", 9, 1));
    page.facts.todo = Some(TodoView {
        version: 9,
        items: vec![],
        fingerprint: "x".into(),
    });
    let replacement = empty_page_with_todo(0);
    let page = apply(
        page,
        UiDelta::Reset {
            page: replacement.clone(),
        },
    );
    assert_eq!(page, replacement);
}
