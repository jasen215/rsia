//! Facts patches, the retention window, and the bottom-bar selectors.

use crate::support;

use rsia_ui_model::*;
use support::{item, page_with};

#[test]
fn a_lower_todo_version_still_replaces_facts() {
    let mut facts = UiFacts {
        todo: Some(TodoView {
            version: 7,
            items: vec![],
            fingerprint: "old".into(),
        }),
        ..UiFacts::default()
    };
    apply_facts(
        &mut facts,
        UiFactsPatch {
            todo: UiPatch::Set(TodoView {
                version: 2,
                items: vec![],
                fingerprint: "new".into(),
            }),
            ..Default::default()
        },
    );
    let todo = facts.todo.unwrap();
    assert_eq!(todo.version, 2);
    assert_eq!(todo.fingerprint, "new");
}

#[test]
fn clear_removes_a_fact() {
    let mut facts = UiFacts {
        usage: Some(UsageView::default()),
        ..UiFacts::default()
    };
    apply_facts(
        &mut facts,
        UiFactsPatch {
            usage: UiPatch::Clear,
            ..Default::default()
        },
    );
    assert!(facts.usage.is_none());
}

#[test]
fn todo_counts_ignore_cancelled_items_and_pick_the_first_in_progress() {
    let todo = TodoView {
        version: 1,
        fingerprint: "f".into(),
        items: vec![
            item("a", TodoStatus::Pending),
            item("b", TodoStatus::InProgress),
            item("c", TodoStatus::InProgress),
            item("d", TodoStatus::Cancelled),
            item("e", TodoStatus::Completed),
        ],
    };
    assert_eq!(
        todo_counts(&todo),
        TodoCounts {
            completed: 1,
            total: 4
        }
    );
    assert_eq!(current_todo(&todo).unwrap().content, "b");
}

#[test]
fn all_cancelled_yields_zero_total() {
    let todo = TodoView {
        version: 1,
        fingerprint: "f".into(),
        items: vec![item("a", TodoStatus::Cancelled)],
    };
    assert_eq!(todo_counts(&todo).total, 0);
}

#[test]
fn merge_older_dedupes_by_id_and_keeps_the_higher_revision() {
    let mut window = UiWindow::new(page_with(&[(1, "a", 1)]));
    window.merge_older(page_with(&[(1, "a", 2), (2, "b", 1)]));
    assert_eq!(window.page.nodes[0].revision, 2);
    assert_eq!(window.page.nodes.len(), 2);
}

#[test]
fn retention_evicts_oldest_and_reports_the_boundary() {
    let mut window = UiWindow::new(page_with(&[(1, "a", 1), (2, "b", 1)]));
    window.cap = 1;
    window.merge_older(page_with(&[(3, "c", 1)]));
    assert_eq!(window.page.nodes.len(), 1);
    assert_eq!(window.truncated_before_seq(), Some(3));
}

#[test]
fn loading_older_raises_the_cap_to_5000_once() {
    let mut window = UiWindow::new(page_with(&[]));
    assert_eq!(window.cap, 2000);
    window.expand_for_older();
    assert_eq!(window.cap, 5000);
    window.expand_for_older();
    assert_eq!(window.cap, 5000);
}

#[test]
fn context_percent_needs_both_values_and_a_nonzero_window() {
    let usage = UsageView {
        context_tokens: Some(50),
        context_window: Some(200),
        cache: None,
        ..UsageView::default()
    };
    assert_eq!(context_percent(&usage), Some(25));

    let no_tokens = UsageView {
        context_window: Some(200),
        cache: None,
        ..UsageView::default()
    };
    assert_eq!(context_percent(&no_tokens), None);

    let zero_window = UsageView {
        context_tokens: Some(50),
        context_window: Some(0),
        cache: None,
        ..UsageView::default()
    };
    assert_eq!(context_percent(&zero_window), None);
}

#[test]
fn no_eviction_means_no_boundary() {
    let window = UiWindow::new(page_with(&[(1, "a", 1)]));
    assert_eq!(window.truncated_before_seq(), None);
}

#[test]
fn eviction_rewrites_the_pagination_boundary_to_the_first_retained_seq() {
    let mut window = UiWindow::new(page_with(&[(2, "b", 1)]));
    window.cap = 1;
    let mut older = page_with(&[(1, "a", 1)]);
    older.has_more = true;
    older.next_before_seq = Some(1);
    window.merge_older(older);
    assert_eq!(window.page.nodes[0].seq, 2);
    assert!(window.page.has_more);
    assert_eq!(window.page.next_before_seq, Some(2));
}

#[test]
fn eviction_removes_whole_seq_groups_only() {
    let mut window = UiWindow::new(page_with(&[
        (4, "call:a", 1),
        (4, "message:b", 1),
        (5, "message:c", 1),
    ]));
    window.cap = 3;
    window.merge_older(page_with(&[(3, "message:d", 1), (3, "call:e", 1)]));
    assert_eq!(window.page.nodes.len(), 3);
    assert_eq!(
        window
            .page
            .nodes
            .iter()
            .map(|node| node.id.0.as_str())
            .collect::<Vec<_>>(),
        ["call:a", "message:b", "message:c"]
    );
    assert_eq!(window.truncated_before_seq(), Some(4));
    assert_eq!(window.page.next_before_seq, Some(4));
}

#[test]
fn a_single_oversized_group_is_kept_whole() {
    let mut window = UiWindow::new(page_with(&[
        (1, "a", 1),
        (1, "b", 1),
        (1, "c", 1),
        (1, "d", 1),
        (1, "e", 1),
    ]));
    window.cap = 2;
    window.merge_older(page_with(&[]));
    assert_eq!(window.page.nodes.len(), 5);
    assert_eq!(window.truncated_before_seq(), None);
}
