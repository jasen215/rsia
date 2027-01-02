#![allow(dead_code, unused_imports)]
use rsia_core::todo::{
    TODO_FOLLOW_UP_LIMIT, TodoFollowUp, TodoFollowUpState, TodoItem, TodoList, TodoStatus,
    active_fingerprint, decide_follow_up, todo_fingerprint,
};
use rsia_protocol::TurnEndReason;

fn item(content: &str, status: TodoStatus) -> TodoItem {
    TodoItem {
        content: content.into(),
        status,
    }
}

fn list(items: Vec<TodoItem>) -> TodoList {
    let fingerprint = todo_fingerprint(&items);
    TodoList {
        version: 1,
        items,
        fingerprint,
    }
}

fn pending(content: &str) -> TodoList {
    list(vec![item(content, TodoStatus::Pending)])
}

fn is_poke(decision: &TodoFollowUp) -> bool {
    matches!(decision, TodoFollowUp::Poke { .. })
}

#[test]
fn the_same_fingerprint_only_pokes_once() {
    let mut state = TodoFollowUpState::default();
    let todos = pending("one");
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &todos,
        TurnEndReason::Completed,
        true
    )));
    assert_eq!(
        decide_follow_up(&mut state, &todos, TurnEndReason::Completed, false),
        TodoFollowUp::None
    );
}

#[test]
fn three_distinct_fingerprints_poke_and_the_fourth_stops() {
    let mut state = TodoFollowUpState::default();
    for content in ["one", "two", "three"] {
        assert!(is_poke(&decide_follow_up(
            &mut state,
            &pending(content),
            TurnEndReason::Completed,
            false,
        )));
    }
    let after_three = state.clone();
    assert_eq!(
        decide_follow_up(
            &mut state,
            &pending("four"),
            TurnEndReason::Completed,
            false
        ),
        TodoFollowUp::Stop {
            notice: format!("todo.follow_up_limit pokes={TODO_FOLLOW_UP_LIMIT}")
        }
    );
    assert_eq!(state, after_three);
    assert_eq!(
        decide_follow_up(
            &mut state,
            &pending("four"),
            TurnEndReason::Completed,
            false
        ),
        TodoFollowUp::Stop {
            notice: format!("todo.follow_up_limit pokes={TODO_FOLLOW_UP_LIMIT}")
        }
    );
    assert_eq!(state, after_three);
}

#[test]
fn a_user_turn_resets_the_cycle() {
    let mut state = TodoFollowUpState::default();
    let todos = pending("one");
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &todos,
        TurnEndReason::Completed,
        true
    )));
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &todos,
        TurnEndReason::Completed,
        true
    )));
}

#[test]
fn a_non_completed_outcome_clears_the_cycle() {
    let mut state = TodoFollowUpState::default();
    let todos = pending("one");
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &todos,
        TurnEndReason::Completed,
        true
    )));
    assert_eq!(
        decide_follow_up(&mut state, &todos, TurnEndReason::Failed, false),
        TodoFollowUp::None
    );
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &todos,
        TurnEndReason::Completed,
        false
    )));
    for outcome in [
        TurnEndReason::Cancelled,
        TurnEndReason::Forked,
        TurnEndReason::BudgetExceeded,
    ] {
        assert_eq!(
            decide_follow_up(&mut state, &todos, outcome, false),
            TodoFollowUp::None
        );
    }
}

#[test]
fn an_empty_active_list_clears_the_cycle() {
    let mut state = TodoFollowUpState::default();
    let done = list(vec![item("one", TodoStatus::Completed)]);
    assert_eq!(
        decide_follow_up(&mut state, &done, TurnEndReason::Completed, true),
        TodoFollowUp::None
    );
    assert!(is_poke(&decide_follow_up(
        &mut state,
        &pending("one"),
        TurnEndReason::Completed,
        false,
    )));
}

#[test]
fn the_poke_text_names_the_active_count() {
    let mut state = TodoFollowUpState::default();
    let two = list(vec![
        item("one", TodoStatus::Pending),
        item("two", TodoStatus::InProgress),
        item("done", TodoStatus::Cancelled),
    ]);
    assert_eq!(
        decide_follow_up(&mut state, &two, TurnEndReason::Completed, true),
        TodoFollowUp::Poke {
            message:
                "[auto] You have 2 incomplete todos. Continue working, or update the todo tool."
                    .into()
        }
    );
}

#[test]
fn the_active_fingerprint_ignores_completed_items_but_is_order_sensitive() {
    let base = list(vec![
        item("one", TodoStatus::Pending),
        item("two", TodoStatus::InProgress),
        item("done", TodoStatus::Completed),
    ]);
    assert_eq!(
        active_fingerprint(&base),
        todo_fingerprint(&[
            item("one", TodoStatus::Pending),
            item("two", TodoStatus::InProgress),
        ])
    );
    assert_ne!(
        active_fingerprint(&base),
        active_fingerprint(&list(vec![
            item("two", TodoStatus::InProgress),
            item("one", TodoStatus::Pending),
            item("done", TodoStatus::Completed),
        ]))
    );
    assert_ne!(
        active_fingerprint(&base),
        active_fingerprint(&list(vec![
            item("one", TodoStatus::InProgress),
            item("two", TodoStatus::InProgress),
        ]))
    );
}
