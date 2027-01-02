#![allow(dead_code, unused_imports)]
//! The Escape ladder effects: cancel, clear, archive, and overlay close.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn running_with_a_draft_cancels_then_clears_and_archives() {
    let mut harness = Harness::active_turn_with_draft(80, 24, "keep me");
    harness.run_until_draw().await;
    assert!(harness.last_page().unwrap().facts.active_turn.is_some());
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.cancel_requests(), 1);
    assert!(harness.last_frame().contains("keep me"));
    harness
        .wait_until("the cancelled turn to finish", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.facts.active_turn.is_none())
        })
        .await;
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    tokio::time::advance(std::time::Duration::from_millis(20)).await;
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.cancel_requests(), 1, "no duplicate cancel");
    assert!(!harness.last_frame().contains("keep me"), "draft cleared");
    assert!(harness.last_frame().contains("> "));
    harness.push_key(KeyCode::Up, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(
        harness.last_frame().contains("keep me"),
        "Up recalls the draft"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn esc_closes_help_then_todo_and_never_exits() {
    let mut harness = Harness::first_page(80, 24);
    harness.push_key(KeyCode::Char('t'), KeyModifiers::CONTROL);
    harness.push_key(KeyCode::F(1), KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert!(harness.is_running());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn esc_cancels_a_turn_without_clearing_the_draft() {
    let mut harness = Harness::active_turn_with_draft(80, 24, "draft");
    harness.run_until_draw().await;
    harness.push_key(KeyCode::Esc, KeyModifiers::NONE);
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.cancel_requests(), 1);
    assert!(harness.last_frame().contains("draft"));
    harness.close_input();
}
