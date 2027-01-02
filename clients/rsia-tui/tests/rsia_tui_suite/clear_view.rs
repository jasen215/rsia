#![allow(dead_code, unused_imports)]
//! Ctrl+L clears the viewport without touching state or the daemon.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn ctrl_l_redraws_without_changing_page_draft_or_requests() {
    let mut harness = Harness::active_turn_with_draft(80, 24, "keep");
    harness.run_until_draw().await;
    let page = harness.last_page().unwrap();
    let draft = harness
        .snapshot()
        .last()
        .map(|frame| frame.draft.clone())
        .unwrap();
    let page_requests = harness.daemon.ui_page_requests();
    let turn_requests = harness.daemon.turn_requests().len();
    let cancels = harness.daemon.cancel_requests();

    harness.push_key(KeyCode::Char('l'), KeyModifiers::CONTROL);
    harness.run_until_quiet().await;

    assert_eq!(harness.last_page().unwrap(), page);
    assert_eq!(
        harness
            .snapshot()
            .last()
            .map(|frame| frame.draft.clone())
            .unwrap(),
        draft
    );
    assert_eq!(harness.daemon.ui_page_requests(), page_requests);
    assert_eq!(harness.daemon.turn_requests().len(), turn_requests);
    assert_eq!(harness.daemon.cancel_requests(), cancels);
    harness.close_input();
}
