#![allow(dead_code, unused_imports)]
//! Connect-stream regressions: the fallback attach, connection and replay
//! notes, manual reconnect, and the submit path.
//!
//! These drive the real interactive loop against the in-process fake daemon.
//! Time is paused and every wait advances the clock conditionally.

use crate::support;

use std::collections::BTreeSet;
use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_client::ResumeStatus;
use rsia_tui::DrawMode;

use support::fake_daemon::{
    fake_failed_then_recover, fake_failing_turn, fake_reconnecting_forever, fake_replay_from_one,
    fake_slow_turn, fake_without_ui_page,
};
use support::harness::{Harness, Recorded};

/// The `replaying applied` values visible in any status row.
fn replay_counts(frames: &[Recorded]) -> BTreeSet<u64> {
    frames
        .iter()
        .filter_map(|frame| {
            let start = frame.text.find("replaying ")? + "replaying ".len();
            let applied: String = frame.text[start..]
                .chars()
                .take_while(char::is_ascii_digit)
                .collect();
            applied.parse().ok()
        })
        .collect()
}

// -- C1 --------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn a_fallback_attach_that_replayed_nothing_goes_idle() {
    let mut harness = Harness::new(fake_without_ui_page(), 80, 24);
    // A keystroke produces the first frame; a headless loop otherwise draws
    // only when something changes.
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draws(1).await;
    harness.run_until_quiet().await;

    // Let the replay watch, status, and any catch-up settle before timing.
    for _ in 0..5 {
        tokio::time::advance(Duration::from_millis(20)).await;
        harness.run_until_quiet().await;
    }
    let draws = harness.draws();
    assert_eq!(
        harness.daemon.attach_requests(),
        1,
        "the fallback attach is a single plain attach"
    );
    assert!(
        !harness.last_frame().contains("replaying"),
        "an empty fallback attach must not pretend to replay"
    );

    // An idle loop parks; a phantom replay would draw a full frame every 50ms.
    for _ in 0..20 {
        tokio::time::advance(Duration::from_millis(50)).await;
        harness.run_until_quiet().await;
    }
    assert_eq!(
        harness.draws(),
        draws,
        "an idle fallback attach drew {} extra frames; last={:?}",
        harness.draws() - draws,
        harness.last_frame()
    );
    assert!(
        harness
            .snapshot()
            .iter()
            .all(|frame| frame.mode == DrawMode::Full),
        "no status-only frame is expected from an idle fallback"
    );
    harness.close_input();
}

// -- I3 --------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn replay_progress_advances_in_the_status_note() {
    let mut harness = Harness::new(fake_replay_from_one(200), 80, 24);
    harness
        .wait_until("the first replaying note", |frames, _| {
            replay_counts(frames).iter().any(|applied| *applied < 200)
        })
        .await;

    harness
        .wait_until("the replaying note to advance", |frames, _| {
            replay_counts(frames).len() >= 2
        })
        .await;

    let counts = replay_counts(&harness.snapshot());
    assert!(
        counts.iter().any(|applied| *applied > 0),
        "the replay note must report applied events: {counts:?}"
    );
    let frame = harness
        .snapshot()
        .into_iter()
        .find(|frame| frame.text.contains("replaying "))
        .expect("a replaying frame");
    assert!(
        frame.text.contains("/200"),
        "the note must name the replay target: {:?}",
        frame.text
    );
    harness.close_input();
}

// -- I2 --------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn ctrl_r_reconnects_after_the_budget_is_exhausted() {
    // Six seconds live makes the first connection stable, so both the auto
    // episode and the manual reconnect start at attempt 1. Six refused
    // attaches exhaust the auto budget and park the driver in `Failed`.
    let mut harness = Harness::new(fake_failed_then_recover(Duration::from_secs(6), 6), 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draws(1).await;

    harness
        .wait_until("a failed connection with its reason", |frames, daemon| {
            daemon.attach_requests() >= 7
                && frames.last().is_some_and(|frame| {
                    matches!(frame.connection, ResumeStatus::Failed { .. })
                        && frame.text.contains("disconnected")
                })
        })
        .await;

    let attaches = harness.daemon.attach_requests();
    // Move the clock past the recorded failure instant: the driver treats a
    // reconnect requested at the same paused instant as still part of the
    // failed episode (rule 14).
    tokio::time::advance(Duration::from_secs(1)).await;
    harness.push_key(KeyCode::Char('r'), KeyModifiers::CONTROL);
    let mut attached = false;
    for _ in 0..40_000 {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
        let frames = harness.snapshot();
        if harness.daemon.attach_requests() > attaches
            && frames
                .last()
                .is_some_and(|frame| frame.connection == ResumeStatus::Attached)
        {
            attached = true;
            break;
        }
        tokio::time::advance(Duration::from_millis(10)).await;
    }
    let frames = harness.snapshot();
    assert!(
        attached,
        "manual reconnect did not attach: attaches {} -> {}, last={:?}",
        attaches,
        harness.daemon.attach_requests(),
        frames.last().map(|frame| (&frame.connection, &frame.text))
    );

    assert!(
        harness.daemon.attach_requests() > attaches,
        "Ctrl-R must start a new attach after `Failed`"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ctrl_r_is_ignored_while_attached() {
    let mut harness = Harness::new(fake_slow_turn(Duration::from_millis(50)), 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draws(1).await;
    let attaches = harness.daemon.attach_requests();

    harness.push_key(KeyCode::Char('r'), KeyModifiers::CONTROL);
    tokio::time::advance(Duration::from_secs(1)).await;
    harness.run_until_quiet().await;

    assert_eq!(
        harness.daemon.attach_requests(),
        attaches,
        "Ctrl-R while Attached must not reconnect"
    );
    harness.close_input();
}

// -- I4 --------------------------------------------------------------------

#[tokio::test(start_paused = true)]
async fn enter_submits_once_and_clears_the_editor() {
    let mut harness = Harness::new(fake_slow_turn(Duration::from_millis(100)), 80, 24);
    for character in "hi".chars() {
        harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness
        .wait_until("the first turn.start", |_, daemon| {
            daemon.turn_requests().len() == 1
        })
        .await;
    let requests = harness.daemon.turn_requests();
    assert_eq!(requests[0].text, "hi");
    assert!(
        requests[0].idempotency_key.is_some(),
        "every turn.start carries an idempotency key"
    );
    assert!(
        requests[0].message_id.is_some(),
        "the client generates the user message id"
    );

    // A second Enter while the request is in flight must send nothing.
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    tokio::time::advance(Duration::from_millis(20)).await;
    harness.run_until_quiet().await;
    assert_eq!(
        harness.daemon.turn_requests().len(),
        1,
        "a second Enter while pending must not enqueue another turn"
    );

    harness
        .wait_until("the editor to clear on success", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.draft.is_empty() && frame.text.contains("hi"))
        })
        .await;
    assert_eq!(harness.daemon.turn_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_submitted_message_appears_once_from_message_created() {
    let mut harness = Harness::new(fake_slow_turn(Duration::from_millis(100)), 80, 24);
    for character in "hi".chars() {
        harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness
        .wait_until("the server echo", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.draft.is_empty()
                    && frame
                        .text
                        .lines()
                        .filter(|line| line.trim() == "hi")
                        .count()
                        == 1
            })
        })
        .await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert!(!frame.text.contains("!local:user"), "no local echo node");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_submit_keeps_the_draft_and_shows_a_note() {
    let mut harness = Harness::new(fake_failing_turn(), 80, 24);
    for character in "hi".chars() {
        harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness
        .wait_until("a submit failure", |frames, daemon| {
            daemon.turn_requests().len() == 1
                && frames.last().is_some_and(|frame| {
                    frame.draft == "hi" && frame.text.contains("submit failed: turn rejected")
                })
        })
        .await;

    assert_eq!(harness.daemon.turn_requests().len(), 1);
    assert!(
        !harness.last_frame().contains("server error"),
        "the full error must not become a transcript card"
    );
    assert_eq!(
        harness.snapshot().last().expect("a frame").draft,
        "hi",
        "a failed submit must leave the draft intact"
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_success_after_more_typing_only_removes_the_submitted_prefix() {
    let mut harness = Harness::new(fake_slow_turn(Duration::from_millis(100)), 80, 24);
    for character in "hi".chars() {
        harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;

    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);
    harness
        .wait_until("the turn to be sent", |_, daemon| {
            daemon.turn_requests().len() == 1
        })
        .await;
    // Type while the request is in flight.
    harness.push_key(KeyCode::Char('!'), KeyModifiers::NONE);
    harness
        .wait_until("the editor to keep only the new text", |frames, _| {
            frames.last().is_some_and(|frame| frame.draft == "!")
        })
        .await;
    assert_eq!(harness.daemon.turn_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_reconnect_status_change_writes_no_note() {
    let mut harness = Harness::new(fake_reconnecting_forever(), 80, 24);
    harness
        .wait_until("a reconnecting frame", |frames, _| {
            frames
                .iter()
                .any(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. }))
        })
        .await;
    let reconnecting: Vec<_> = harness
        .snapshot()
        .into_iter()
        .filter(|frame| matches!(frame.connection, ResumeStatus::Reconnecting { .. }))
        .collect();
    assert!(
        reconnecting.iter().all(|frame| frame.status_note.is_none()),
        "the connection fact lives in the status segment only: {:?}",
        reconnecting
            .iter()
            .filter_map(|frame| frame.status_note.clone())
            .collect::<Vec<_>>()
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac13_the_replay_mirror_clears_when_the_replay_ends() {
    let mut harness = Harness::new(fake_replay_from_one(20), 80, 24);
    harness
        .wait_until("a replaying frame", |frames, _| {
            frames
                .iter()
                .any(|frame| frame.replay.is_some() && frame.text.contains("replaying "))
        })
        .await;
    harness
        .wait_until("the replay to end", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.replay.is_none() && !frame.text.contains("replaying "))
        })
        .await;
    harness.close_input();
}
