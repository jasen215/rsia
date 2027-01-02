#![allow(dead_code, unused_imports)]
//! First-page prefetch and Alt+P history paging (spec 60.8 §3.8).

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{SessionId, SessionSummary, Timestamp};
use support::fake_daemon::{fake_paged, fake_paged_then_failing};
use support::harness::Harness;

/// A page of `count` sessions, each with a turn count that identifies it.
fn sessions(
    count: usize,
    agent_id: &rsia_protocol::AgentId,
    workspace: &str,
) -> Vec<SessionSummary> {
    (0..count)
        .map(|index| SessionSummary {
            session_id: SessionId::parse(&format!("01JCE7Y8Z6QK4M2N8V3T5B9X{index:02}"))
                .expect("fixture session id"),
            agent_id: agent_id.clone(),
            workspace_id: workspace.to_string(),
            created_at: Timestamp::from_millis(0),
            last_seq: 0,
            turn_count: 1000 + index as u32,
            archived: false,
            origin: None,
            security_profile: None,
        })
        .collect()
}

#[tokio::test(start_paused = true)]
async fn a_two_thousand_event_session_makes_at_most_two_page_requests() {
    let mut harness = Harness::new(fake_paged(2000), 80, 24);
    harness
        .wait_until("the prefetched page", |frames, daemon| {
            daemon.ui_page_requests() == 2
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.nodes.len() == 250)
        })
        .await;
    assert_eq!(harness.daemon.ui_page_requests(), 2);
    let page = harness.last_page().expect("a frame");
    assert_eq!(
        page.nodes.len(),
        250,
        "50 first-page nodes plus one prefetch"
    );
    assert_eq!(page.nodes.first().expect("nodes").seq, 1751);
}

#[tokio::test(start_paused = true)]
async fn alt_p_loads_one_page_and_merges_without_duplicates() {
    let mut harness = Harness::new(fake_paged(2000), 80, 24);
    harness.run_until_quiet().await;
    harness.press(KeyCode::Char('p'), KeyModifiers::ALT).await;
    harness
        .wait_until("the older page", |frames, daemon| {
            daemon.ui_page_requests() == 3
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.nodes.len() == 450)
        })
        .await;
    harness.run_until_quiet().await;

    let page = harness.last_page().expect("a frame");
    assert_eq!(page.nodes.len(), 450);
    assert_eq!(page.nodes.first().expect("nodes").seq, 1551);
    let unique: std::collections::BTreeSet<_> =
        page.nodes.iter().map(|node| node.id.0.clone()).collect();
    assert_eq!(unique.len(), page.nodes.len(), "no duplicate node ids");
    assert!(
        page.nodes.windows(2).all(|pair| pair[0].seq <= pair[1].seq),
        "nodes stay ordered by seq"
    );
}

#[tokio::test(start_paused = true)]
async fn a_failed_older_page_keeps_nodes_and_shows_load_older_failed() {
    let mut harness = Harness::new(fake_paged_then_failing(2000), 80, 24);
    harness
        .wait_until("the prefetched page", |frames, daemon| {
            daemon.ui_page_requests() == 2
                && frames
                    .last()
                    .is_some_and(|frame| frame.page.nodes.len() == 250)
        })
        .await;
    let before = harness.last_page().expect("a frame").nodes.len();

    harness.press(KeyCode::Char('p'), KeyModifiers::ALT).await;
    harness
        .wait_until("the older-page failure", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("load older failed"))
        })
        .await;
    let page = harness.last_page().expect("a frame");
    assert_eq!(page.nodes.len(), before, "the retained nodes stay");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_resume_panel_slides_its_window_and_shows_the_position() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let agent_id = daemon.agent_id();
    let workspace = daemon.workspace_id().to_string();
    let daemon = daemon.with_sessions(sessions(20, &agent_id, &workspace));
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the first picker frame", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_open
                    && frame.text.contains("--- sessions ")
                    && frame.text.contains("1000 turns")
            })
        })
        .await;
    for _ in 0..13 {
        harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    }
    harness
        .wait_until("the slid window", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_selected == 13
                    && frame.text.contains("14/20")
                    && !frame.text.contains("1000 turns")
                    && frame.text.contains("1013 turns")
            })
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_load_more_marker_stays_visible_on_a_long_list() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let agent_id = daemon.agent_id();
    let workspace = daemon.workspace_id().to_string();
    // One page of 50 of 51 sessions leaves `has_more` true; the second page
    // request fails so the failed marker is exercised too.
    let daemon = daemon
        .with_sessions(sessions(51, &agent_id, &workspace))
        .with_session_page(50)
        .with_session_list_failure(2);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/resume").await;
    harness.enter().await;
    harness
        .wait_until("the long picker page", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_open && frame.text.contains("load more") && frame.text.contains("1/50")
            })
        })
        .await;
    assert_marker_above_the_hint(&harness.last_frame(), "load more");

    for _ in 0..50 {
        harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    }
    harness
        .wait_until("the failed load-more marker", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.picker_selected == 49
                    && frame.text.contains("load more failed")
                    && frame.text.contains("50/50")
            })
        })
        .await;
    assert_marker_above_the_hint(&harness.last_frame(), "load more failed");
    harness.close_input();
}

/// Asserts the marker is the row directly above the hint and the panel fills
/// its 60% cap (14 rows at 24 terminal rows).
fn assert_marker_above_the_hint(frame: &str, marker: &str) {
    let lines: Vec<&str> = frame.lines().collect();
    let title = lines
        .iter()
        .position(|line| line.starts_with("--- sessions "))
        .expect("the sessions title rule");
    let hint = lines
        .iter()
        .position(|line| line.contains("up/down move"))
        .expect("the picker hint");
    assert_eq!(hint - title + 1, 14, "the panel caps at 60% of 24 rows");
    assert!(
        lines[hint - 1].contains(marker),
        "the marker sits directly above the hint: {:?}",
        lines[hint - 1]
    );
}
