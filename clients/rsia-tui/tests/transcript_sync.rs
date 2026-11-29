//! Transcript rebuild and submit recovery across a reconnect (spec 60.8).

mod support;

use crossterm::event::{KeyCode, KeyModifiers};
use support::fake_daemon::{fake_drop_after_turn_start, fake_resync_replay};
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn a_resync_rebuild_drops_a_page_only_node() {
    let mut harness = Harness::new(fake_resync_replay(3), 80, 24);
    harness.push_key(KeyCode::Char('x'), KeyModifiers::NONE);
    harness.run_until_draws(1).await;
    harness
        .wait_until("the resync replay", |frames, daemon| {
            daemon.attach_requests() >= 3
                && frames.last().is_some_and(|frame| {
                    frame.page.nodes.len() == 3 && !frame.text.contains("stale page node")
                })
        })
        .await;
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert!(
        !frame.text.contains("stale page node"),
        "the page was replaced by the replay: {}",
        frame.text
    );
    assert_eq!(
        frame.page.nodes.len(),
        3,
        "only replayed messages remain: {:?}",
        frame
            .page
            .nodes
            .iter()
            .map(|node| node.id.0.clone())
            .collect::<Vec<_>>()
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_sent_submit_survives_a_drop_and_appears_once() {
    let mut harness = Harness::new(fake_drop_after_turn_start(), 80, 24);
    for character in "hi".chars() {
        harness.push_key(KeyCode::Char(character), KeyModifiers::NONE);
    }
    harness.run_until_quiet().await;
    harness.push_key(KeyCode::Enter, KeyModifiers::NONE);

    harness
        .wait_until("the resent submit", |frames, daemon| {
            daemon.turn_requests().len() == 2
                && frames.last().is_some_and(|frame| {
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
    let requests = harness.daemon.turn_requests();
    assert_eq!(
        requests[0].idempotency_key, requests[1].idempotency_key,
        "the resend carries the same key"
    );
    assert_eq!(requests[0].message_id, requests[1].message_id);
    harness.close_input();
}

#[test]
fn an_approval_control_frame_updates_facts_without_moving_the_watermark() {
    use rsia_protocol::{EventId, NotificationEnvelope, SessionId, Timestamp};
    use rsia_tui::{Projection, Step};
    use serde_json::json;

    let session = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("fixture session id");
    let envelope = |seq: u64, method: &str, payload: serde_json::Value| {
        NotificationEnvelope::session(
            method,
            "2026-11-05",
            EventId::new(),
            session,
            seq,
            Timestamp::from_millis(0),
            payload,
        )
    };

    let mut projection = Projection::new();
    let mut state = support::view();
    assert_eq!(state.page.last_seq, 0);

    let requested = envelope(
        9,
        "approval.requested",
        json!({
            "approval_id": "a",
            "kind": "tool",
            "tool_id": "shell",
            "turn_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1D",
            "summary": "run rm",
            "deadline": 0
        }),
    );
    assert_eq!(projection.apply(&mut state, &requested), Step::Applied);
    assert!(
        state.page.facts.pending_interaction.is_some(),
        "the approval fact is applied"
    );
    assert_eq!(
        state.page.last_seq, 0,
        "an approval control frame never moves the watermark"
    );

    let decided = envelope(
        9,
        "approval.decided",
        json!({"approval_id": "a", "decision": "allow", "decided_by": "user"}),
    );
    assert_eq!(projection.apply(&mut state, &decided), Step::Applied);
    assert!(
        state.page.facts.pending_interaction.is_none(),
        "the decision clears the pending fact"
    );
    assert_eq!(state.page.last_seq, 0);
}
