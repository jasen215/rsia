#![allow(dead_code, unused_imports)]
//! The bounded local queue and cooperative batching (spec 60).

use rsia_protocol::{EventId, SessionId, Timestamp};
use rsia_tui::stream::EventQueue;
use tokio::sync::mpsc;

fn queue_with(count: usize) -> EventQueue {
    let (tx, rx) = mpsc::channel(4096);
    for index in 0..count {
        tx.try_send(rsia_protocol::NotificationEnvelope::session(
            "turn.started",
            "1.0",
            EventId::new(),
            SessionId::new(),
            index as u64 + 1,
            Timestamp::from_millis(0),
            serde_json::json!({}),
        ))
        .expect("capacity");
    }
    EventQueue::from_receiver(rx)
}

#[tokio::test]
async fn a_burst_is_bounded_to_64_events() {
    let mut queue = queue_with(200);
    let batch = queue.next_batch().await.expect("batch");
    assert!(batch.len() <= 64);
    assert_eq!(queue.depth(), 200 - batch.len());
}

#[tokio::test]
async fn above_512_queued_the_client_is_catching_up() {
    let queue = queue_with(600);
    assert!(queue.catching_up());
}
