#![allow(dead_code, unused_imports)]
//! A session switch drops the old session's model override (spec 60.19).

use crate::support;

use crossterm::event::KeyModifiers;
use rsia_protocol::{EventId, NotificationEnvelope, Timestamp};
use rsia_tui::stream::EventQueue;
use tokio::sync::mpsc;

use support::fake_daemon::fake_with_page;
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn switching_sessions_clears_the_override_until_replay() {
    let (tx, rx) = mpsc::channel(8);
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_created_session();
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    let first = harness.daemon.session_id();
    tx.send(NotificationEnvelope::session(
        "session.model",
        "1.0",
        EventId::new(),
        first,
        50,
        Timestamp::from_millis(0),
        serde_json::json!({"provider_id": "p", "model": "m2"}),
    ))
    .await
    .expect("queue accepts");
    harness
        .wait_until("the override frame", |frames, _| {
            frames.last().and_then(|frame| frame.session_model.clone())
                == Some(("p".to_string(), "m2".to_string()))
        })
        .await;

    harness.type_text("/new").await;
    harness
        .press(crossterm::event::KeyCode::Enter, KeyModifiers::NONE)
        .await;
    harness
        .wait_until("the switched session", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.page.session_id != first)
        })
        .await;
    assert_eq!(
        harness
            .snapshot()
            .last()
            .expect("the switched frame")
            .session_model,
        None
    );
    harness.close_input();
}
