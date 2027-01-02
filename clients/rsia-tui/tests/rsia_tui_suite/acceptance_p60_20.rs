#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.20: `/effort` sets a session-scoped reasoning
//! effort, the picker lists only supported levels, and Enter writes nothing
//! outside the event log.

use crate::support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{EffortSourceView, ErrorCode, EventId, NotificationEnvelope, Timestamp};
use rsia_tui::stream::EventQueue;
use serde_json::{Value, json};
use support::fake_daemon::fake_with_page;
use support::harness::Harness;
use tokio::sync::mpsc;

/// One catalogue whose current choice declares `supported`.
fn catalogue(effort: &str, supported: &[&str]) -> Value {
    let choice = |provider: &str, model: &str, effort: &str, supported: &[&str]| {
        json!({
            "provider_id": provider,
            "model": model,
            "context_window": 1,
            "max_output_tokens": 1,
            "effort": effort,
            "supported": supported,
        })
    };
    json!({
        "source": "deployment_default",
        "current": choice("p", "m1", effort, supported),
        "choices": [choice("p", "m1", effort, supported)],
    })
}

/// Starts the loop over the fixture catalogue and page model.
async fn open(effort: &str, supported: &[&str], source: &str) -> Harness {
    let (factory, daemon) = fake_with_page(0);
    let mut catalog = catalogue(effort, supported);
    catalog["source"] = json!(source);
    let daemon = daemon
        .with_models(catalog)
        .with_page_model("p", "m1", Some(effort));
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness
}

/// Types `/effort` and waits for the picker.
async fn open_effort(harness: &mut Harness) {
    harness.type_text("/effort").await;
    harness.enter().await;
    harness
        .wait_until("the effort picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.effort_picker_open)
        })
        .await;
}

#[tokio::test(start_paused = true)]
async fn enter_sends_one_session_effort_and_no_apply() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    // The current level is `low`; one Down moves to `high`.
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("one session.effort", |_, daemon| {
            daemon.session_effort_requests().len() == 1
        })
        .await;
    assert_eq!(
        harness.daemon.session_effort_requests()[0]["effort"],
        json!("high")
    );
    assert!(harness.daemon.apply_requests().is_empty());
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_twice_sends_one_request() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("one session.effort", |_, daemon| {
            daemon.session_effort_requests().len() == 1
        })
        .await;
    harness.enter().await;
    harness.run_until_quiet().await;
    assert_eq!(harness.daemon.session_effort_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_declared_supported_list_limits_the_rows() {
    let mut harness = open("low", &["off", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    let text = harness.last_frame();
    assert!(text.contains("effort (model default)"), "{text}");
    assert!(text.contains("off"), "{text}");
    assert!(text.contains("high"), "{text}");
    assert!(!text.contains("medium"), "{text}");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_absent_supported_list_shows_all_four_levels() {
    let mut harness = open("low", &[], "deployment_default").await;
    open_effort(&mut harness).await;
    let text = harness.last_frame();
    assert!(text.contains("off"), "{text}");
    assert!(text.contains("medium"), "{text}");
    assert!(text.contains("high"), "{text}");
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_status_bar_changes_before_the_next_turn() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the override effort", |frames, _| {
            frames.last().and_then(|frame| frame.effort.clone()) == Some("high".to_string())
        })
        .await;
    assert!(harness.last_frame().contains("m1[high]"));
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn selecting_the_default_clears_the_override_display() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    harness
        .daemon
        .set_session_effort_source(EffortSourceView::SessionOverride);
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the override effort", |frames, _| {
            frames.last().and_then(|frame| frame.effort.clone()) == Some("high".to_string())
        })
        .await;

    // The daemon now reports the model default, as it does when the picked
    // level equals the model's own default.
    harness
        .daemon
        .set_session_effort_source(EffortSourceView::ModelDefault);
    open_effort(&mut harness).await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the cleared display", |frames, daemon| {
            daemon.session_effort_requests().len() == 2
                && frames.last().is_some_and(|frame| frame.effort.is_none())
        })
        .await;
    assert!(harness.last_frame().contains("m1[low]"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_session_effort_request_keeps_the_previous_display() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the override effort", |frames, _| {
            frames.last().and_then(|frame| frame.effort.clone()) == Some("high".to_string())
        })
        .await;

    harness
        .daemon
        .set_session_effort_error(ErrorCode::Validation_);
    open_effort(&mut harness).await;
    harness.press(KeyCode::Up, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .status_note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("effort switch failed"))
            })
        })
        .await;
    assert_eq!(
        harness.snapshot().last().expect("a frame").effort,
        Some("high".to_string())
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn pinned_sessions_may_set_an_effort() {
    let mut harness = open("low", &["off", "low", "high"], "agent_pinned").await;
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("one session.effort", |_, daemon| {
            daemon.session_effort_requests().len() == 1
        })
        .await;
    assert_eq!(
        harness.daemon.session_effort_requests()[0]["effort"],
        json!("high")
    );
    assert!(
        !harness
            .last_frame()
            .contains("model is pinned by the agent binding")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn another_client_derives_the_same_level_from_the_event() {
    let (factory, daemon) = fake_with_page(0);
    let session = daemon.session_id();
    let (tx, rx) = mpsc::channel(8);
    let daemon = daemon.with_page_model("p", "m1", Some("low"));
    let mut harness = Harness::with_queue(factory, daemon, 80, 24, EventQueue::from_receiver(rx));
    harness.run_until_quiet().await;
    tx.send(NotificationEnvelope::session(
        "session.effort",
        "1.0",
        EventId::new(),
        session,
        3,
        Timestamp::from_millis(0),
        json!({"effort": "high"}),
    ))
    .await
    .expect("the queue accepts");
    harness
        .wait_until("the event-derived effort", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("m1[high]"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn only_one_picker_layer_is_open() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert!(frame.effort_picker_open);
    assert!(!frame.model_picker_open);
    assert!(!frame.picker_open);
    assert!(!frame.panel_open);

    // Esc closes the effort list; `/model` then opens alone.
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.model_picker_open && !frame.effort_picker_open)
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn escape_closes_only_the_effort_picker() {
    let (factory, daemon) = fake_with_page(0);
    let text_daemon = daemon
        .with_models(catalogue("low", &["off", "low", "high"]))
        .with_page_model("p", "m1", Some("low"));
    let mut harness = Harness::with_daemon(factory, text_daemon, 80, 24);
    harness.run_until_quiet().await;
    open_effort(&mut harness).await;
    let requests = harness.daemon.config_models_requests();
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    let frame = harness.snapshot().last().expect("a frame").clone();
    assert!(!frame.effort_picker_open);
    assert!(!frame.text.contains("effort (model default)"));
    assert!(harness.daemon.session_effort_requests().is_empty());
    assert_eq!(harness.daemon.config_models_requests(), requests);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn no_secret_reference_appears() {
    let mut harness = open("low", &["off", "low", "high"], "deployment_default").await;
    open_effort(&mut harness).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    harness.enter().await;
    harness
        .wait_until("the override effort", |frames, _| {
            frames.last().and_then(|frame| frame.effort.clone()) == Some("high".to_string())
        })
        .await;
    let text = harness.last_frame();
    assert!(!text.contains("secret_ref"), "{text}");
    assert!(!text.contains("ALPHA_KEY"), "{text}");
    harness.close_input();
}
