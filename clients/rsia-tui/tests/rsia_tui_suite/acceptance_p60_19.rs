#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.19: Enter sets a session-scoped model override,
//! `s` keeps the 60.17 deployment-default write.

use crate::support;

use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{EventId, ModelSourceView, NotificationEnvelope, Timestamp};
use rsia_tui::DefaultModelWriter;
use rsia_tui::stream::EventQueue;
use serde_json::{Value, json};
use support::fake_daemon::FakeDaemon;
use support::fake_daemon::fake_with_page;
use support::harness::Harness;
use tokio::sync::mpsc;

struct RecordingWriter {
    calls: Mutex<Vec<(String, String)>>,
    result: Mutex<Result<String, String>>,
}

impl RecordingWriter {
    fn ok(content: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            result: Mutex::new(Ok(content.to_string())),
        })
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }
}

impl DefaultModelWriter for RecordingWriter {
    fn prepare(&self, provider_id: &str, model: &str) -> Result<String, String> {
        self.calls
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .push((provider_id.into(), model.into()));
        self.result
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }
}

fn catalogue(current: (&str, &str)) -> Value {
    let choice = |provider: &str, model: &str| {
        json!({
            "provider_id": provider, "model": model, "context_window": 1, "max_output_tokens": 1
        })
    };
    json!({
        "source": "deployment_default",
        "current": choice(current.0, current.1),
        "choices": [choice("p", "m1"), choice("p", "m2")]
    })
}

async fn open(
    daemon: (rsia_tui::SessionFactory, FakeDaemon),
    writer: Option<Arc<RecordingWriter>>,
) -> Harness {
    let mut harness = match writer {
        Some(writer) => Harness::with_default_writer(
            daemon,
            80,
            24,
            Arc::clone(&writer) as Arc<dyn DefaultModelWriter>,
        ),
        None => Harness::with_daemon(daemon.0, daemon.1, 80, 24),
    };
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    harness
}

async fn enter(harness: &mut Harness) {
    harness.press(KeyCode::Enter, KeyModifiers::NONE).await;
}

async fn set_default(harness: &mut Harness) {
    harness.press(KeyCode::Char('s'), KeyModifiers::NONE).await;
}

#[tokio::test(start_paused = true)]
async fn enter_sends_one_session_model_and_no_apply() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("unused");
    let mut harness = open(
        (factory, daemon.with_models(catalogue(("p", "m1")))),
        Some(Arc::clone(&writer)),
    )
    .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    enter(&mut harness).await;
    harness
        .wait_until("one session.model", |_, daemon| {
            daemon.session_model_requests().len() == 1
        })
        .await;
    let requests = harness.daemon.session_model_requests();
    assert_eq!(requests[0]["provider_id"], json!("p"));
    assert_eq!(requests[0]["model"], json!("m2"));
    assert!(harness.daemon.apply_requests().is_empty());
    assert!(writer.calls().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn s_still_sends_one_apply_and_no_session_model() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("prepared-content");
    let mut harness = open(
        (factory, daemon.with_models(catalogue(("p", "m1")))),
        Some(Arc::clone(&writer)),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("one apply", |_, daemon| daemon.apply_requests().len() == 1)
        .await;
    assert_eq!(writer.calls(), vec![("p".to_string(), "m1".to_string())]);
    assert!(harness.daemon.session_model_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_on_a_pinned_catalog_refuses_without_a_request() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = open(
        (
            factory,
            daemon.with_models(json!({"source": "agent_pinned", "current": null, "choices": []})),
        ),
        Some(RecordingWriter::ok("unused")),
    )
    .await;
    enter(&mut harness).await;
    harness
        .wait_until("the refusal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model is pinned by the agent binding"))
        })
        .await;
    assert!(harness.daemon.session_model_requests().is_empty());
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn enter_on_the_deployment_pair_shows_the_default_notice() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue(("p", "m1")))
        .with_session_model(ModelSourceView::DeploymentDefault);
    let mut harness = open((factory, daemon), None).await;
    enter(&mut harness).await;
    harness
        .wait_until("the default notice", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("Model → deployment default"))
        })
        .await;
    assert_eq!(harness.snapshot().last().unwrap().session_model, None);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_status_bar_changes_before_the_next_turn() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue(("p", "m1")))
        .with_session_model(ModelSourceView::SessionOverride);
    let mut harness = open((factory, daemon), None).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    enter(&mut harness).await;
    harness
        .wait_until("the override pair", |frames, _| {
            frames.last().and_then(|frame| frame.session_model.clone())
                == Some(("p".into(), "m2".into()))
        })
        .await;
    assert!(
        harness.last_frame().contains("m2"),
        "the status bar shows the override id"
    );
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_session_model_request_keeps_the_previous_model_displayed() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue(("p", "m1")))
        .with_session_model(ModelSourceView::SessionOverride);
    let mut harness = open((factory, daemon), None).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    enter(&mut harness).await;
    harness
        .wait_until("the first pair", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.session_model.is_some())
        })
        .await;
    let before = harness.snapshot().last().unwrap().session_model.clone();
    harness
        .daemon
        .set_session_model_error(rsia_protocol::ErrorCode::Validation_);
    // The open command keeps the typed line, so clear it before retyping.
    for _ in 0.."/model".len() {
        harness.press(KeyCode::Backspace, KeyModifiers::NONE).await;
    }
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the reopened picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    enter(&mut harness).await;
    harness
        .wait_until("the failure note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .status_note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("model switch failed"))
            })
        })
        .await;
    assert_eq!(harness.snapshot().last().unwrap().session_model, before);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn another_client_derives_the_same_state_from_the_event() {
    let (factory, daemon) = fake_with_page(0);
    let session = daemon.session_id();
    let (tx, rx) = mpsc::channel(8);
    let mut harness = Harness::with_queue(
        factory,
        daemon.with_models(catalogue(("p", "m1"))),
        80,
        24,
        EventQueue::from_receiver(rx),
    );
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the opened picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    tx.send(NotificationEnvelope::session(
        "session.model",
        "1.0",
        EventId::new(),
        session,
        3,
        Timestamp::from_millis(0),
        json!({"provider_id": "p", "model": "m2"}),
    ))
    .await
    .expect("the queue accepts");
    harness
        .wait_until("the event-derived title", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("models (session override)"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_empty_catalog_enter_sends_nothing() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = open(
        (
            factory,
            daemon.with_models(
                json!({"source": "deployment_default", "current": null, "choices": []}),
            ),
        ),
        None,
    )
    .await;
    enter(&mut harness).await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames.last().is_some_and(|frame| !frame.model_picker_open)
        })
        .await;
    assert!(harness.daemon.session_model_requests().is_empty());
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn no_secret_reference_appears() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue(("p", "m1")))
        .with_session_model(ModelSourceView::SessionOverride);
    let mut harness = open((factory, daemon), None).await;
    harness.press(KeyCode::Down, KeyModifiers::NONE).await;
    enter(&mut harness).await;
    harness
        .wait_until("the override pair", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.session_model.is_some())
        })
        .await;
    assert!(!harness.last_frame().contains("secret_ref"));
    assert!(!harness.last_frame().contains("ALPHA_KEY"));
    harness.close_input();
}
