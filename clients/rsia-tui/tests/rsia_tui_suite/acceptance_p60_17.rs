#![allow(dead_code, unused_imports)]
//! Acceptance suite for p60.17: activating a model choice persists the
//! deployment default pair and publishes it with one `config.apply`.

use crate::support;

use std::sync::{Arc, Mutex};

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{ErrorCode, ModelChoiceView};
use rsia_tui::DefaultModelWriter;
use serde_json::{Value, json};
use support::fake_daemon::{FakeDaemon, fake_with_active_turn, fake_with_page};
use support::harness::Harness;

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

    fn err(reason: &str) -> Arc<Self> {
        Arc::new(Self {
            calls: Mutex::new(Vec::new()),
            result: Mutex::new(Err(reason.to_string())),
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

fn catalogue(source: &str) -> Value {
    json!({
        "source": source,
        "current": null,
        "choices": [{"provider_id": "a", "model": "a-1", "context_window": 1, "max_output_tokens": 1}]
    })
}

async fn open_model(
    daemon: (rsia_tui::SessionFactory, FakeDaemon),
    writer: Option<Arc<dyn DefaultModelWriter>>,
) -> Harness {
    let mut harness = match writer {
        Some(writer) => Harness::with_default_writer(daemon, 80, 24, writer),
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

async fn accept(harness: &mut Harness) {
    harness.press(KeyCode::Enter, KeyModifiers::NONE).await;
}

async fn set_default(harness: &mut Harness) {
    harness.press(KeyCode::Char('s'), KeyModifiers::NONE).await;
}

/// The transient status note of the newest frame.
fn last_note(harness: &Harness) -> String {
    harness
        .snapshot()
        .last()
        .and_then(|frame| frame.status_note.clone())
        .unwrap_or_default()
}

#[tokio::test(start_paused = true)]
async fn activation_of_a_pinned_catalog_refuses_without_a_write() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("unused");
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("agent_pinned"))),
        Some(writer.clone()),
    )
    .await;
    accept(&mut harness).await;
    harness
        .wait_until("the refusal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model is pinned by the agent binding"))
        })
        .await;
    assert!(writer.calls().is_empty());
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn set_default_on_a_pinned_catalog_refuses_without_a_write() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("unused");
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("agent_pinned"))),
        Some(writer.clone()),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the refusal", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model is pinned by the agent binding"))
        })
        .await;
    assert!(writer.calls().is_empty());
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn activation_publishes_one_apply_with_the_prepared_content() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("prepared-content");
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        Some(writer.clone()),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the success note", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("default model a/a-1; applies to the next turn")
            })
        })
        .await;
    assert_eq!(writer.calls(), vec![("a".to_string(), "a-1".to_string())]);
    assert_eq!(
        harness.daemon.apply_requests(),
        vec![json!({"content": "prepared-content"})]
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn one_activation_sends_exactly_one_apply() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("prepared-content");
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        Some(writer),
    )
    .await;
    set_default(&mut harness).await;
    set_default(&mut harness).await;
    harness
        .wait_until("one apply", |_, daemon| daemon.apply_requests().len() == 1)
        .await;
    assert_eq!(harness.daemon.apply_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_env_override_success_still_notes_the_override() {
    let (factory, daemon) = fake_with_page(0);
    let writer = RecordingWriter::ok("prepared-content");
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("env_override"))),
        Some(writer),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the env note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("RSIA_MODEL_* still overrides it"))
        })
        .await;
    assert_eq!(harness.daemon.apply_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn config_invalid_shows_an_error_note_and_sends_one_apply() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue("deployment_default"))
        .with_apply_error(ErrorCode::ConfigInvalid);
    let mut harness = open_model(
        (factory, daemon),
        Some(RecordingWriter::ok("prepared-content")),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the error note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model switch failed"))
        })
        .await;
    assert!(
        last_note(&harness).contains("model switch failed"),
        "{}",
        last_note(&harness)
    );
    assert_eq!(harness.daemon.apply_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn config_apply_failed_points_at_config_apply() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_models(catalogue("deployment_default"))
        .with_apply_error(ErrorCode::ConfigApplyFailed);
    let mut harness = open_model(
        (factory, daemon),
        Some(RecordingWriter::ok("prepared-content")),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the apply hint", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("rerun `rsia config apply`"))
        })
        .await;
    assert_eq!(
        last_note(&harness),
        "model switch failed: saved and applied differ; rerun `rsia config apply`"
    );
    assert_eq!(harness.daemon.apply_requests().len(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_writer_failure_sends_no_request() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        Some(RecordingWriter::err("config.toml is unreadable")),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the writer error", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame
                    .text
                    .contains("model switch failed: config.toml is unreadable")
            })
        })
        .await;
    assert_eq!(
        last_note(&harness),
        "model switch failed: config.toml is unreadable"
    );
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_missing_writer_reports_unavailable() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        None,
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model switch unavailable"))
        })
        .await;
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn activation_of_an_empty_catalog_writes_nothing() {
    let (factory, daemon) = fake_with_page(0);
    let daemon =
        daemon.with_models(json!({"source": "deployment_default", "current": null, "choices": []}));
    let mut harness = open_model((factory, daemon), Some(RecordingWriter::ok("unused"))).await;
    set_default(&mut harness).await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames.last().is_some_and(|frame| !frame.model_picker_open)
        })
        .await;
    assert!(harness.daemon.apply_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_active_turn_survives_the_switch() {
    let (factory, daemon) = fake_with_active_turn(0);
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        Some(RecordingWriter::ok("prepared-content")),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the success note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("default model a/a-1"))
        })
        .await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(last.page.facts.active_turn.is_some());
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn no_secret_reference_appears_in_the_frame() {
    let (factory, daemon) = fake_with_page(0);
    let mut harness = open_model(
        (factory, daemon.with_models(catalogue("deployment_default"))),
        Some(RecordingWriter::ok("prepared-content")),
    )
    .await;
    set_default(&mut harness).await;
    harness
        .wait_until("the success note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("default model a/a-1"))
        })
        .await;
    let text = harness.last_frame();
    assert!(!text.contains("secret_ref"));
    assert!(!text.contains("ALPHA_KEY"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn the_model_picker_suppresses_completion_and_help() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_models(catalogue("deployment_default"));
    let mut harness = open_model((factory, daemon), Some(RecordingWriter::ok("unused"))).await;
    harness.press(KeyCode::F(1), KeyModifiers::NONE).await;
    harness.press(KeyCode::Tab, KeyModifiers::NONE).await;
    harness.run_until_quiet().await;
    let last = harness.snapshot().last().cloned().expect("a frame");
    assert!(last.model_picker_open);
    assert!(!last.panel_open);
    assert_eq!(last.draft, "/model", "Tab is swallowed, not typed");
    assert!(harness.last_frame().contains("models ("));
    harness.close_input();
}

/// One model choice for a hand-built catalogue.
fn picker_choice(provider: &str, model: &str) -> ModelChoiceView {
    ModelChoiceView {
        provider_id: provider.to_string(),
        model: model.to_string(),
        label: None,
        context_window: 1_000,
        max_output_tokens: 100,
        effort: None,
        supported: Vec::new(),
        capabilities: Vec::new(),
    }
}

#[test]
fn the_model_picker_hugs_the_status_line() {
    // 80x24: the status line is row 22, so a bottom-anchored picker always
    // ends at row 21 and grows upward (spec 60.18 v1.7).
    let mut empty = support::view();
    empty.model_picker.open = true;
    let rows: Vec<String> = support::frame_text(&empty, 80, 24)
        .lines()
        .map(str::to_string)
        .collect();
    let header = rows
        .iter()
        .position(|row| row.contains("models ("))
        .unwrap();
    assert_eq!(header, 20, "the two-row empty picker hugs the status line");
    assert!(rows[21].contains("no models configured"), "{rows:?}");

    let mut grouped = support::view();
    grouped.model_picker.open = true;
    grouped.model_picker.catalog.choices =
        vec![picker_choice("a", "a-1"), picker_choice("a", "a-2")];
    let rows: Vec<String> = support::frame_text(&grouped, 80, 24)
        .lines()
        .map(str::to_string)
        .collect();
    let header = rows
        .iter()
        .position(|row| row.contains("models ("))
        .unwrap();
    // header + provider header + 2 choices = 4 rows, ending at row 21.
    assert_eq!(header, 18, "the four-row picker grows upward from row 21");
    assert!(rows[21].contains("a-2"), "{rows:?}");
}
