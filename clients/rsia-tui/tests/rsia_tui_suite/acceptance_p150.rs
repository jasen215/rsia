#![allow(dead_code, unused_imports)]
//! Acceptance suite for p150: `/model <alias>` switches the session model
//! through the daemon's alias table without a catalogue request.

use crate::support;

use rsia_protocol::ErrorCode;
use rsia_protocol::ModelSourceView;
use serde_json::json;
use support::fake_daemon::fake_with_page;
use support::harness::Harness;

#[tokio::test(start_paused = true)]
async fn an_alias_switch_sends_only_session_model_with_the_alias() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_session_model_alias("p", "m2");
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    let seeded = harness.daemon.config_models_requests();
    harness.type_text("/model fast").await;
    harness.enter().await;
    harness
        .wait_until("one session.model", |_, daemon| {
            daemon.session_model_requests().len() == 1
        })
        .await;
    let requests = harness.daemon.session_model_requests();
    assert_eq!(
        requests[0],
        json!({"session_id": harness.daemon.session_id().to_string(), "alias": "fast"})
    );
    assert!(requests[0].get("provider_id").is_none());
    assert!(requests[0].get("model").is_none());
    assert!(requests[0].get("idempotency_key").is_none());
    assert_eq!(harness.daemon.config_models_requests(), seeded);
    harness
        .wait_until("the override pair", |frames, _| {
            frames.last().and_then(|frame| frame.session_model.clone())
                == Some(("p".into(), "m2".into()))
        })
        .await;
    assert!(harness.last_frame().contains("m2"));
    assert!(harness.daemon.apply_requests().is_empty());
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_alias_switch_keeps_the_draft() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_session_model_error(ErrorCode::Validation_);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model fast").await;
    harness.enter().await;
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
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.draft, "/model fast");
    assert_eq!(frame.session_model, None);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_alias_to_the_deployment_default_shows_the_default_note() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon
        .with_session_model_alias("p", "m1")
        .with_session_model(ModelSourceView::DeploymentDefault);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model slow").await;
    harness.enter().await;
    harness
        .wait_until("the default note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("Model → deployment default"))
        })
        .await;
    assert_eq!(harness.snapshot().last().unwrap().session_model, None);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn a_failed_alias_switch_sends_exactly_one_request() {
    let (factory, daemon) = fake_with_page(0);
    let daemon = daemon.with_session_model_error(ErrorCode::Validation_);
    let mut harness = Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model fast").await;
    harness.enter().await;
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
    assert_eq!(harness.daemon.session_model_requests().len(), 1);
    harness.close_input();
}
