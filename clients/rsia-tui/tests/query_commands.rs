mod support;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_tui::ResumeStatus;
use serde_json::json;
use support::fake_daemon::fake_with_active_turn;

#[tokio::test(start_paused = true)]
async fn ac11_model_opens_a_modal_in_config_order_and_marks_the_current_item() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models(json!({
        "source": "agent_pinned",
        "current": {"provider_id": "q", "model": "n1", "context_window": 64000, "max_output_tokens": 2048},
        "choices": [
            {"provider_id": "p", "model": "m1", "label": "Main", "context_window": 200000, "max_output_tokens": 8192, "effort": "high"},
            {"provider_id": "q", "model": "n1", "context_window": 64000, "max_output_tokens": 2048}
        ]
    }));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    let frame = harness.snapshot().last().cloned().expect("a frame");
    assert_eq!(frame.model_picker_selected, 1);
    assert!(frame.text.contains("models (agent pinned)"));
    assert!(frame.text.contains("p/m1"));
    assert!(frame.text.contains("q/n1"));
    assert!(frame.text.contains("[current]"));
    assert!(!frame.text.contains("read-only in v0.1.2"));
    assert!(!frame.text.contains("no models configured"));
    let lines: Vec<&str> = frame.text.lines().collect();
    let p = lines
        .iter()
        .position(|line| line.contains("p/m1"))
        .expect("the p choice");
    let q = lines
        .iter()
        .position(|line| line.contains("q/n1"))
        .expect("the q choice");
    assert!(p < q, "choices follow config order");
    assert!(!lines[p].contains("[current]"));
    assert!(lines[q].contains("[current]"));
    assert_eq!(frame.text.matches("[current]").count(), 1);
    // One query seeds the paste gate at attach, one opens the picker
    // (spec 70.2 §4 rule 3).
    assert_eq!(harness.daemon.config_models_requests(), 2);
    let params = harness
        .daemon
        .last_config_models_params()
        .expect("config.models params");
    let expected_agent = harness.daemon.agent_id().to_string();
    assert_eq!(
        params.get("agent_id").and_then(serde_json::Value::as_str),
        Some(expected_agent.as_str()),
    );
    assert_eq!(harness.daemon.config_models_key_present(), Some(false));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn an_empty_catalog_opens_an_empty_modal() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models(json!({
        "source": "deployment_default", "current": null, "choices": []
    }));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the empty model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    assert!(harness.last_frame().contains("no models configured"));
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn escape_closes_the_model_picker_without_a_request() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models(json!({
        "source": "deployment_default", "current": null,
        "choices": [{"provider_id": "a", "model": "a-1", "context_window": 1, "max_output_tokens": 1}]
    }));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    let before = harness.daemon.requests();
    harness.press(KeyCode::Esc, KeyModifiers::NONE).await;
    harness
        .wait_until("the closed picker", |frames, _| {
            frames.last().is_some_and(|frame| !frame.model_picker_open)
        })
        .await;
    assert_eq!(harness.daemon.requests(), before);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn model_opens_during_an_active_turn() {
    let (factory, daemon) = fake_with_active_turn(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the model picker", |frames, _| {
            frames.last().is_some_and(|frame| frame.model_picker_open)
        })
        .await;
    assert!(harness.daemon.turn_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac11_model_rejects_two_arguments_without_a_request() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    // The attach-time gate seed already queried the catalogue; the invalid
    // command must not add another request.
    let seeded = harness.daemon.config_models_requests();
    harness.type_text("/model x y").await;
    harness.enter().await;
    harness
        .wait_until("the usage note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("usage: /model [alias]"))
        })
        .await;
    assert_eq!(harness.daemon.config_models_requests(), seeded);
    assert!(harness.daemon.session_model_requests().is_empty());
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac11_not_implemented_is_a_note_not_an_empty_card() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_models_error(rsia_protocol::ErrorCode::MethodNotFound);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/model").await;
    harness.enter().await;
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("model catalog unavailable"))
        })
        .await;
    assert!(
        !harness
            .snapshot()
            .last()
            .unwrap()
            .text
            .contains("no models configured")
    );
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac12_config_shows_the_publication_fields_read_only() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_config_status(json!({
        "saved": "a",
        "applied": "b",
        "generation": "3",
        "restart_required": true,
        "cold_paths": ["sandbox.backend"],
        "overridden_paths": ["model.default_model"],
        "error": "apply failed"
    }));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 30);
    harness.run_until_quiet().await;
    harness.type_text("/config").await;
    harness.enter().await;
    harness
        .wait_until("the config card", |frames, _| {
            frames.last().is_some_and(|frame| {
                let text = &frame.text;
                text.contains("generation  3")
                    && text.contains("saved       a")
                    && text.contains("applied     b (out of sync)")
                    && text.contains("restart     yes")
                    && text.contains("cold        sandbox.backend")
                    && text.contains("overridden  model.default_model")
                    && text.contains("error       apply failed")
                    && text.contains("read-only; use rsia config apply")
            })
        })
        .await;
    assert_eq!(harness.daemon.config_status_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac12_not_implemented_config_status_is_a_note() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_config_status_error(rsia_protocol::ErrorCode::NotImplemented);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/config").await;
    harness.enter().await;
    harness
        .wait_until("the unavailable note", |frames, _| {
            frames
                .last()
                .is_some_and(|frame| frame.text.contains("config status unavailable"))
        })
        .await;
    assert_eq!(harness.daemon.config_status_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac12_other_config_status_errors_append_an_error_card() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_config_status_error(rsia_protocol::ErrorCode::InternalError);
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness.run_until_quiet().await;
    harness.type_text("/config").await;
    harness.enter().await;
    harness
        .wait_until("the error card", |frames, _| {
            frames.last().is_some_and(|frame| {
                frame.text.contains("config: server error") && !frame.text.contains("generation")
            })
        })
        .await;
    assert_eq!(harness.daemon.config_status_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac11_ac12_queries_require_an_attached_session() {
    for command in ["/model", "/config"] {
        let (factory, daemon) = support::fake_daemon::fake_flaky();
        let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
        harness
            .wait_until("the reconnecting state", |frames, _| {
                frames.last().is_some_and(|frame| {
                    matches!(frame.connection, ResumeStatus::Reconnecting { .. })
                })
            })
            .await;

        harness.type_text(command).await;
        harness.enter().await;
        harness
            .wait_until("the not-connected note", |frames, _| {
                frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("not connected"))
            })
            .await;
        assert_eq!(harness.daemon.config_models_requests(), 0);
        assert_eq!(harness.daemon.config_status_requests(), 0);
        harness.close_input();
    }
}
