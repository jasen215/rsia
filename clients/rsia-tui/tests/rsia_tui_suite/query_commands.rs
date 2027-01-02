#![allow(dead_code, unused_imports)]
use crate::support;

use std::time::Duration;

use crossterm::event::{KeyCode, KeyModifiers};
use rsia_protocol::{ErrorCode, SessionId};
use rsia_tui::{ResumeStatus, SessionCommandSender, SessionFactory, SessionNotice, spawn_session};
use serde_json::{Value, json};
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

fn mcp_rows(count: usize) -> Value {
    let states = vec!["ready"; count];
    mcp_rows_with(&states)
}

fn mcp_rows_with(states: &[&str]) -> Value {
    Value::Array(
        states
            .iter()
            .enumerate()
            .map(|(index, state)| {
                json!({"name": format!("server-{index}"), "state": state, "tool_count": 0})
            })
            .collect(),
    )
}

/// Yields until the fake daemon has answered `count` status requests.
async fn wait_for_security_requests(daemon: &support::fake_daemon::FakeDaemon, count: u32) {
    for _ in 0..1_000 {
        if daemon.security_status_requests() >= count {
            return;
        }
        tokio::task::yield_now().await;
    }
    panic!(
        "security.status requests: {}",
        daemon.security_status_requests()
    );
}

async fn actor_with(
    factory: &SessionFactory,
) -> (
    SessionCommandSender,
    tokio::sync::mpsc::Receiver<SessionNotice>,
) {
    let session_id = SessionId::new();
    let (mut client, _events) = factory.resume(session_id, 0);
    client.connect().await.expect("connect");
    spawn_session(session_id, client, Duration::from_secs(1))
}

#[tokio::test]
async fn ac5_the_mcp_count_counts_only_ready_rows() {
    for (mcp, expected) in [
        (json!(null), 0_usize),
        (json!([]), 0),
        (mcp_rows(1), 1),
        (mcp_rows(3), 3),
        (
            mcp_rows_with(&["ready", "ready", "starting", "failed", "disabled"]),
            2,
        ),
        (mcp_rows_with(&["starting", "failed", "disabled"]), 0),
    ] {
        let (factory, daemon) = support::fake_daemon::fake_with_page(0);
        let daemon = daemon.with_mcp_rows(mcp);
        let (sender, mut notices) = actor_with(&factory).await;
        sender.load_mcp_count();
        let notice = notices.recv().await.expect("the mcp count");
        assert!(
            matches!(notice, SessionNotice::McpCountListed(Some(count)) if count == expected),
            "{notice:?}"
        );
        assert_eq!(daemon.security_status_requests(), 1);
    }
}

#[tokio::test]
async fn ac5_an_unknown_method_hides_the_mcp_count() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let _daemon = daemon.with_security_error(ErrorCode::MethodNotFound);
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    let notice = notices.recv().await.expect("the unavailable notice");
    assert!(
        matches!(notice, SessionNotice::McpCountListed(None)),
        "{notice:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn ac5_a_transient_security_error_keeps_the_last_count() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows(2));
    let (sender, mut notices) = actor_with(&factory).await;

    sender.load_mcp_count();
    let first = notices.recv().await.expect("the first count");
    assert!(
        matches!(first, SessionNotice::McpCountListed(Some(2))),
        "{first:?}"
    );

    daemon.set_security_error_once(ErrorCode::InternalError);
    sender.reconnect();
    assert!(matches!(
        notices.recv().await.expect("reconnected"),
        SessionNotice::Reconnected(_)
    ));
    assert!(matches!(
        notices.recv().await.expect("the re-queried skills"),
        SessionNotice::SkillsListed(Some(_))
    ));
    assert!(
        tokio::time::timeout(Duration::from_secs(1), notices.recv())
            .await
            .is_err(),
        "a transient error must not publish a new count"
    );
}

#[tokio::test]
async fn ac6_a_manual_reconnect_requeries_the_mcp_count() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows(2));
    let (sender, mut notices) = actor_with(&factory).await;

    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await.expect("the first count"),
        SessionNotice::McpCountListed(Some(2))
    ));

    sender.reconnect();
    assert!(matches!(
        notices.recv().await.expect("reconnected"),
        SessionNotice::Reconnected(_)
    ));
    assert!(matches!(
        notices.recv().await.expect("the re-queried skills"),
        SessionNotice::SkillsListed(Some(_))
    ));
    assert!(matches!(
        notices.recv().await.expect("the re-queried count"),
        SessionNotice::McpCountListed(Some(2))
    ));
    assert_eq!(daemon.security_status_requests(), 2);
}

#[tokio::test(start_paused = true)]
async fn ac6_attach_queries_the_mcp_count_once_and_draws_it() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows(2));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness
        .wait_until("the top bar MCP count", |frames, daemon| {
            daemon.security_status_requests() == 1
                && frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("[MCP] 2"))
        })
        .await;

    assert_eq!(harness.daemon.security_status_requests(), 1);
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac1_a_mixed_status_list_renders_only_the_ready_count() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows_with(&[
        "ready", "ready", "starting", "failed", "disabled",
    ]));
    let mut harness = support::harness::Harness::with_daemon(factory, daemon, 80, 24);
    harness
        .wait_until("the top bar's loaded count", |frames, daemon| {
            daemon.security_status_requests() >= 1
                && frames
                    .last()
                    .is_some_and(|frame| frame.text.contains("[MCP] 2"))
        })
        .await;
    harness.close_input();
}

#[tokio::test(start_paused = true)]
async fn ac2_a_starting_server_requeries_until_ready() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows_with(&["starting"]));
    let (sender, mut notices) = actor_with(&factory).await;

    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));
    assert_eq!(daemon.security_status_requests(), 1);

    daemon.set_mcp_rows(mcp_rows_with(&["ready"]));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(1)))
    ));
    assert_eq!(daemon.security_status_requests(), 2);

    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert!(
        notices.try_recv().is_err(),
        "a ready answer ends the settle chain"
    );
    assert_eq!(daemon.security_status_requests(), 2);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_a_ready_answer_does_not_arm_a_requery() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows(2));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(2)))
    ));
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert!(notices.try_recv().is_err());
    assert_eq!(daemon.security_status_requests(), 1);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_the_settle_window_stops_after_fifteen_seconds() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows_with(&["starting"]));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));
    for expected in 2..=16 {
        tokio::time::advance(Duration::from_secs(1)).await;
        assert!(matches!(
            notices.recv().await,
            Some(SessionNotice::McpCountListed(Some(0)))
        ));
        assert_eq!(daemon.security_status_requests(), expected);
    }
    tokio::time::advance(Duration::from_secs(2)).await;
    tokio::task::yield_now().await;
    assert!(notices.try_recv().is_err(), "the window is over");
    assert_eq!(daemon.security_status_requests(), 16);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_a_transient_failure_stops_the_settle_chain() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows_with(&["starting"]));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));

    daemon.set_security_error_once(ErrorCode::InternalError);
    tokio::time::advance(Duration::from_secs(1)).await;
    wait_for_security_requests(&daemon, 2).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), notices.recv())
            .await
            .is_err(),
        "a transient error publishes nothing"
    );
    daemon.set_mcp_rows(mcp_rows_with(&["ready"]));
    tokio::time::advance(Duration::from_secs(30)).await;
    tokio::task::yield_now().await;
    assert_eq!(daemon.security_status_requests(), 2);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_a_manual_reconnect_resets_the_settle_window() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(mcp_rows_with(&["starting"]));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));

    tokio::time::advance(Duration::from_millis(300)).await;
    sender.reconnect();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::Reconnected(Ok(_)))
    ));
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::SkillsListed(Some(_)))
    ));
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));
    let before = daemon.security_status_requests();
    assert_eq!(before, 2, "the reconnect queries once immediately");

    tokio::time::advance(Duration::from_millis(1100)).await;
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));
    tokio::task::yield_now().await;
    assert!(notices.try_recv().is_err(), "the old deadline was replaced");
    assert_eq!(daemon.security_status_requests(), before + 1);
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_an_unknown_server_state_is_a_transient_answer() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let daemon = daemon.with_mcp_rows(json!([
        {"name": "server-a", "state": "mystery", "tool_count": 0}
    ]));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    wait_for_security_requests(&daemon, 1).await;
    assert!(
        tokio::time::timeout(Duration::from_millis(50), notices.recv())
            .await
            .is_err(),
        "a decode failure publishes nothing"
    );
    assert_eq!(daemon.security_status_requests(), 1, "and arms nothing");
    drop(sender);
}

#[tokio::test(start_paused = true)]
async fn ac2_the_actor_exits_with_a_settle_armed() {
    let (factory, daemon) = support::fake_daemon::fake_with_page(0);
    let _daemon = daemon.with_mcp_rows(mcp_rows_with(&["starting"]));
    let (sender, mut notices) = actor_with(&factory).await;
    sender.load_mcp_count();
    assert!(matches!(
        notices.recv().await,
        Some(SessionNotice::McpCountListed(Some(0)))
    ));
    drop(sender);
    assert!(
        notices.recv().await.is_none(),
        "dropping every sender closes the actor"
    );
}
