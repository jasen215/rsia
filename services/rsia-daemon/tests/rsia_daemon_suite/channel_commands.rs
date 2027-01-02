//! The four channel control commands (spec 110 §4.4).
//!
//! Commands are exercised through the real `IngressService` and turn runtime:
//! `/stop` reaches the active-turn registry and the approval broker, `/new`
//! switches the stored conversation, and `/status` reads the model and the
//! outbox backlog.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::sync::Arc;

use rsia_channel::IngestOutcome;
use rsia_core::EventStore;
use rsia_core::context::turn_context::TurnContextStore;
use rsia_daemon::TurnContextService;
use rsia_daemon::channel::commands::{
    ControlCommand, MODEL_NO_SESSION_REPLY, MODEL_PINNED_REPLY, MODEL_USAGE_REPLY, short_session,
};
use rsia_daemon::session_model::SessionModelOverrides;
use rsia_daemon::turn_context::TurnContextError;
use rsia_protocol::{SESSION_MODEL_KIND, SessionEvent, SessionId};
use rsia_storage::SqliteTurnContextStore;
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;
use support::method_fixture::{
    ALIAS_CONFIG, CONFIG, NO_MODEL_CONFIG, TWO_MODELS, pinned_alias_config, pinned_config,
    route_m2_first_config,
};
use support::turn_fixture::{FailOn, FailingStore};

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn hang_turn() -> ScriptedTurn {
    ScriptedTurn::TextThenHang {
        chunks: vec!["thinking".to_string()],
    }
}

fn accepted(outcome: Result<IngestOutcome, rsia_channel::ChannelError>) -> SessionId {
    match outcome.expect("the event is decided") {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the event was not accepted: {other:?}"),
    }
}

async fn stop(harness: &IngressHarness, peer: &str) -> Option<SessionId> {
    harness
        .service
        .execute_command(ControlCommand::Stop, &harness.key("pa", peer), None)
        .await
        .expect("stop runs")
}

fn has_turn_end(harness: &IngressHarness, session: SessionId) -> bool {
    harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("read the session log")
        .iter()
        .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
}

fn session_model_events(harness: &IngressHarness, session: SessionId) -> Vec<serde_json::Value> {
    harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("read the session log")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == SESSION_MODEL_KIND => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

fn all_session_model_events(harness: &IngressHarness) -> Vec<serde_json::Value> {
    harness
        .all_sessions()
        .into_iter()
        .flat_map(|session| session_model_events(harness, session))
        .collect()
}

async fn model(harness: &IngressHarness, alias: Option<&str>) -> Option<SessionId> {
    harness
        .service
        .execute_command(
            ControlCommand::Model {
                alias: alias.map(str::to_string),
            },
            &harness.key("pa", "alice"),
            None,
        )
        .await
        .expect("model runs")
}

fn publish(harness: &IngressHarness, document: &str) {
    harness
        .fixture
        .runtime
        .config
        .apply(rsia_daemon::ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(document.to_owned()),
            expected_version: None,
        })
        .expect("the publication applies");
}

#[tokio::test]
async fn stop_cancels_the_active_turn_and_replies() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "work", "evt-stop-1"))
            .await,
    );

    harness
        .wait_until("the turn is active", || {
            harness.fixture.runtime.active.active(session).is_some()
        })
        .await;

    let addressed = stop(&harness, "alice").await;
    assert_eq!(addressed, Some(session));
    assert_eq!(harness.outbox_bodies(), vec!["Stopped".to_string()]);

    // The cancellation reaches the loop, which closes the turn.
    harness
        .wait_until("the turn ends", || {
            harness.fixture.runtime.active.active(session).is_none()
        })
        .await;
    assert!(
        harness.fixture.runtime.active.active(session).is_none(),
        "the active turn was cleared"
    );
}

#[tokio::test]
async fn stop_without_a_turn_replies_none_running() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-stop-2"))
            .await,
    );
    harness
        .wait_until("the turn ends", || has_turn_end(&harness, session))
        .await;

    let addressed = stop(&harness, "alice").await;

    assert_eq!(addressed, Some(session), "the command names the session");
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("No task is running right now")
    );
}

#[tokio::test]
async fn stop_before_any_conversation_replies_none_running() {
    let harness = IngressHarness::new(Vec::new());

    let addressed = stop(&harness, "nobody").await;

    assert_eq!(addressed, None);
    assert_eq!(
        harness.outbox_bodies(),
        vec!["No task is running right now"]
    );
}

#[tokio::test]
async fn new_switches_the_conversation_session_and_keeps_the_old() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let old = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-new-1"))
            .await,
    );

    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");

    assert_ne!(new, old);
    assert_eq!(
        harness
            .conversation("pa", "alice")
            .expect("the row")
            .session_id,
        new
    );
    assert_eq!(
        harness.session_status(old),
        Some(rsia_core::domain::SessionStatus::Active),
        "the old session is kept, not archived"
    );
    let short = short_session(new);
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body.contains(&short)),
        "the reply names the new short id"
    );
}

#[tokio::test]
async fn status_reports_the_short_session_model_processing_and_pending() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-status-1"))
            .await,
    );
    harness
        .wait_until("the turn ends and freezes its context", || {
            has_turn_end(&harness, session)
                && harness
                    .fixture
                    .runtime
                    .context
                    .current_model(session)
                    .ok()
                    .flatten()
                    .is_some()
        })
        .await;

    let addressed = harness
        .service
        .execute_command(ControlCommand::Status, &harness.key("pa", "alice"), None)
        .await
        .expect("status runs");

    assert_eq!(addressed, Some(session));
    let body = harness.outbox_bodies().last().cloned().expect("a reply");
    let short = short_session(session);
    assert!(body.contains(&short), "the short session id: {body}");
    assert!(body.contains("test-model"), "the model: {body}");
    assert!(
        body.contains("busy") || body.contains("idle"),
        "the activity: {body}"
    );
    assert!(body.contains("Pending 0"), "no outbox backlog: {body}");
}

#[tokio::test]
async fn help_lists_every_command() {
    let harness = IngressHarness::new(Vec::new());

    harness
        .service
        .execute_command(ControlCommand::Help, &harness.key("pa", "alice"), None)
        .await
        .expect("help runs");

    let body = harness.outbox_bodies().last().cloned().expect("a reply");
    for command in ["/stop", "/new", "/status", "/model", "/help"] {
        assert!(body.contains(command), "{command} is listed: {body}");
    }
    assert!(body.contains("/deny <token> [reason]"), "{body}");
    assert!(body.contains("list aliases or switch"), "{body}");
    assert!(body.contains("Send a message to chat"), "{body}");
}

#[tokio::test]
async fn unknown_slash_is_a_normal_message() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");

    let outcome = harness
        .ingest(harness.text_event("pa", "alice", "/deploy", "evt-unknown-1"))
        .await
        .expect("the event is decided");

    let IngestOutcome::Accepted {
        session_id: session,
        ..
    } = outcome
    else {
        panic!("the event was not accepted");
    };
    harness
        .wait_until("the turn starts", || {
            harness
                .fixture
                .store
                .read_from(session, 0, 4096)
                .expect("read the session log")
                .iter()
                .any(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        })
        .await;
    // The scripted turn may have queued its own reply by now, so assert the
    // absence of the `/help` answer rather than an empty outbox.
    assert!(
        !harness
            .outbox_bodies()
            .iter()
            .any(|body| body.contains("/help")),
        "an unknown slash is not answered as /help"
    );
}

#[tokio::test]
async fn effective_model_reports_the_deployment_default() {
    let harness = IngressHarness::with_config(CONFIG);
    let service = harness.fixture.turn_context_with_config();
    assert_eq!(
        service
            .effective_model(harness.fixture.session)
            .expect("the default pair resolves"),
        ("test".to_string(), "test-model".to_string())
    );
}

#[tokio::test]
async fn effective_model_rejects_a_pinned_missing_model() {
    let harness = IngressHarness::with_config(&pinned_config("missing"));
    let error = harness
        .fixture
        .runtime
        .context
        .effective_model(harness.fixture.session)
        .expect_err("a pin naming an absent model cannot resolve");
    // The pinned reference must resolve before an Agent is cloned, so the
    // absent model is a configuration failure, not a runtime lookup failure.
    match error {
        TurnContextError::Config(error) => {
            assert_eq!(error.field(), Some("agent"));
            assert!(
                error.message.contains("model missing is not listed"),
                "{}",
                error.message
            );
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[tokio::test]
async fn effective_model_prefers_an_offered_override_and_falls_back_when_unoffered() {
    let harness = IngressHarness::with_config(TWO_MODELS);
    let session = harness.fixture.session;
    let service = harness.fixture.turn_context_with_config();
    harness
        .fixture
        .runtime
        .session_models
        .set(session, Some(("test".to_string(), "m2".to_string())));
    assert_eq!(
        service
            .effective_model(session)
            .expect("the override resolves"),
        ("test".to_string(), "m2".to_string())
    );
    harness
        .fixture
        .runtime
        .session_models
        .set(session, Some(("test".to_string(), "gone".to_string())));
    assert_eq!(
        service
            .effective_model(session)
            .expect("an unoffered pair falls back"),
        ("test".to_string(), "m1".to_string())
    );
}

#[tokio::test]
async fn effective_model_without_a_default_is_not_found() {
    let harness = IngressHarness::new(Vec::new());
    std::fs::write(
        harness.fixture.paths.root.join("config.toml"),
        NO_MODEL_CONFIG,
    )
    .expect("replace the deployment with a model-less document");
    let error = harness
        .fixture
        .runtime
        .context
        .effective_model(harness.fixture.session)
        .expect_err("a deployment without a model has no pair");
    assert!(
        matches!(
            error,
            TurnContextError::NotFound {
                what: "deployment_model"
            }
        ),
        "unexpected error: {error:?}"
    );
}

#[tokio::test]
async fn effective_model_tolerates_a_session_log_read_failure() {
    let harness = IngressHarness::new(Vec::new());
    let store = Arc::new(SqliteTurnContextStore::new(
        harness.fixture.paths.clone(),
        Arc::clone(&harness.fixture.index),
    ));
    let events: Arc<dyn EventStore> = Arc::new(FailingStore::new(
        Arc::clone(&harness.fixture.store) as Arc<dyn EventStore>,
        FailOn::Read,
    ));
    let registry: Arc<dyn Registry> = Arc::clone(&harness.fixture.registry) as Arc<dyn Registry>;
    let service = TurnContextService::new(
        harness.fixture.paths.clone(),
        Arc::clone(&harness.fixture.index),
        registry,
        store as Arc<dyn TurnContextStore>,
    )
    .with_config_service(Arc::clone(&harness.fixture.config))
    .with_session_models(Arc::new(SessionModelOverrides::new(events)))
    .with_log(Arc::clone(&harness.fixture.runtime.log));

    assert_eq!(
        service
            .effective_model(harness.fixture.session)
            .expect("a read failure falls back to the default"),
        ("test".to_string(), "test-model".to_string())
    );
    let text = harness.wait_for_log("session_model_read_failed").await;
    assert!(text.contains("session_model_read_failed"), "{text}");
}

#[tokio::test]
async fn new_replies_with_the_deployment_default_model() {
    let harness = IngressHarness::new(Vec::new());
    harness.bind("pa", "alice");
    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    let short = short_session(new);
    assert_eq!(
        harness.outbox_bodies(),
        vec![format!(
            "Switched to a new session {short}\nModel: test/test-model"
        )]
    );
}

#[tokio::test]
async fn new_reports_a_pinned_agent_model() {
    let harness = IngressHarness::with_config(&pinned_config("m2"));
    harness.bind("pa", "alice");
    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    let short = short_session(new);
    assert_eq!(
        harness.outbox_bodies(),
        vec![format!("Switched to a new session {short}\nModel: test/m2")]
    );
}

#[tokio::test]
async fn new_reports_the_route_first_candidate() {
    let harness = IngressHarness::with_config(&route_m2_first_config());
    harness.bind("pa", "alice");
    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    let short = short_session(new);
    assert_eq!(
        harness.outbox_bodies(),
        vec![format!("Switched to a new session {short}\nModel: test/m2")]
    );
}

#[tokio::test]
async fn new_without_a_default_keeps_the_session_and_shortens_the_reply() {
    let harness = IngressHarness::new(Vec::new());
    harness.bind("pa", "alice");
    std::fs::write(
        harness.fixture.paths.root.join("config.toml"),
        NO_MODEL_CONFIG,
    )
    .expect("the model-less deployment");
    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("the session is still created");
    let short = short_session(new);
    assert_eq!(
        harness.outbox_bodies(),
        vec![format!("Switched to a new session {short}")]
    );
    let text = harness
        .wait_for_log("channel.command.model_info_failed")
        .await;
    assert!(text.contains("reason=NotFound"), "{text}");
}

#[tokio::test]
async fn two_new_calls_read_the_current_deployment_each_time() {
    let harness = IngressHarness::new(Vec::new());
    harness.bind("pa", "alice");
    let first = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("the first new runs")
        .expect("the first new creates a session");
    let first_short = short_session(first);

    std::fs::write(
        harness.fixture.paths.root.join("config.toml"),
        route_m2_first_config(),
    )
    .expect("publish a deployment whose first route candidate is m2");
    let second = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("the second new runs")
        .expect("the second new creates a session");
    let second_short = short_session(second);

    assert_eq!(
        harness.outbox_bodies(),
        vec![
            format!("Switched to a new session {first_short}\nModel: test/test-model"),
            format!("Switched to a new session {second_short}\nModel: test/m2"),
        ],
        "each /new reads the deployment in force at that moment"
    );
}

#[tokio::test]
async fn new_during_a_running_turn_still_reports_the_model() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.bind("pa", "alice");
    let old = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "work", "evt-new-running"))
            .await,
    );
    harness
        .wait_until("the turn is active", || {
            harness.fixture.runtime.active.active(old).is_some()
        })
        .await;
    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    let short = short_session(new);
    let expected = format!("Switched to a new session {short}\nModel: test/test-model");
    assert!(
        harness.outbox_bodies().iter().any(|body| body == &expected),
        "the /new receipt carries both lines"
    );
    assert_ne!(new, old);
    assert!(
        harness.all_sessions().contains(&old),
        "the old session is retained"
    );
    assert!(
        harness.fixture.runtime.active.active(old).is_some(),
        "the old turn keeps running"
    );
}

#[tokio::test]
async fn status_before_any_conversation_is_unchanged() {
    let harness = IngressHarness::new(Vec::new());
    let addressed = harness
        .service
        .execute_command(ControlCommand::Status, &harness.key("pa", "alice"), None)
        .await
        .expect("status runs");
    assert_eq!(addressed, None);
    assert_eq!(
        harness.outbox_bodies(),
        vec!["Session none\nModel default\nStatus idle\nPending 0"]
    );
}

#[tokio::test]
async fn model_lists_aliases_in_order_without_the_current_model() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);

    let addressed = model(&harness, None).await;

    assert_eq!(addressed, None, "listing names no session");
    assert_eq!(harness.outbox_bodies(), vec!["Aliases fast, slow"]);
    let body = harness.outbox_bodies().last().cloned().expect("a reply");
    assert!(
        !body.lines().any(|line| line.starts_with("Model ")),
        "the list never names the current model: {body}"
    );
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert!(
        all_session_model_events(&harness).is_empty(),
        "listing changes nothing"
    );
}

#[tokio::test]
async fn model_with_no_aliases_says_none() {
    let harness = IngressHarness::with_config(TWO_MODELS);

    model(&harness, None).await;

    assert_eq!(harness.outbox_bodies(), vec!["Aliases -"]);
}

#[tokio::test]
async fn model_switches_the_session_override_and_reports_the_pair() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);
    harness.bind("pa", "alice");
    let session = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    let turns_before = harness.turn_start_count();

    let addressed = model(&harness, Some("fast")).await;

    assert_eq!(addressed, Some(session));
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Model test/m2 (session override)\nApplies to the next turn.")
    );
    assert_eq!(
        session_model_events(&harness, session),
        vec![serde_json::json!({ "provider_id": "test", "model": "m2" })],
        "the event carries the concrete pair, never the alias"
    );
    assert_eq!(harness.turn_start_count(), turns_before, "no new turn");
}

#[tokio::test]
async fn model_unknown_alias_is_a_fixed_reply_and_changes_nothing() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);
    harness.bind("pa", "alice");
    let session = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");

    model(&harness, Some("nope")).await;

    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Unknown model alias nope. Use /model to list aliases.")
    );
    assert!(
        session_model_events(&harness, session).is_empty(),
        "no event"
    );
    assert_eq!(harness.turn_start_count(), 0, "no turn");
}

#[tokio::test]
async fn model_without_a_session_does_not_switch() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);

    let addressed = model(&harness, Some("fast")).await;

    assert_eq!(addressed, None);
    assert_eq!(
        harness.outbox_bodies(),
        vec![MODEL_NO_SESSION_REPLY.to_string()]
    );
    assert!(all_session_model_events(&harness).is_empty());
}

#[tokio::test]
async fn model_pinned_agent_is_a_fixed_reply() {
    let harness = IngressHarness::with_config(&pinned_alias_config());
    harness.bind("pa", "alice");
    let session = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");

    model(&harness, Some("fast")).await;

    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(MODEL_PINNED_REPLY)
    );
    assert!(
        session_model_events(&harness, session).is_empty(),
        "no event"
    );
}

#[tokio::test]
async fn model_with_extra_tokens_is_usage() {
    let harness = IngressHarness::new(Vec::new());

    let addressed = harness
        .service
        .execute_command(
            ControlCommand::ModelUsage,
            &harness.key("pa", "alice"),
            None,
        )
        .await
        .expect("usage runs");

    assert_eq!(addressed, None);
    assert_eq!(harness.outbox_bodies(), vec![MODEL_USAGE_REPLY.to_string()]);
    assert!(all_session_model_events(&harness).is_empty());
}

#[tokio::test]
async fn model_after_new_starts_without_an_override() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);
    harness.bind("pa", "alice");
    let first = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("the first session");
    model(&harness, Some("fast")).await;

    let new = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("the second new runs")
        .expect("the second session");

    assert_ne!(new, first);
    assert_eq!(
        harness
            .fixture
            .runtime
            .session_models
            .current(new)
            .expect("the new session log reads"),
        None,
        "a fresh session starts without the old override"
    );
}

#[tokio::test]
async fn a_removed_alias_is_unknown_but_the_existing_override_stays() {
    let harness = IngressHarness::with_config(ALIAS_CONFIG);
    harness.bind("pa", "alice");
    let session = harness
        .service
        .execute_command(ControlCommand::New, &harness.key("pa", "alice"), None)
        .await
        .expect("new runs")
        .expect("new creates a session");
    model(&harness, Some("fast")).await;
    publish(&harness, TWO_MODELS);

    model(&harness, Some("fast")).await;

    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Unknown model alias fast. Use /model to list aliases.")
    );
    assert_eq!(
        harness
            .fixture
            .runtime
            .session_models
            .current(session)
            .expect("the session log reads"),
        Some(("test".to_string(), "m2".to_string())),
        "the already-recorded override is untouched"
    );
}

#[tokio::test]
async fn model_while_a_turn_runs_leaves_it_in_flight() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.bind("pa", "alice");
    publish(&harness, ALIAS_CONFIG);
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "work", "evt-model-running"))
            .await,
    );
    harness
        .wait_until("the turn is active", || {
            harness.fixture.runtime.active.active(session).is_some()
        })
        .await;
    let turns_before = harness.turn_start_count();

    model(&harness, Some("fast")).await;

    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Model test/m2 (session override)\nApplies to the next turn.")
    );
    assert!(
        harness.fixture.runtime.active.active(session).is_some(),
        "the in-flight turn is not cancelled"
    );
    assert_eq!(
        session_model_events(&harness, session),
        vec![serde_json::json!({ "provider_id": "test", "model": "m2" })],
        "the switch is recorded while the turn runs"
    );
    assert_eq!(harness.turn_start_count(), turns_before, "no new turn");
}
