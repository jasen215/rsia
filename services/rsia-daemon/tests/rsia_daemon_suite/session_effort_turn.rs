//! `turn.start` freezes the session effort (spec 60.20 §3.5).

#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::config::ReasoningEffort;
use rsia_daemon::session_effort::{SessionEffortHandler, SessionEffortOverrides};
use rsia_daemon::session_model::SessionModelHandler;
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::Provider;
use rsia_protocol::{SessionEffortParams, SessionModelParams, TurnId};
use rsia_testkit::ScriptedProvider;

use support::method_fixture::Fixture;

const EFFORT_MODELS: &str = r#"
[model]
default_provider = "test"
default_model = "m1"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "m1"
context_window = 200000
max_output_tokens = 8192
reasoning = { effort = "low", supported = ["off", "low", "high"] }

[[providers.models]]
model = "m3"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "low", supported = ["off", "low"] }

[[providers.models]]
model = "m4"
context_window = 100000
max_output_tokens = 4096
"#;

fn providers() -> BTreeMap<String, Arc<dyn Provider>> {
    BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )])
}

fn fixture() -> Fixture {
    Fixture::new_routed(EFFORT_MODELS, providers())
}

async fn set_effort(fixture: &Fixture, effort: &str) {
    let params = serde_json::to_value(SessionEffortParams {
        session_id: fixture.session,
        effort: effort.to_string(),
    })
    .expect("params encode");
    SessionEffortHandler::new(Arc::clone(&fixture.runtime))
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("session.effort succeeds");
}

async fn set_model(fixture: &Fixture, model: &str) {
    let params = serde_json::to_value(SessionModelParams {
        session_id: fixture.session,
        provider_id: Some("test".to_string()),
        model: Some(model.to_string()),
        alias: None,
    })
    .expect("params encode");
    SessionModelHandler::new(Arc::clone(&fixture.runtime))
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
        .expect("session.model succeeds");
}

#[tokio::test]
async fn the_next_turn_uses_the_override() {
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::High)
    );
}

#[tokio::test]
async fn an_active_turn_keeps_its_frozen_effort() {
    let fixture = fixture();
    let first = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        first.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
    set_effort(&fixture, "high").await;
    assert_eq!(
        first.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
    let second = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        second.build.context.reasoning_effort(),
        Some(ReasoningEffort::High)
    );
}

#[tokio::test]
async fn a_new_process_rebuilds_the_override_from_the_log() {
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    let fresh = Arc::new(SessionEffortOverrides::new(
        Arc::clone(&fixture.store) as Arc<dyn EventStore>
    ));
    let started = fixture
        .turn_context_with_config()
        .with_session_efforts(fresh)
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::High)
    );
}

#[tokio::test]
async fn an_unsupported_override_falls_back_to_the_model_default() {
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    set_model(&fixture, "m3").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
    // The override is kept: switching back to m1 makes `high` effective again.
    set_model(&fixture, "m1").await;
    let again = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        again.build.context.reasoning_effort(),
        Some(ReasoningEffort::High)
    );
}

#[tokio::test]
async fn a_model_without_reasoning_sends_only_the_override() {
    let fixture = fixture();
    set_model(&fixture, "m4").await;
    set_effort(&fixture, "high").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::High)
    );
}

#[tokio::test]
async fn clearing_returns_to_the_model_default() {
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    set_effort(&fixture, "low").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
}

#[tokio::test]
async fn another_session_is_not_affected() {
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    let other = fixture.add_session();
    let started = fixture
        .turn_context_with_config()
        .start(other, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
}
