//! Turn start freezes the product effort default (spec 149 §3.7, §3.8).

#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_core::config::{ReasoningConfig, ReasoningEffort};
use rsia_core::context::turn_context::provider_config_digest;
use rsia_daemon::session_effort::SessionEffortHandler;
use rsia_daemon::session_model::SessionModelHandler;
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::Provider;
use rsia_protocol::{SessionEffortParams, SessionModelParams, TurnId};
use rsia_testkit::ScriptedProvider;

use support::method_fixture::Fixture;

const PROFILE_MODELS: &str = r#"
[model]
default_provider = "test"
default_model = "gpt-5-5"

[agents.agent-a]
name = "Scout"
workspace_mode = "follow"

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "gpt-5-5"
context_window = 200000
max_output_tokens = 8192

[[providers.models]]
model = "acme-1"
context_window = 100000
max_output_tokens = 4096

[[providers.models]]
model = "acme-limited"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "low", supported = ["off", "low"] }

[[providers.models]]
model = "gpt-5-5-configured"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "low" }

[[providers.models]]
model = "gpt-5-5-off"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "off" }
"#;

fn providers() -> BTreeMap<String, Arc<dyn Provider>> {
    BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )])
}

fn fixture() -> Fixture {
    Fixture::new_routed(PROFILE_MODELS, providers())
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
async fn an_unconfigured_profile_model_freezes_the_product_default() {
    let fixture = fixture();
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::Medium)
    );
}

#[tokio::test]
async fn an_unconfigured_unknown_model_freezes_no_effort() {
    let fixture = fixture();
    set_model(&fixture, "acme-1").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(started.build.context.reasoning_effort(), None);
}

#[tokio::test]
async fn configured_effort_beats_the_profile() {
    let fixture = fixture();
    set_model(&fixture, "gpt-5-5-configured").await;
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
async fn configured_off_beats_the_profile() {
    let fixture = fixture();
    set_model(&fixture, "gpt-5-5-off").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        started.build.context.reasoning_effort(),
        Some(ReasoningEffort::Off)
    );
}

#[tokio::test]
async fn an_unsupported_override_falls_back_to_the_configured_default_and_survives_a_model_switch()
{
    let fixture = fixture();
    set_effort(&fixture, "high").await;
    set_model(&fixture, "acme-limited").await;
    let fallback = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(
        fallback.build.context.reasoning_effort(),
        Some(ReasoningEffort::Low)
    );
    set_model(&fixture, "gpt-5-5").await;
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
async fn the_digest_contains_the_product_default() {
    let fixture = fixture();
    let hit = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    let (snapshot, _) = fixture.config.snapshot();
    let provider = snapshot
        .deployment
        .providers
        .iter()
        .find(|provider| provider.provider_id == "test")
        .expect("the test provider");
    let mut explicit = provider
        .models
        .iter()
        .find(|model| model.model == "gpt-5-5")
        .expect("the profile model")
        .clone();
    explicit.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Medium,
        supported: None,
    });
    let expected = provider_config_digest(provider, &explicit).unwrap();
    assert_eq!(
        hit.build.frozen.provider_config_digest.reasoning,
        expected.reasoning
    );

    set_model(&fixture, "acme-1").await;
    let miss = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_ne!(
        miss.build.frozen.provider_config_digest.reasoning,
        expected.reasoning
    );
}
