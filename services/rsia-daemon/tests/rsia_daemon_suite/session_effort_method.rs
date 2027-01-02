//! `session.effort` handler behavior (spec 60.20 §3.3–§3.4).

#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_daemon::session_effort::SessionEffortHandler;
use rsia_daemon::session_model::SessionModelHandler;
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::Provider;
use rsia_protocol::{
    ErrorCode, ErrorObject, SESSION_EFFORT_KIND, SessionEffortParams, SessionEvent,
};
use rsia_testkit::ScriptedProvider;
use serde_json::{Value, json};

use support::method_fixture::{Fixture, pinned_config};

/// `m1` declares `off`/`high` (default `low`); `m2` declares no list.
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
reasoning = { effort = "low", supported = ["off", "high"] }

[[providers.models]]
model = "m2"
context_window = 100000
max_output_tokens = 4096
reasoning = { effort = "low", supported = ["off", "medium", "high"] }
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

fn pinned_fixture() -> Fixture {
    Fixture::new_routed(&pinned_config("m1"), providers())
}

async fn call(fixture: &Fixture, effort: &str, key: Option<&str>) -> Result<Value, ErrorObject> {
    let params = serde_json::to_value(SessionEffortParams {
        session_id: fixture.session,
        effort: effort.to_string(),
    })
    .expect("params encode");
    SessionEffortHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            params,
            &RequestMeta {
                idempotency_key: key.map(str::to_string),
                ..RequestMeta::default()
            },
            &fixture.conn(),
        )
        .await
}

fn effort_events(fixture: &Fixture) -> Vec<Value> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == SESSION_EFFORT_KIND => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn setting_a_level_appends_one_event_and_reports_session_override() {
    let fixture = fixture();
    let view = call(&fixture, "high", None).await.unwrap();
    assert_eq!(view["effort"], json!("high"));
    assert_eq!(view["source"], json!("session_override"));
    assert_eq!(effort_events(&fixture), vec![json!({"effort": "high"})]);
}

#[tokio::test]
async fn an_undeclared_level_is_rejected_without_an_event() {
    let fixture = fixture();
    let error = call(&fixture, "medium", None).await.unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(error.data.unwrap()["details"]["field"], json!("effort"));
    assert!(effort_events(&fixture).is_empty());
}

#[tokio::test]
async fn selecting_the_default_without_an_override_writes_no_event() {
    let fixture = fixture();
    let view = call(&fixture, "low", None).await.unwrap();
    assert_eq!(view["effort"], json!("low"));
    assert_eq!(view["source"], json!("model_default"));
    assert!(effort_events(&fixture).is_empty());
}

#[tokio::test]
async fn a_covered_default_clears_with_one_reset_event() {
    let fixture = fixture();
    call(&fixture, "off", None).await.unwrap();
    let view = call(&fixture, "low", None).await.unwrap();
    assert_eq!(view["source"], json!("model_default"));
    assert_eq!(
        effort_events(&fixture),
        vec![json!({"effort": "off"}), json!({"reset": true})]
    );
}

#[tokio::test]
async fn setting_the_same_level_twice_writes_one_event() {
    let fixture = fixture();
    call(&fixture, "high", None).await.unwrap();
    let second = call(&fixture, "high", None).await.unwrap();
    assert_eq!(second["source"], json!("session_override"));
    assert_eq!(effort_events(&fixture).len(), 1);
}

#[tokio::test]
async fn pinned_agents_may_override() {
    let fixture = pinned_fixture();
    let view = call(&fixture, "high", None).await.unwrap();
    assert_eq!(view["source"], json!("session_override"));
    assert_eq!(effort_events(&fixture), vec![json!({"effort": "high"})]);
}

#[tokio::test]
async fn the_validation_follows_the_session_model_override() {
    let fixture = fixture();
    SessionModelHandler::new(Arc::clone(&fixture.runtime))
        .handle(
            json!({"session_id": fixture.session, "provider_id": "test", "model": "m2"}),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("session.model succeeds");
    // `m2` declares no list, so the level `m1` rejects is accepted.
    let view = call(&fixture, "medium", None).await.unwrap();
    assert_eq!(view["source"], json!("session_override"));
}

#[tokio::test]
async fn a_retry_with_the_same_key_writes_one_event() {
    let fixture = fixture();
    let first = call(&fixture, "high", Some("k1")).await.unwrap();
    let second = call(&fixture, "high", Some("k1")).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(effort_events(&fixture).len(), 1);
}

#[tokio::test]
async fn the_event_becomes_a_live_and_replay_notification() {
    let mut fixture = fixture();
    call(&fixture, "high", None).await.unwrap();
    let live = fixture.notification("session.effort").await;
    assert_eq!(live.params["payload"], json!({"effort": "high"}));
    let event = fixture.events().pop().expect("the event");
    let replay = rsia_daemon::announce::replay_notification(&event, "1.0".parse().unwrap())
        .expect("session.effort replays");
    assert_eq!(replay.method, "session.effort");
    assert_eq!(replay.payload, json!({"effort": "high"}));
}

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
"#;

fn profile_fixture() -> Fixture {
    Fixture::new_routed(PROFILE_MODELS, providers())
}

#[tokio::test]
async fn selecting_the_product_default_records_no_override() {
    let fixture = profile_fixture();
    let view = call(&fixture, "medium", None).await.unwrap();
    assert_eq!(view["effort"], json!("medium"));
    assert_eq!(view["source"], json!("model_default"));
    assert!(effort_events(&fixture).is_empty());
}

#[tokio::test]
async fn selecting_the_default_after_an_override_appends_one_reset() {
    let fixture = profile_fixture();
    call(&fixture, "high", None).await.unwrap();
    let view = call(&fixture, "medium", None).await.unwrap();
    assert_eq!(view["effort"], json!("medium"));
    assert_eq!(view["source"], json!("model_default"));
    assert_eq!(
        effort_events(&fixture),
        vec![json!({"effort": "high"}), json!({"reset": true})]
    );
}

#[tokio::test]
async fn the_profile_does_not_clamp_an_explicit_off_override() {
    let fixture = profile_fixture();
    let view = call(&fixture, "off", None).await.unwrap();
    assert_eq!(view["effort"], json!("off"));
    assert_eq!(view["source"], json!("session_override"));
    assert_eq!(effort_events(&fixture), vec![json!({"effort": "off"})]);
}
