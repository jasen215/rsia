//! `session.model` handler behavior (spec 60.19 §3.3–§3.4).

#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_daemon::session_model::SessionModelHandler;
use rsia_daemon::{ConfigApplyRequest, Handler, RequestMeta};
use rsia_extension::Provider;
use rsia_protocol::{ErrorCode, ErrorObject, SESSION_MODEL_KIND, SessionEvent, SessionModelParams};
use rsia_storage::IdempotencyStore;
use rsia_testkit::ScriptedProvider;
use serde_json::{Value, json};

use support::method_fixture::{
    ALIAS_CONFIG, Fixture, TWO_MODELS, pinned_alias_config, pinned_config,
};

fn fixture() -> Fixture {
    let providers = BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )]);
    Fixture::new_routed(TWO_MODELS, providers)
}

fn pinned_fixture() -> Fixture {
    let providers = BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )]);
    Fixture::new_routed(&pinned_config("m1"), providers)
}

fn aliased_fixture() -> Fixture {
    let providers = BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )]);
    Fixture::new_routed(ALIAS_CONFIG, providers)
}

fn pinned_alias_fixture() -> Fixture {
    let providers = BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )]);
    Fixture::new_routed(&pinned_alias_config(), providers)
}

async fn call(
    fixture: &Fixture,
    provider: &str,
    model: &str,
    key: Option<&str>,
) -> Result<Value, ErrorObject> {
    let params = serde_json::to_value(SessionModelParams {
        session_id: fixture.session,
        provider_id: Some(provider.to_string()),
        model: Some(model.to_string()),
        alias: None,
    })
    .expect("params encode");
    SessionModelHandler::new(Arc::clone(&fixture.runtime))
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

async fn call_alias(
    fixture: &Fixture,
    alias: &str,
    key: Option<&str>,
) -> Result<Value, ErrorObject> {
    let params = serde_json::to_value(SessionModelParams {
        session_id: fixture.session,
        provider_id: None,
        model: None,
        alias: Some(alias.to_string()),
    })
    .expect("params encode");
    SessionModelHandler::new(Arc::clone(&fixture.runtime))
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

async fn call_raw(fixture: &Fixture, params: Value) -> Result<Value, ErrorObject> {
    SessionModelHandler::new(Arc::clone(&fixture.runtime))
        .handle(params, &RequestMeta::default(), &fixture.conn())
        .await
}

fn session_model_events(fixture: &Fixture) -> Vec<Value> {
    fixture
        .events()
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == SESSION_MODEL_KIND => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_pinned_agent_rejects_without_an_event() {
    let fixture = pinned_fixture();
    let error = call(&fixture, "test", "m2", None).await.unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert!(error.message.contains("pinned"));
    assert_eq!(error.data.unwrap()["details"]["field"], json!("model"));
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn setting_the_override_appends_one_event_and_reports_session_override() {
    let fixture = fixture();
    let view = call(&fixture, "test", "m2", None).await.unwrap();
    assert_eq!(view["source"], json!("session_override"));
    assert_eq!(view["provider_id"], json!("test"));
    assert_eq!(view["model"], json!("m2"));
    assert_eq!(
        session_model_events(&fixture),
        vec![json!({"provider_id": "test", "model": "m2"})]
    );
}

#[tokio::test]
async fn setting_the_same_pair_twice_writes_one_event() {
    let fixture = fixture();
    call(&fixture, "test", "m2", None).await.unwrap();
    let second = call(&fixture, "test", "m2", None).await.unwrap();
    assert_eq!(second["source"], json!("session_override"));
    assert_eq!(session_model_events(&fixture).len(), 1);
}

#[tokio::test]
async fn selecting_the_deployment_pair_writes_a_reset_event() {
    let fixture = fixture();
    call(&fixture, "test", "m2", None).await.unwrap();
    let view = call(&fixture, "test", "m1", None).await.unwrap();
    assert_eq!(view["source"], json!("deployment_default"));
    assert_eq!(
        session_model_events(&fixture),
        vec![
            json!({"provider_id": "test", "model": "m2"}),
            json!({"reset": true}),
        ]
    );
}

#[tokio::test]
async fn clearing_without_an_override_writes_no_event() {
    let fixture = fixture();
    let view = call(&fixture, "test", "m1", None).await.unwrap();
    assert_eq!(view["source"], json!("deployment_default"));
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn an_unknown_provider_or_foreign_model_is_rejected() {
    let fixture = fixture();
    let provider = call(&fixture, "missing", "m1", None).await.unwrap_err();
    assert_eq!(provider.code_enum(), ErrorCode::Validation_);
    assert_eq!(
        provider.data.unwrap()["details"]["field"],
        json!("provider_id")
    );
    let model = call(&fixture, "test", "foreign", None).await.unwrap_err();
    assert_eq!(model.code_enum(), ErrorCode::Validation_);
    assert_eq!(model.data.unwrap()["details"]["field"], json!("model"));
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn a_retry_with_the_same_key_writes_one_event() {
    let fixture = fixture();
    let first = call(&fixture, "test", "m2", Some("k1")).await.unwrap();
    let second = call(&fixture, "test", "m2", Some("k1")).await.unwrap();
    assert_eq!(first, second);
    assert_eq!(session_model_events(&fixture).len(), 1);
}

#[tokio::test]
async fn the_set_event_becomes_a_live_and_replay_notification() {
    let mut fixture = fixture();
    call(&fixture, "test", "m2", None).await.unwrap();
    let live = fixture.notification("session.model").await;
    assert_eq!(
        live.params["payload"],
        json!({"provider_id": "test", "model": "m2"})
    );
    let event = fixture.events().pop().expect("the event");
    let replay = rsia_daemon::announce::replay_notification(&event, "1.0".parse().unwrap())
        .expect("session.model replays");
    assert_eq!(replay.method, "session.model");
    assert_eq!(
        replay.payload,
        json!({"provider_id": "test", "model": "m2"})
    );
}

#[tokio::test]
async fn an_alias_sets_the_resolved_pair() {
    let fixture = aliased_fixture();
    let view = call_alias(&fixture, "fast", None).await.unwrap();
    assert_eq!(view["provider_id"], json!("test"));
    assert_eq!(view["model"], json!("m2"));
    assert_eq!(view["source"], json!("session_override"));
    assert_eq!(
        session_model_events(&fixture),
        vec![json!({"provider_id": "test", "model": "m2"})]
    );
}

#[tokio::test]
async fn an_unknown_alias_is_validation_on_the_alias_field_without_an_event() {
    let fixture = aliased_fixture();
    call_alias(&fixture, "fast", None)
        .await
        .expect("the exact alias resolves");
    let events_after_success = session_model_events(&fixture);

    let error = call_alias(&fixture, "Fast", None).await.unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(error.message, "unknown model alias Fast");
    assert_eq!(error.data.unwrap()["details"]["field"], json!("alias"));
    assert_eq!(session_model_events(&fixture), events_after_success);
}

#[tokio::test]
async fn an_alias_to_the_deployment_default_writes_a_reset() {
    let fixture = aliased_fixture();
    call_alias(&fixture, "fast", None).await.unwrap();
    let view = call_alias(&fixture, "slow", None).await.unwrap();
    assert_eq!(view["source"], json!("deployment_default"));
    assert_eq!(
        session_model_events(&fixture),
        vec![
            json!({"provider_id": "test", "model": "m2"}),
            json!({"reset": true}),
        ]
    );
}

#[tokio::test]
async fn a_pinned_agent_rejects_an_alias_without_an_event() {
    let fixture = pinned_alias_fixture();
    let error = call_alias(&fixture, "fast", None).await.unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert!(error.message.contains("pinned"));
    assert_eq!(error.data.unwrap()["details"]["field"], json!("model"));
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn an_alias_request_is_recorded_under_the_resolved_pair() {
    let fixture = aliased_fixture();
    call_alias(&fixture, "fast", Some("k1")).await.unwrap();

    let key = rsia_protocol::IdempotencyKey::parse("k1").expect("a valid key");
    let stored = fixture
        .runtime
        .idempotency
        .get(fixture.agent.clone(), &key)
        .expect("the idempotency store reads")
        .expect("the request was recorded");
    let expected = rsia_protocol::request_hash(
        fixture.agent.clone(),
        "session.model",
        &json!({
            "session_id": fixture.session.to_string(),
            "provider_id": "test",
            "model": "m2",
        }),
    );
    assert_eq!(stored.record().request_hash, expected);
}

#[tokio::test]
async fn alias_and_pair_together_are_invalid_params() {
    let fixture = aliased_fixture();
    let error = call_raw(
        &fixture,
        json!({
            "session_id": fixture.session,
            "provider_id": "test",
            "model": "m2",
            "alias": "fast",
        }),
    )
    .await
    .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn neither_alias_nor_pair_is_invalid_params() {
    let fixture = aliased_fixture();
    let error = call_raw(&fixture, json!({"session_id": fixture.session}))
        .await
        .unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
    assert!(session_model_events(&fixture).is_empty());
}

#[tokio::test]
async fn a_removed_alias_is_unknown_and_an_existing_override_survives() {
    let fixture = aliased_fixture();
    call_alias(&fixture, "fast", None).await.unwrap();
    let events_after_success = session_model_events(&fixture);

    fixture
        .runtime
        .config
        .apply(ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(TWO_MODELS.to_string()),
            expected_version: None,
        })
        .expect("the alias-free document applies");

    let error = call_alias(&fixture, "fast", None).await.unwrap_err();
    assert_eq!(error.code_enum(), ErrorCode::Validation_);
    assert_eq!(error.message, "unknown model alias fast");
    assert_eq!(session_model_events(&fixture), events_after_success);
    assert_eq!(
        fixture
            .runtime
            .session_models
            .current(fixture.session)
            .unwrap(),
        Some(("test".to_string(), "m2".to_string()))
    );
}
