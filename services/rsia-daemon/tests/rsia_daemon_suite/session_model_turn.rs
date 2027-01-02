//! `turn.start` resolves a session model override below the agent pin
//! (spec 60.19 §3.5).

#![allow(dead_code)]

use crate::support;

use std::collections::BTreeMap;
use std::sync::Arc;

use rsia_daemon::session_model::{SessionModelHandler, SessionModelOverrides};
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::Provider;
use rsia_protocol::{SESSION_MODEL_KIND, SessionEvent, SessionModelParams, TurnId};
use rsia_testkit::ScriptedProvider;
use serde_json::json;

use support::method_fixture::{Fixture, TWO_MODELS};

fn fixture() -> Fixture {
    let providers = BTreeMap::from([(
        "test".to_string(),
        Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>,
    )]);
    Fixture::new_routed(TWO_MODELS, providers)
}

async fn call_set(fixture: &Fixture, model: &str) {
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
async fn the_next_turn_uses_the_session_override() {
    let fixture = fixture();
    call_set(&fixture, "m2").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .expect("turn starts");
    assert_eq!(started.build.context.model(), "m2");
}

#[tokio::test]
async fn a_later_override_does_not_change_an_already_frozen_turn() {
    let fixture = fixture();
    let first = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(first.build.context.model(), "m1");
    call_set(&fixture, "m2").await;
    // `first.build` holds a frozen context value.
    assert_eq!(first.build.context.model(), "m1");
    drop(first);
    let second = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(second.build.context.model(), "m2");
}

#[tokio::test]
async fn clearing_returns_to_the_deployment_pair() {
    let fixture = fixture();
    call_set(&fixture, "m2").await;
    call_set(&fixture, "m1").await;
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(started.build.context.model(), "m1");
}

#[tokio::test]
async fn a_new_process_rebuilds_the_override_from_the_log() {
    let fixture = fixture();
    call_set(&fixture, "m2").await;
    let fresh = Arc::new(SessionModelOverrides::new(
        Arc::clone(&fixture.store) as Arc<dyn rsia_core::EventStore>
    ));
    let started = fixture
        .turn_context_with_config()
        .with_session_models(fresh)
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(started.build.context.model(), "m2");
}

#[tokio::test]
async fn another_session_is_not_affected() {
    let fixture = fixture();
    call_set(&fixture, "m2").await;
    let other = fixture.add_session();
    let started = fixture
        .turn_context_with_config()
        .start(other, TurnId::new())
        .unwrap();
    assert_eq!(started.build.context.model(), "m1");
}

#[tokio::test]
async fn a_stale_override_falls_back_to_the_deployment_pair() {
    let fixture = fixture();
    let seq = fixture.events().last().map_or(1, |event| event.seq + 1);
    fixture.append_event(
        fixture.session,
        seq,
        SessionEvent::Custom {
            kind: SESSION_MODEL_KIND.into(),
            payload: json!({"provider_id": "test", "model": "removed"}),
            display: false,
        },
    );
    let started = fixture
        .turn_context_with_config()
        .start(fixture.session, TurnId::new())
        .unwrap();
    assert_eq!(started.build.context.model(), "m1");
}
