#![allow(dead_code, unused_imports)]
//! `provider.test` semantics (spec 32 rule 25; AC-7, AC-21).

use std::sync::Arc;

use rsia_core::config::{
    Compat, DeploymentConfig, ModelDefault, ModelSpec, ProviderConfig, ReasoningConfig,
    ReasoningEffort, ReasoningFormat, RetryPolicy, Timeouts,
};
use rsia_extension::{FinishReason, ProviderError, ProviderFailure};
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::registry::{ProviderBuilder, ProviderRegistry, ProviderSet, ProviderSnapshot};
use rsia_provider::request::RequestShape;
use rsia_provider::secret::{InMemorySecretStore, SecretSource, SecretState};
use rsia_provider::test::{
    ProviderSelection, ProviderTestError, ProviderTestRequest, run_provider_test, select_provider,
};
use rsia_testkit::sse::{ScriptedChunk, ScriptedResponse, ScriptedTransport};

fn spec(model: &str) -> ModelSpec {
    ModelSpec {
        model: model.into(),
        label: None,
        context_window: 4096,
        max_output_tokens: 512,
        capabilities: None,
        reasoning: None,
    }
}

fn config(models: Vec<ModelSpec>) -> ProviderConfig {
    named_config("p", models)
}

fn named_config(id: &str, models: Vec<ModelSpec>) -> ProviderConfig {
    ProviderConfig {
        provider_id: id.into(),
        kind: "openai_compatible".into(),
        base_url: "https://example.test/v1".into(),
        models,
        secret_ref: None,
        oauth: None,
        native_compaction: None,
        compat: Compat::default(),
        timeouts: Timeouts::default(),
        retry: RetryPolicy::default(),
    }
}

fn make_deployment(models: Vec<ModelSpec>, default: Option<ModelDefault>) -> DeploymentConfig {
    DeploymentConfig {
        shell: None,
        schema: "rsia.deployment/v1".into(),
        context_budget: None,
        model: default,
        sandbox: None,
        ssh: None,
        git: None,
        mcp: None,
        permissions: None,
        channels: None,
        providers: vec![config(models)],
        agents: std::collections::BTreeMap::new(),
        model_aliases: std::collections::BTreeMap::new(),
        agent: None,
        tui: None,
        cron: None,
        goal: None,
        power: None,
    }
}

fn ok_response(text: &str) -> ScriptedResponse {
    ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                format!("data: {{\"choices\":[{{\"delta\":{{\"content\":\"{text}\"}}}}]}}\n\n")
                    .into_bytes(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    )
}

fn make_registry(
    deployment: &DeploymentConfig,
    responses: Vec<ScriptedResponse>,
) -> (ProviderSnapshot, Arc<ScriptedTransport>, ProviderBuilder) {
    let transport = Arc::new(ScriptedTransport::new(responses));
    let builder = ProviderBuilder {
        transport: Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    };
    let set = ProviderRegistry::from_deployment(deployment, &builder).unwrap();
    let snapshot = set.get("p").unwrap().clone();
    (snapshot, transport, builder)
}

/// Two providers in document order. A caller that reverses them proves the
/// fallback follows the document, not the `BTreeMap` key order.
fn two_provider_deployment(default: Option<ModelDefault>) -> DeploymentConfig {
    let mut deployment = make_deployment(Vec::new(), default);
    deployment.providers = vec![
        named_config("p", vec![spec("a-model")]),
        named_config("q", vec![spec("b-model")]),
    ];
    deployment
}

fn set_with(deployment: &DeploymentConfig) -> ProviderSet {
    let builder = ProviderBuilder {
        transport: Arc::new(ScriptedTransport::new(Vec::new())),
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    };
    ProviderRegistry::from_deployment(deployment, &builder).unwrap()
}

#[tokio::test]
async fn an_explicit_model_must_be_listed() {
    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, _, builder) = make_registry(&deployment, Vec::new());
    let error = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest {
            model: Some("other".into()),
        },
    )
    .await
    .unwrap_err();
    match error {
        ProviderTestError::Config(error) => assert_eq!(error.field(), Some("model")),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn the_default_pair_is_used_then_models_zero() {
    let models = vec![spec("m1"), spec("m2")];
    let default = Some(ModelDefault {
        default_provider: "p".into(),
        default_model: "m2".into(),
    });
    let deployment = make_deployment(models.clone(), default);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["model"], "m2");

    let deployment = make_deployment(models, None);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["model"], "m1");
}

#[tokio::test]
async fn the_request_has_no_tools_and_sixteen_output_tokens() {
    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["max_tokens"], 16);
    assert_eq!(body["stream"], true);
    assert!(body.get("tools").is_none());
}

#[tokio::test]
async fn a_success_needs_text_or_stop_length() {
    let deployment = make_deployment(vec![spec("m")], None);
    let tool_only = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                br#"data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"a","function":{"name":"read","arguments":"{}"}}]},"finish_reason":"tool_calls"}]}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let (snapshot, _, builder) = make_registry(&deployment, vec![tool_only]);
    let error = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap_err();
    match error {
        ProviderTestError::Provider(error) => {
            assert_eq!(error, ProviderError::InternalError)
        }
        other => panic!("unexpected: {other:?}"),
    }

    let empty_stop = ScriptedResponse::sse(
        200,
        vec![
            ScriptedChunk::Bytes(
                br#"data: {"choices":[{"delta":{},"finish_reason":"stop"}]}

"#
                .to_vec(),
            ),
            ScriptedChunk::Bytes(b"data: [DONE]\n\n".to_vec()),
        ],
    );
    let (snapshot, _, builder) = make_registry(&deployment, vec![empty_stop]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.finish_reason, FinishReason::Stop);
}

#[tokio::test]
async fn the_attempt_is_not_retried() {
    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, transport, builder) =
        make_registry(&deployment, vec![ScriptedResponse::json(500, "{}")]);
    let error = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap_err();
    match error {
        // An exhausted 5xx keeps its routable class (p124 §3 rule 10) rather
        // than collapsing to the generic internal error.
        ProviderTestError::Provider(error) => assert_eq!(
            error,
            ProviderError::Classified {
                failure: ProviderFailure::ServerError,
                retry_after_ms: None,
            }
        ),
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn a_zero_commit_reset_is_not_replayed() {
    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, transport, builder) = make_registry(
        &deployment,
        vec![
            ScriptedResponse::sse(200, vec![ScriptedChunk::Error("reset".into())]),
            ok_response("unused"),
        ],
    );
    let error = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap_err();
    match error {
        ProviderTestError::Provider(error) => {
            assert_eq!(error, ProviderError::StreamInterrupted)
        }
        other => panic!("unexpected: {other:?}"),
    }
    assert_eq!(transport.request_count(), 1);
}

#[tokio::test]
async fn reasoning_effort_is_echoed_only_when_sent() {
    let mut high = spec("m");
    high.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::High,
        supported: None,
    });
    let deployment = make_deployment(vec![high], None);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.reasoning_effort, Some(ReasoningEffort::High));
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["reasoning"], serde_json::json!({"effort": "high"}));

    let mut off = spec("m");
    off.reasoning = Some(ReasoningConfig {
        effort: ReasoningEffort::Off,
        supported: None,
    });
    let deployment = make_deployment(vec![off], None);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.reasoning_effort, Some(ReasoningEffort::Off));
    let body: serde_json::Value = serde_json::from_slice(&transport.requests()[0].body).unwrap();
    assert_eq!(body["reasoning"], serde_json::json!({"effort": "none"}));

    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, _, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.reasoning_effort, None);
}

#[tokio::test]
async fn provider_test_does_not_call_the_network_when_the_reference_is_absent() {
    let mut deployment = make_deployment(vec![spec("m")], None);
    deployment.providers[0].secret_ref = Some("keychain:p".into());
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("unused")]);
    let error = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap_err();
    assert!(matches!(
        error,
        ProviderTestError::SecretNotReady {
            state: SecretState::Absent,
            ..
        }
    ));
    assert!(transport.requests().is_empty());
}

#[tokio::test]
async fn a_present_reference_is_reported_and_used() {
    let mut deployment = make_deployment(vec![spec("m")], None);
    deployment.providers[0].secret_ref = Some("keychain:p".into());
    let store = Arc::new(InMemorySecretStore::new());
    store.insert(
        SecretSource::Keychain {
            provider_id: "p".into(),
        },
        "v",
    );
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        store,
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.secret_state, Some(SecretState::Present));
    assert_eq!(outcome.secret_ref.as_deref(), Some("keychain:p"));
    assert_eq!(transport.request_count(), 1);
}

#[test]
fn selection_prefers_explicit_then_default_then_the_first_entry() {
    let default = Some(ModelDefault {
        default_provider: "q".into(),
        default_model: "b-model".into(),
    });
    let deployment = two_provider_deployment(default);
    let set = set_with(&deployment);

    assert_eq!(
        select_provider(&set, &deployment, None)
            .unwrap()
            .config
            .provider_id,
        "q"
    );
    assert_eq!(
        select_provider(&set, &deployment, Some("p"))
            .unwrap()
            .config
            .provider_id,
        "p"
    );

    let mut deployment = two_provider_deployment(None);
    deployment.providers.reverse();
    let set = set_with(&deployment);
    assert_eq!(
        select_provider(&set, &deployment, None)
            .unwrap()
            .config
            .provider_id,
        "q",
        "without a default the first document entry wins, not the id order"
    );
}

#[test]
fn selection_reports_a_missing_id_and_an_empty_set() {
    let deployment = two_provider_deployment(None);
    let set = set_with(&deployment);
    assert!(matches!(
        select_provider(&set, &deployment, Some("missing")),
        Err(ProviderSelection::NotFound(id)) if id == "missing"
    ));

    let mut empty = make_deployment(Vec::new(), None);
    empty.providers.clear();
    let empty_set = set_with(&empty);
    assert!(matches!(
        select_provider(&empty_set, &empty, None),
        Err(ProviderSelection::Unavailable)
    ));
}

#[tokio::test]
async fn a_selected_provider_uses_its_own_first_model() {
    let deployment = two_provider_deployment(Some(ModelDefault {
        default_provider: "p".into(),
        default_model: "a-model".into(),
    }));
    let transport = Arc::new(ScriptedTransport::new(vec![ok_response("ok")]));
    let builder = ProviderBuilder {
        transport: Arc::clone(&transport) as Arc<dyn rsia_provider::transport::Transport>,
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    };
    let set = ProviderRegistry::from_deployment(&deployment, &builder).unwrap();

    let outcome = run_provider_test(
        set.get("q").unwrap(),
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .unwrap();
    assert_eq!(outcome.provider_id, "q");
    assert_eq!(outcome.model, "b-model");
}

#[tokio::test]
async fn the_outcome_carries_the_shape_of_the_sent_request() {
    let deployment = make_deployment(vec![spec("m")], None);
    let (snapshot, transport, builder) = make_registry(&deployment, vec![ok_response("ok")]);
    let outcome = run_provider_test(
        &snapshot,
        &builder,
        &deployment,
        Arc::new(InMemorySecretStore::new()),
        None,
        ProviderTestRequest::default(),
    )
    .await
    .expect("the probe succeeds");
    let body: serde_json::Value =
        serde_json::from_slice(&transport.requests()[0].body).expect("a JSON body");
    let expected = RequestShape::from_body(
        &body,
        ReasoningFormat::OpenRouter,
        u64::try_from(transport.requests()[0].body.len()).expect("fits"),
    );
    assert_eq!(outcome.request_shape, Some(expected));
}
