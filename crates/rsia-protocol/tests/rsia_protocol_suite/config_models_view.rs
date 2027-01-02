#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    ConfigModelsParams, EffortSourceView, ErrorCode, Method, ModelCatalogView, ModelChoiceView,
    ModelSourceView, Params, SessionEffortParams, SessionId, SessionModelParams, validate_params,
};
use serde_json::json;

fn choice(provider: &str, model: &str) -> ModelChoiceView {
    ModelChoiceView {
        provider_id: provider.to_string(),
        model: model.to_string(),
        label: None,
        context_window: 128_000,
        max_output_tokens: 8_192,
        effort: None,
        supported: Vec::new(),
        capabilities: Vec::new(),
    }
}

#[test]
fn the_params_field_list_has_one_required_agent() {
    let fields: Vec<(&str, bool)> = ConfigModelsParams::FIELDS
        .iter()
        .map(|field| (field.name, field.required))
        .collect();
    assert_eq!(fields, [("agent_id", true)]);
}

#[test]
fn optional_choice_fields_are_omitted() {
    let value = serde_json::to_value(choice("p", "m")).unwrap();
    assert_eq!(
        value,
        json!({
            "provider_id": "p",
            "model": "m",
            "context_window": 128_000,
            "max_output_tokens": 8_192
        })
    );
}

#[test]
fn an_empty_catalogue_keeps_current_and_choices_on_the_wire() {
    let catalog = ModelCatalogView {
        current: None,
        source: ModelSourceView::DeploymentDefault,
        choices: Vec::new(),
    };
    assert_eq!(
        serde_json::to_value(&catalog).unwrap(),
        json!({
            "current": null,
            "source": "deployment_default",
            "choices": []
        })
    );
}

#[test]
fn a_catalogue_round_trips_and_names_every_source() {
    let catalog = ModelCatalogView {
        current: Some(ModelChoiceView {
            provider_id: "p".into(),
            model: "m".into(),
            label: Some("Main".into()),
            context_window: 200_000,
            max_output_tokens: 16_384,
            effort: Some("high".into()),
            supported: vec!["off".into(), "high".into()],
            capabilities: vec!["tools".into(), "vision".into()],
        }),
        source: ModelSourceView::EnvOverride,
        choices: vec![choice("p", "m"), choice("q", "n")],
    };
    let value = serde_json::to_value(&catalog).unwrap();
    assert_eq!(value["source"], "env_override");
    assert_eq!(value["current"]["effort"], "high");
    assert_eq!(
        serde_json::from_value::<ModelCatalogView>(value).unwrap(),
        catalog
    );
    assert_eq!(
        serde_json::to_value(ModelSourceView::AgentPinned).unwrap(),
        "agent_pinned"
    );
    assert_eq!(
        serde_json::to_value(ModelSourceView::DeploymentDefault).unwrap(),
        "deployment_default"
    );
}

#[test]
fn the_effort_sources_are_wire_stable() {
    assert_eq!(
        serde_json::to_value(EffortSourceView::SessionOverride).unwrap(),
        json!("session_override")
    );
    assert_eq!(
        serde_json::to_value(EffortSourceView::ModelDefault).unwrap(),
        json!("model_default")
    );
}

#[test]
fn session_effort_params_require_a_known_level() {
    let error = validate_params::<SessionEffortParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "effort": "max"
    }))
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(error.details.unwrap()["field"], "effort");

    let error = validate_params::<SessionEffortParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "effort": " "
    }))
    .unwrap_err();
    assert_eq!(error.details.unwrap()["field"], "effort");
}

#[test]
fn a_choice_carries_its_supported_levels() {
    let choice: ModelChoiceView = serde_json::from_value(json!({
        "provider_id": "p", "model": "m", "context_window": 1, "max_output_tokens": 1,
        "supported": ["high", "off"]
    }))
    .unwrap();
    assert_eq!(choice.supported, ["high", "off"]);
    let value = serde_json::to_value(choice).unwrap();
    assert_eq!(value["supported"], json!(["high", "off"]));
}

#[test]
fn the_method_row_is_registered_after_config_status() {
    let names = Method::names();
    let status = names
        .iter()
        .position(|name| *name == "config.status")
        .unwrap();
    assert_eq!(names[status + 1], "config.models");
    let method = Method::find("config.models").unwrap();
    assert_eq!(method.params_type, "ConfigModelsParams");
    assert_eq!(method.result_type, "ModelCatalogView");
}

#[test]
fn the_fourth_source_is_wire_stable() {
    assert_eq!(
        serde_json::to_value(ModelSourceView::SessionOverride).unwrap(),
        json!("session_override")
    );
}

#[test]
fn session_model_params_require_exactly_one_target() {
    let only_provider = validate_params::<SessionModelParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "provider_id": "p"
    }))
    .unwrap_err();
    assert_eq!(only_provider.code, ErrorCode::InvalidParams);

    let blank = validate_params::<SessionModelParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "provider_id": " ",
        "model": "m"
    }))
    .unwrap_err();
    assert_eq!(blank.code, ErrorCode::Validation_);
    assert_eq!(blank.details.unwrap()["field"], "provider_id");

    let both = validate_params::<SessionModelParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "provider_id": "p",
        "model": "m",
        "alias": "fast"
    }))
    .unwrap_err();
    assert_eq!(both.code, ErrorCode::InvalidParams);

    let alias = validate_params::<SessionModelParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "alias": "fast"
    }))
    .unwrap();
    assert_eq!(alias.alias.as_deref(), Some("fast"));
    assert_eq!(alias.provider_id, None);
    assert_eq!(alias.model, None);

    let pair = validate_params::<SessionModelParams>(&json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "provider_id": "p",
        "model": "m"
    }))
    .unwrap();
    assert_eq!(pair.alias, None);
    assert_eq!(pair.provider_id.as_deref(), Some("p"));
    assert_eq!(pair.model.as_deref(), Some("m"));
}

#[test]
fn session_model_params_omit_the_unused_target_shape() {
    let pair = SessionModelParams {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        provider_id: Some("p".into()),
        model: Some("m".into()),
        alias: None,
    };
    let wire = serde_json::to_value(&pair).unwrap();
    assert!(wire.get("alias").is_none());
    assert_eq!(wire["provider_id"], json!("p"));
    assert_eq!(wire["model"], json!("m"));

    let alias = SessionModelParams {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        provider_id: None,
        model: None,
        alias: Some("fast".into()),
    };
    let wire = serde_json::to_value(&alias).unwrap();
    assert!(wire.get("provider_id").is_none());
    assert!(wire.get("model").is_none());
    assert_eq!(wire["alias"], json!("fast"));
}
