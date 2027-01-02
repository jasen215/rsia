#![allow(dead_code, unused_imports)]
use rsia_protocol::{FinishReasonView, ProviderTestView, SecretStateView};

fn view(secret_state: Option<SecretStateView>, secret_ref: Option<&str>) -> ProviderTestView {
    ProviderTestView {
        provider_id: "p".into(),
        model: "m".into(),
        latency_ms: 1,
        input_tokens: 1,
        output_tokens: 1,
        finish_reason: FinishReasonView::Stop,
        reasoning_effort: None,
        secret_state,
        secret_ref: secret_ref.map(str::to_string),
        request_shape: None,
    }
}

#[test]
fn the_secret_fields_are_omitted_when_absent() {
    let json = serde_json::to_value(view(None, None)).unwrap();
    assert!(json.get("secret_state").is_none());
    assert!(json.get("secret_ref").is_none());
}

#[test]
fn the_secret_fields_use_the_frozen_names_when_present() {
    let json =
        serde_json::to_value(view(Some(SecretStateView::Present), Some("keychain:p"))).unwrap();
    assert_eq!(json["secret_state"], "present");
    assert_eq!(json["secret_ref"], "keychain:p");

    let round_tripped: ProviderTestView = serde_json::from_value(json).unwrap();
    assert_eq!(round_tripped.secret_state, Some(SecretStateView::Present));
    assert_eq!(round_tripped.secret_ref.as_deref(), Some("keychain:p"));
}

#[test]
fn an_absent_state_and_reference_round_trip_from_older_payloads() {
    let json = serde_json::json!({
        "provider_id": "p",
        "model": "m",
        "latency_ms": 1,
        "input_tokens": 1,
        "output_tokens": 1,
        "finish_reason": "stop",
    });
    let parsed: ProviderTestView = serde_json::from_value(json).unwrap();
    assert_eq!(parsed.secret_state, None);
    assert_eq!(parsed.secret_ref, None);
    assert_eq!(parsed.request_shape, None);
}

#[test]
fn the_request_shape_golden_round_trips() {
    let text = include_str!("../contract/methods/provider.test/ok-shape.json").trim();
    let value: serde_json::Value = serde_json::from_str(text).unwrap();
    let parsed: ProviderTestView = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);
    let shape = parsed.request_shape.expect("shape");
    assert_eq!(shape.dialect, "openrouter");
    assert_eq!(shape.effort.as_deref(), Some("medium"));
    assert_eq!(shape.fields, vec!["reasoning.effort", "max_tokens"]);
    assert_eq!(shape.body_bytes, 1843);
}

#[test]
fn an_absent_request_shape_is_omitted_from_the_wire() {
    let json = serde_json::to_value(view(None, None)).unwrap();
    assert!(json.get("request_shape").is_none());
}

#[test]
fn older_payloads_parse_without_a_request_shape() {
    let json = serde_json::json!({
        "provider_id": "p",
        "model": "m",
        "latency_ms": 1,
        "input_tokens": 1,
        "output_tokens": 1,
        "finish_reason": "stop",
    });
    let parsed: ProviderTestView = serde_json::from_value(json).unwrap();
    assert_eq!(parsed.request_shape, None);
}
