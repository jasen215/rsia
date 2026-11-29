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
}
