#![allow(dead_code, unused_imports)]
//! Config saved/applied publication detail (spec 29).

use rsia_protocol::{
    ConfigApplyParams, ConfigApplyStatus, ConfigApplyView, ConfigGetView, ConfigStatusView, Params,
    TuiKeybindingsView,
};

#[test]
fn old_config_status_goldens_still_deserialize() {
    let view: ConfigStatusView = serde_json::from_str(
        r#"{"applied":"b","generation":"3","restart_required":false,"saved":"a"}"#,
    )
    .unwrap();
    assert!(view.cold_paths.is_empty() && view.error.is_none());
    assert!(view.overridden_paths.is_empty());
}

#[test]
fn empty_optional_status_fields_are_omitted() {
    let view = ConfigStatusView {
        saved: "a".to_owned(),
        applied: "b".to_owned(),
        generation: "3".to_owned(),
        restart_required: false,
        cold_paths: Vec::new(),
        overridden_paths: Vec::new(),
        error: None,
    };
    let json = serde_json::to_string(&view).unwrap();
    assert!(!json.contains("cold_paths"), "{json}");
    assert!(!json.contains("overridden_paths"), "{json}");
    assert!(!json.contains("error"), "{json}");
    assert_eq!(
        json,
        r#"{"saved":"a","applied":"b","generation":"3","restart_required":false}"#
    );
}

#[test]
fn populated_status_fields_serialize() {
    let view = ConfigStatusView {
        saved: "a".to_owned(),
        applied: "b".to_owned(),
        generation: "3".to_owned(),
        restart_required: true,
        cold_paths: vec!["model.provider".to_owned()],
        overridden_paths: vec!["model.model".to_owned()],
        error: Some("apply failed".to_owned()),
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["cold_paths"][0], "model.provider");
    assert_eq!(json["overridden_paths"][0], "model.model");
    assert_eq!(json["error"], "apply failed");
    assert_eq!(
        serde_json::from_value::<ConfigStatusView>(json).unwrap(),
        view
    );
}

#[test]
fn apply_params_accept_content_and_expected_version() {
    let names: Vec<(&str, bool)> = ConfigApplyParams::FIELDS
        .iter()
        .map(|field| (field.name, field.required))
        .collect();
    assert!(names.contains(&("content", false)), "{names:?}");
    assert!(names.contains(&("expected_version", false)), "{names:?}");
    assert!(names.contains(&("generation", false)), "{names:?}");
    assert!(names.contains(&("dry_run", false)), "{names:?}");

    let params: ConfigApplyParams =
        serde_json::from_str(r#"{"content":"model:\n  id: x\n","expected_version":"v7"}"#).unwrap();
    assert_eq!(params.content.as_deref(), Some("model:\n  id: x\n"));
    assert_eq!(params.expected_version.as_deref(), Some("v7"));
    assert_eq!(
        serde_json::to_value(&params).unwrap()["expected_version"],
        "v7"
    );

    let empty: ConfigApplyParams = serde_json::from_str("{}").unwrap();
    assert!(empty.content.is_none() && empty.expected_version.is_none());
    assert_eq!(serde_json::to_string(&empty).unwrap(), "{}");
}

#[test]
fn apply_view_omits_empty_cold_paths() {
    let view = ConfigApplyView {
        generation: "4".to_owned(),
        status: ConfigApplyStatus::Validated,
        cold_paths: Vec::new(),
        overridden_paths: Vec::new(),
    };
    assert_eq!(
        serde_json::to_string(&view).unwrap(),
        r#"{"generation":"4","status":"validated"}"#
    );

    let dry_run = ConfigApplyView {
        generation: "4".to_owned(),
        status: ConfigApplyStatus::Validated,
        cold_paths: vec!["gateway.port".to_owned()],
        overridden_paths: vec!["model.provider".to_owned()],
    };
    let json = serde_json::to_value(&dry_run).unwrap();
    assert_eq!(json["cold_paths"][0], "gateway.port");
    assert_eq!(json["overridden_paths"][0], "model.provider");
    assert_eq!(json["status"], "validated");
    assert_eq!(
        serde_json::from_value::<ConfigApplyView>(json).unwrap(),
        dry_run
    );
}

#[test]
fn config_get_without_tui_keeps_the_old_shape() {
    let view: ConfigGetView = serde_json::from_str(r#"{"content":"a","version":"v1"}"#).unwrap();
    assert!(view.tui.is_none());
    assert_eq!(
        serde_json::to_string(&view).unwrap(),
        r#"{"content":"a","version":"v1"}"#
    );
}

#[test]
fn config_get_serializes_the_explicit_theme_only() {
    let view = ConfigGetView {
        content: "a".to_owned(),
        version: "v1".to_owned(),
        tui: None,
        tui_theme: Some("dark".to_owned()),
        tui_notifications: None,
    };
    assert_eq!(
        serde_json::to_string(&view).unwrap(),
        r#"{"content":"a","version":"v1","tui_theme":"dark"}"#
    );
    let old: ConfigGetView = serde_json::from_str(r#"{"content":"a","version":"v1"}"#).unwrap();
    assert!(old.tui_theme.is_none());
}

#[test]
fn config_get_round_trips_the_tui_overrides() {
    let view = ConfigGetView {
        content: "a".to_owned(),
        version: "v1".to_owned(),
        tui: Some(TuiKeybindingsView(std::collections::BTreeMap::from([(
            "view.clear".to_owned(),
            vec!["ctrl+l".to_owned()],
        )]))),
        tui_theme: None,
        tui_notifications: None,
    };
    let json = serde_json::to_value(&view).unwrap();
    assert_eq!(json["tui"]["view.clear"][0], "ctrl+l");
    assert_eq!(serde_json::from_value::<ConfigGetView>(json).unwrap(), view);
}

#[test]
fn config_get_serializes_a_disabled_notification_switch_only() {
    let view = ConfigGetView {
        content: "a".to_owned(),
        version: "v1".to_owned(),
        tui: None,
        tui_theme: None,
        tui_notifications: Some(false),
    };
    assert_eq!(
        serde_json::to_string(&view).unwrap(),
        r#"{"content":"a","version":"v1","tui_notifications":false}"#
    );

    let old: ConfigGetView = serde_json::from_str(r#"{"content":"a","version":"v1"}"#).unwrap();
    assert!(old.tui_notifications.is_none());
}
