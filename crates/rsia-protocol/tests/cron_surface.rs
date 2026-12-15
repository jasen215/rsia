#![allow(dead_code, unused_imports)]
//! The p130 cron protocol surface: the eight methods, the rule and delivery
//! unions, the daemon notification, and the two appended error codes.

use rsia_protocol::methods::*;
use rsia_protocol::{CronDelivery, CronRule, ErrorClass, ErrorCode, NotificationScope, SessionId};
use serde_json::json;

#[test]
fn the_eight_cron_methods_are_appended_to_the_frozen_table() {
    let names = Method::names();
    let start = names.iter().position(|name| *name == "cron.list").unwrap();
    let tail: Vec<&str> = names.into_iter().skip(start).take(8).collect();
    assert_eq!(
        tail,
        [
            "cron.list",
            "cron.get",
            "cron.create",
            "cron.update",
            "cron.delete",
            "cron.run",
            "cron.runs",
            "cron.status",
        ]
    );
}

#[test]
fn the_eight_cron_methods_bind_their_frozen_types() {
    let expected = [
        (
            "cron.list",
            MethodKind::Query,
            "CronListParams",
            "Page<CronSummary>",
        ),
        ("cron.get", MethodKind::Query, "CronGetParams", "CronView"),
        (
            "cron.create",
            MethodKind::Command,
            "CronCreateParams",
            "CronView",
        ),
        (
            "cron.update",
            MethodKind::Command,
            "CronUpdateParams",
            "CronUpdateResult",
        ),
        (
            "cron.delete",
            MethodKind::Command,
            "CronDeleteParams",
            "Ack",
        ),
        (
            "cron.run",
            MethodKind::Command,
            "CronRunParams",
            "CronRunView",
        ),
        (
            "cron.runs",
            MethodKind::Query,
            "CronRunsParams",
            "Page<CronRunView>",
        ),
        (
            "cron.status",
            MethodKind::Query,
            "NoParams",
            "CronStatusView",
        ),
    ];
    for (name, kind, params, result) in expected {
        let method = Method::find(name).unwrap();
        assert_eq!(method.kind, kind, "{name}");
        assert_eq!(method.params_type, params, "{name}");
        assert_eq!(method.result_type, result, "{name}");
    }
}

#[test]
fn a_rule_rejects_sugar_unknown_fields_and_six_fields() {
    for bad in [
        r#"{"kind":"after","after_seconds":60}"#,
        r#"{"kind":"daily","time":"09:00:00"}"#,
        r#"{"kind":"every","every_seconds":60,"time_zone":"UTC"}"#,
    ] {
        assert!(serde_json::from_str::<CronRule>(bad).is_err(), "{bad}");
    }
    let rule: CronRule = serde_json::from_str(
        r#"{"kind":"cron","expression":"0 9 * * 1-5","time_zone":"Asia/Shanghai"}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_string(&rule).unwrap(),
        r#"{"kind":"cron","expression":"0 9 * * 1-5","time_zone":"Asia/Shanghai"}"#
    );
}

#[test]
fn a_rule_rejects_missing_and_zero_fields() {
    for bad in [
        r#"{"kind":"at"}"#,
        r#"{"kind":"every"}"#,
        r#"{"kind":"every","every_seconds":0}"#,
        r#"{"kind":"cron","expression":"* * * * *"}"#,
        r#"{"kind":"at","at":"x","every_seconds":60}"#,
    ] {
        assert!(serde_json::from_str::<CronRule>(bad).is_err(), "{bad}");
    }
}

#[test]
fn rules_are_equivalent_per_kind() {
    let at = CronRule::At {
        at: "2026-10-29T00:01:00Z".into(),
    };
    assert!(at.equivalent(&at));
    let every = CronRule::Every { every_seconds: 60 };
    assert!(every.equivalent(&every));
    assert!(!every.equivalent(&at));
    let cron = |expression: &str, time_zone: &str| CronRule::Cron {
        expression: expression.into(),
        time_zone: time_zone.into(),
    };
    assert!(cron(" 0 9 * * 1 ", "UTC").equivalent(&cron("0 9 * * 1", "UTC")));
    assert!(!cron("0 9 * * 1", "UTC").equivalent(&cron("0 9 * * 1", "Asia/Shanghai")));
}

#[test]
fn all_three_delivery_kinds_round_trip() {
    for text in [
        r#"{"kind":"session"}"#,
        r#"{"kind":"isolated","parent_session_id":"01JCE7Y8Z6QK4M2N8V3T5B9X10"}"#,
        r#"{"kind":"channel","channel":"telegram","bot_id":"pa","chat_id":"42"}"#,
        r#"{"kind":"channel","channel":"telegram","chat_id":"42"}"#,
    ] {
        let value: CronDelivery = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&value).unwrap(), text);
    }
}

#[test]
fn a_delivery_rejects_missing_and_extra_fields() {
    for bad in [
        r#"{"kind":"isolated"}"#,
        r#"{"kind":"channel","channel":"telegram"}"#,
        r#"{"kind":"session","chat_id":"42"}"#,
        r#"{"kind":"mystery"}"#,
    ] {
        assert!(serde_json::from_str::<CronDelivery>(bad).is_err(), "{bad}");
    }
}

#[test]
fn explicit_null_extras_are_rejected_on_every_rule_kind() {
    for bad in [
        r#"{"kind":"at","at":"2026-10-29T00:01:00Z","expression":null}"#,
        r#"{"kind":"at","at":"2026-10-29T00:01:00Z","every_seconds":null}"#,
        r#"{"kind":"at","at":null}"#,
        r#"{"kind":"every","every_seconds":60,"time_zone":null}"#,
        r#"{"kind":"every","every_seconds":60,"at":null}"#,
        r#"{"kind":"every","every_seconds":null}"#,
        r#"{"kind":"cron","expression":"0 9 * * 1","time_zone":"UTC","at":null}"#,
        r#"{"kind":"cron","expression":"0 9 * * 1","time_zone":"UTC","every_seconds":null}"#,
        r#"{"kind":"cron","expression":null,"time_zone":"UTC"}"#,
        r#"{"kind":"cron","expression":"0 9 * * 1","time_zone":null}"#,
    ] {
        assert!(serde_json::from_str::<CronRule>(bad).is_err(), "{bad}");
    }
}

#[test]
fn explicit_null_extras_are_rejected_on_every_delivery_kind() {
    for bad in [
        r#"{"kind":"session","bot_id":null}"#,
        r#"{"kind":"session","chat_id":null}"#,
        r#"{"kind":"isolated","parent_session_id":"01JCE7Y8Z6QK4M2N8V3T5B9X10","chat_id":null}"#,
        r#"{"kind":"isolated","parent_session_id":null}"#,
        r#"{"kind":"channel","channel":"telegram","chat_id":"42","parent_session_id":null}"#,
        r#"{"kind":"channel","channel":"telegram","chat_id":null}"#,
        r#"{"kind":"channel","channel":null,"chat_id":"42"}"#,
    ] {
        assert!(serde_json::from_str::<CronDelivery>(bad).is_err(), "{bad}");
    }
    // `bot_id` is optional in the channel shape, so an explicit null is
    // accepted and becomes an absent bot id.
    let value: CronDelivery = serde_json::from_str(
        r#"{"kind":"channel","channel":"telegram","chat_id":"42","bot_id":null}"#,
    )
    .unwrap();
    assert_eq!(
        serde_json::to_string(&value).unwrap(),
        r#"{"kind":"channel","channel":"telegram","chat_id":"42"}"#
    );
}

#[test]
fn cron_changed_is_daemon_scoped_and_live_only() {
    let spec = NotificationSpec::find("cron.changed").unwrap();
    assert_eq!(spec.scope, NotificationScope::Daemon);
    assert_eq!(spec.required_payload, ["job_id", "revision"]);
    assert!(matches!(spec.source, NotificationSource::LiveOnly));
}

#[test]
fn the_two_new_error_codes_are_appended() {
    assert_eq!(ErrorCode::CronInvalidRule.number(), 1043);
    assert_eq!(ErrorCode::CronInvalidRule.class(), ErrorClass::Validation);
    assert_eq!(ErrorCode::CronTimeout.number(), 1044);
    assert_eq!(ErrorCode::CronTimeout.class(), ErrorClass::Timeout);
}

#[test]
fn list_and_runs_reject_a_limit_outside_one_to_one_hundred() {
    for limit in [0, 101] {
        let list = validate_params::<CronListParams>(&json!({"limit": limit})).unwrap_err();
        assert_eq!(list.code, ErrorCode::InvalidParams, "cron.list {limit}");
        assert_eq!(list.details.unwrap()["field"], "limit", "cron.list {limit}");

        let runs = validate_params::<CronRunsParams>(&json!({
            "id": "01JCE7Y8Z6QK4M2N8V3T5B9X30",
            "limit": limit
        }))
        .unwrap_err();
        assert_eq!(runs.code, ErrorCode::InvalidParams, "cron.runs {limit}");
        assert_eq!(runs.details.unwrap()["field"], "limit", "cron.runs {limit}");
    }
    for limit in [1, 100] {
        validate_params::<CronListParams>(&json!({"limit": limit})).unwrap();
        validate_params::<CronRunsParams>(&json!({
            "id": "01JCE7Y8Z6QK4M2N8V3T5B9X30",
            "limit": limit
        }))
        .unwrap();
    }
}

#[test]
fn a_summary_has_no_prompt() {
    let view: CronView = serde_json::from_value(json!({
        "id": "01JCE7Y8Z6QK4M2N8V3T5B9X30",
        "title": "Morning ping",
        "payload": {"kind": "agent", "prompt": "ping me"},
        "rule": {"kind": "at", "at": "2026-10-29T00:01:00Z"},
        "delivery": {"kind": "session"},
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X10",
        "next_run_at": 1793232060000i64,
        "status": "active",
        "revision": 1,
        "consecutive_failures": 0,
        "last_run_at": null,
        "last_error": null,
        "created_at": 1793232000000i64,
        "updated_at": 1793232000000i64
    }))
    .unwrap();
    let summary = serde_json::to_value(CronSummary::from(&view)).unwrap();
    assert!(summary.get("prompt").is_none());
    assert_eq!(summary["id"], json!(view.id.to_string()));
    assert_eq!(
        view.session_id,
        SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X10").unwrap()
    );
}
