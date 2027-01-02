#![allow(dead_code, unused_imports)]
use rsia_protocol::{
    CUSTOM_KIND_WHITELIST, CandidateRef, ROUTE_ATTEMPT_KIND, ROUTE_DECISION_KIND,
    RouteAttemptOutcome, RouteAttemptPayload, RouteEntry, RouteFailure, RoutePlan, RouteSkip,
    SessionEvent, TurnReceipt, TurnUsage,
};

fn candidate(provider_id: &str, model: &str) -> CandidateRef {
    CandidateRef {
        provider_id: provider_id.into(),
        model: model.into(),
    }
}

#[test]
fn attempt_payload_round_trips_every_outcome() {
    let outcomes = [
        RouteAttemptOutcome::Committed,
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::RateLimited,
        },
        RouteAttemptOutcome::FailedAfterDelta {
            reason: RouteFailure::ServerError,
        },
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::ContextOverflow,
        },
        RouteAttemptOutcome::FailedBeforeDelta {
            reason: RouteFailure::QuotaExceeded,
        },
        RouteAttemptOutcome::Skipped {
            reason: RouteSkip::Cooldown,
        },
    ];
    for outcome in outcomes {
        let payload = RouteAttemptPayload {
            candidate: candidate("a", "m"),
            outcome,
            elapsed_ms: Some(12),
            usage: Some(TurnUsage::default()),
            effort: None,
        };
        let json = serde_json::to_string(&payload).expect("serialize");
        assert_eq!(
            serde_json::from_str::<RouteAttemptPayload>(&json).expect("deserialize"),
            payload
        );
    }
}

#[test]
fn context_overflow_failure_uses_the_snake_case_wire_name() {
    let json = serde_json::to_value(RouteFailure::ContextOverflow).expect("serialize");
    assert_eq!(json, serde_json::json!("context_overflow"));
    assert_eq!(
        serde_json::from_value::<RouteFailure>(json).expect("deserialize"),
        RouteFailure::ContextOverflow
    );
}

#[test]
fn quota_exceeded_uses_the_snake_case_wire_name() {
    let json = serde_json::to_value(RouteFailure::QuotaExceeded).expect("serialize");
    assert_eq!(json, serde_json::json!("quota_exceeded"));
    assert_eq!(
        serde_json::from_value::<RouteFailure>(json).expect("deserialize"),
        RouteFailure::QuotaExceeded
    );
}

#[test]
fn both_route_kinds_are_whitelisted_and_written_hidden() {
    assert!(CUSTOM_KIND_WHITELIST.contains(&ROUTE_ATTEMPT_KIND));
    assert!(CUSTOM_KIND_WHITELIST.contains(&ROUTE_DECISION_KIND));
    let event = SessionEvent::Custom {
        kind: ROUTE_ATTEMPT_KIND.into(),
        payload: serde_json::json!({}),
        display: false,
    };
    event.validate().expect("hidden custom event is valid");
}

#[test]
fn a_legacy_turn_receipt_decodes_without_provider_fields() {
    let receipt: TurnReceipt =
        serde_json::from_str(r#"{"turn_id":"01JCE7Y8Z6QK4M2N8V3T5B9X20","disposition":"started"}"#)
            .expect("legacy receipt decodes");
    assert_eq!(receipt.provider, None);
    assert_eq!(receipt.model, None);
}

#[test]
fn plan_order_preserves_config_order() {
    let entries = vec![
        RouteEntry {
            candidate: candidate("a", "m1"),
            skip: None,
        },
        // A skip reason must not disturb the order the plan carries.
        RouteEntry {
            candidate: candidate("b", "m2"),
            skip: Some(RouteSkip::Cooldown),
        },
        RouteEntry {
            candidate: candidate("c", "m3"),
            skip: None,
        },
    ];
    let plan = RoutePlan {
        max_attempts: 3,
        entries,
    };
    assert!(!plan.is_empty());
    assert_eq!(
        plan.order(),
        vec![
            candidate("a", "m1"),
            candidate("b", "m2"),
            candidate("c", "m3"),
        ]
    );
}
