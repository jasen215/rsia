#![allow(dead_code, unused_imports)]
use rsia_protocol::ErrorCode;
use rsia_protocol::methods::{Method, SessionUiPageParams, validate_params};
use rsia_protocol::ui_page::{ToolStatusWire, UiFactsWire, UiNodeKindWire, UiNodeWire, UiPageWire};
use rsia_protocol::{SessionId, Timestamp};

#[test]
fn session_ui_page_is_a_query_with_the_frozen_types() {
    let method = Method::find("session.ui_page").expect("method is registered");
    assert_eq!(method.kind.as_str(), "query");
    assert_eq!(method.params_type, "SessionUiPageParams");
    assert_eq!(method.result_type, "UiPageWire");
}

#[test]
fn an_unknown_node_kind_keeps_its_type_name() {
    let raw = serde_json::json!({
        "type": "hologram",
        "projection": "x"
    });
    let kind: UiNodeKindWire = serde_json::from_value(raw).unwrap();
    assert_eq!(
        kind,
        UiNodeKindWire::Unsupported {
            kind: "hologram".into()
        }
    );
}

#[test]
fn page_wire_round_trips_with_every_section() {
    let page = UiPageWire {
        session_id: SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").unwrap(),
        agent_id: rsia_protocol::AgentId::parse("agent-a").unwrap(),
        workspace_id: rsia_protocol::WorkspaceId::parse("workspace-a").unwrap(),
        title: "demo".into(),
        security_profile: None,
        last_seq: 7,
        nodes: vec![UiNodeWire {
            id: "call-1".into(),
            seq: 7,
            turn_id: None,
            created_at: Timestamp::from_millis(0),
            revision: 2,
            kind: UiNodeKindWire::ToolCall {
                call_id: rsia_protocol::ToolCallId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1C").unwrap(),
                parent_call_id: None,
                tool: "bash".into(),
                args_summary: "$ cargo test".into(),
                status: ToolStatusWire::Running,
                elapsed_ms: Some(1200),
                result_summary: String::new(),
                truncated: false,
                receipt: None,
            },
        }],
        facts: UiFactsWire::default(),
        has_more: false,
        next_before_seq: None,
    };
    let text = serde_json::to_string(&page).unwrap();
    let back: UiPageWire = serde_json::from_str(&text).unwrap();
    assert_eq!(back, page);
}

#[test]
fn a_zero_limit_is_invalid_params_naming_the_limit() {
    let error = validate_params::<SessionUiPageParams>(&serde_json::json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "limit": 0
    }))
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["path"], "params.limit");
}

#[test]
fn a_negative_before_seq_is_invalid_params() {
    let error = validate_params::<SessionUiPageParams>(&serde_json::json!({
        "session_id": "01JCE7Y8Z6QK4M2N8V3T5B9X1B",
        "before_seq": -1
    }))
    .unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
}

#[test]
fn an_old_usage_without_cache_decodes() {
    let wire: rsia_protocol::ui_page::UsageViewWire = serde_json::from_value(serde_json::json!({
        "cached_tokens": 7,
        "context_tokens": 1024
    }))
    .unwrap();
    assert_eq!(wire.cached_tokens, Some(7));
    assert!(wire.cache.is_none());
    let json = serde_json::to_value(&wire).expect("usage serializes");
    assert!(json.get("cache").is_none());
}

#[test]
fn cache_scopes_round_trip_and_an_absent_turn_is_omitted() {
    use rsia_protocol::ui_page::{CacheCountsWire, CacheUsageWire, UsageViewWire};

    let wire = UsageViewWire {
        context_tokens: None,
        context_window: None,
        output_tokens: None,
        cached_tokens: Some(0),
        cost_micros: None,
        cache: Some(CacheUsageWire {
            session: Some(CacheCountsWire {
                read_tokens: 500,
                write_tokens: Some(20),
                prompt_tokens: 1000,
            }),
            turn: None,
        }),
    };
    let text = serde_json::to_string(&wire).unwrap();
    assert!(text.contains("\"session\""));
    assert!(!text.contains("\"turn\""));
    let back: UsageViewWire = serde_json::from_str(&text).unwrap();
    assert_eq!(back, wire);
}
