#![allow(dead_code, unused_imports)]
//! The channel protocol surface: identifiers, reserved ids, error code, the
//! six frozen methods, and the two whitelisted views.

use std::collections::BTreeSet;

use rsia_protocol::*;
use serde_json::json;

#[test]
fn bot_id_and_channel_id_use_the_closed_lowercase_shape() {
    assert!(BotId::parse("pa").is_ok());
    assert!(BotId::parse("work-1_2").is_ok());
    for bad in [
        "Work Bot",
        "Work",
        "",
        "-pa",
        "pa!",
        "a".repeat(33).as_str(),
    ] {
        assert_eq!(BotId::parse(bad).unwrap_err().code, ErrorCode::Validation_);
    }
    assert!(ChannelId::parse("feishu").is_ok());
    assert!(ChannelId::parse("Feishu").is_err());
}

#[test]
fn wire_values_are_validated_on_deserialize() {
    assert!(serde_json::from_str::<BotId>("\"Work Bot\"").is_err());
    assert!(serde_json::from_str::<ChannelId>("\"Feishu\"").is_err());
    assert!(serde_json::from_str::<PeerId>("\"\"").is_err());

    assert_eq!(
        serde_json::from_str::<BotId>("\"pa\"").unwrap(),
        BotId::parse("pa").unwrap()
    );
    assert_eq!(
        serde_json::from_str::<ChannelId>("\"feishu\"").unwrap(),
        ChannelId::parse("feishu").unwrap()
    );
    assert_eq!(
        serde_json::from_str::<PeerId>("\"ou_alice\"").unwrap(),
        PeerId::new("ou_alice")
    );

    let error =
        validate_params::<ChannelBindingsParams>(&json!({"bot_id": "Work Bot"})).unwrap_err();
    assert_eq!(error.code, ErrorCode::InvalidParams);
}

#[test]
fn client_id_channel_is_reserved_and_distinct() {
    assert_eq!(ClientId::CHANNEL.to_string(), "01JCE7Y8Z6QK4M2N8V3T5B9X01");
    assert_ne!(ClientId::CHANNEL, ClientId::IMPORTED);
}

#[test]
fn too_many_requests_is_appended_without_moving_other_codes() {
    assert_eq!(ErrorCode::TooManyRequests.number(), 1042);
    assert_eq!(ErrorCode::TooManyRequests.as_str(), "too_many_requests");
    assert_eq!(ErrorCode::TooManyRequests.class(), ErrorClass::Conflict);
    assert!(ErrorCode::TooManyRequests.retryable());
    assert_eq!(ErrorCode::CursorInvalid.number(), 1036);
}

#[test]
fn the_six_channel_methods_are_in_the_frozen_catalog() {
    let names = [
        "channel.status",
        "channel.bindings",
        "channel.pair.pending",
        "channel.pair.approve",
        "channel.pair.deny",
        "channel.unbind",
    ];
    for name in names {
        assert!(Method::find(name).is_some(), "{name}");
    }
    assert_eq!(
        Method::find("channel.status").unwrap().kind,
        MethodKind::Query
    );
    assert_eq!(
        Method::find("channel.pair.approve").unwrap().kind,
        MethodKind::Command
    );
    assert_eq!(
        Method::find("channel.pair.approve").unwrap().params_type,
        "ChannelPairApproveParams"
    );
    assert_eq!(
        Method::find("channel.bindings").unwrap().result_type,
        "Page<ChannelBindingView>"
    );
}

#[test]
fn binding_view_never_carries_a_target_or_a_secret() {
    let json = serde_json::to_value(ChannelBindingView {
        binding_id: BindingId::new(),
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::parse("pa").unwrap(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_alice"),
        label: None,
        status: BindingStatus::Normal,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_dir: None,
        paired_at: Timestamp::from_millis(1_793_232_000_000),
    })
    .unwrap();
    let keys: BTreeSet<_> = json.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "binding_id",
            "bot_id",
            "channel_id",
            "label",
            "memory_injection",
            "paired_at",
            "shared_dir",
            "status",
            "target_id",
            "target_kind",
            "tool_profile"
        ]
        .into_iter()
        .map(String::from)
        .collect()
    );
    assert!(!json.to_string().contains("agent_id"));
    assert!(!json.to_string().contains("workspace_id"));
    assert!(!json.to_string().contains("secret"));
}

#[test]
fn bot_status_is_an_explicit_whitelist() {
    let json = serde_json::to_value(BotStatus {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::parse("pa").unwrap(),
        enabled: true,
        health: ChannelHealth::Healthy,
        phase: ChannelPhase::Listening,
        agent_id: Some(AgentId::parse("agent-a").unwrap()),
        workspace_id: Some(WorkspaceId::parse("workspace-a").unwrap()),
        app_identity: "feishu:cli_a1".to_string(),
        last_inbound_at: Some(Timestamp::from_millis(1_793_232_000_000)),
        last_outbound_at: None,
        pending_outbox: 0,
        active_runs: 0,
        reconnect_attempts: 0,
        degraded_reason: None,
    })
    .unwrap();
    let keys: BTreeSet<_> = json.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        keys,
        [
            "active_runs",
            "agent_id",
            "app_identity",
            "bot_id",
            "channel_id",
            "degraded_reason",
            "enabled",
            "health",
            "last_inbound_at",
            "last_outbound_at",
            "pending_outbox",
            "phase",
            "reconnect_attempts",
            "workspace_id"
        ]
        .into_iter()
        .map(String::from)
        .collect()
    );
    assert!(json.get("app_secret").is_none());
    assert!(json.get("app_secret_ref").is_none());
}
