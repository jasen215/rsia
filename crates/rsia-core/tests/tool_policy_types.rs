#![allow(dead_code, unused_imports)]
//! p45 acceptance for policy types, limit narrowing, and failure mapping
//! (spec 45 rules 3, 15, 17).

use rsia_core::tools::policy::*;
use rsia_extension::{Capability, Limits, ToolId};
use rsia_protocol::{
    BlobRef, BotId, ChannelId, ConversationKey, ErrorCode, PeerId, SessionId, TargetKind, ThreadId,
};

fn spec_with_timeout(timeout_ms: u64) -> rsia_extension::ToolSpec {
    let mut spec = rsia_extension::ToolSpec::new(
        ToolId::new("test.tool").unwrap(),
        "test_tool",
        "test",
        serde_json::json!({"type": "object"}),
        rsia_extension::ToolSource::Builtin,
    );
    spec.timeout_ms = timeout_ms;
    spec.max_output_bytes = 0;
    spec
}

#[test]
fn a_channel_route_carries_the_full_conversation_key() {
    let key = ConversationKey {
        channel_id: ChannelId::new("feishu-main"),
        bot_id: BotId::new("rsia-bot"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group_1"),
        thread_id: Some(ThreadId::new("omt_thread_9")),
    };
    // The key is the payload shape the bridge serializes; a route built from a
    // decoded key must carry exactly those values, not a transposed field.
    let wire = serde_json::to_value(&key).expect("a conversation key serializes");
    let decoded: ConversationKey =
        serde_json::from_value(wire).expect("a conversation key round-trips");

    let route = ApprovalRoute::channel(&decoded);
    let ApprovalRoute::Channel {
        channel_id,
        bot_id,
        target_kind,
        target_id,
        thread_id,
    } = route
    else {
        panic!("a conversation key must produce a channel route");
    };
    assert_eq!(channel_id, decoded.channel_id);
    assert_eq!(bot_id, decoded.bot_id);
    assert_eq!(target_kind, decoded.target_kind);
    assert_eq!(target_id, decoded.target_id);
    assert_eq!(thread_id, decoded.thread_id);
}

#[test]
fn always_ask_is_trimmed_deduplicated_and_star_matches() {
    let policy = ToolPolicy::new(
        rsia_protocol::PresetId::new(),
        1,
        vec![Capability::FsRead],
        rsia_protocol::ApprovalPolicy::Ask,
        vec![
            " shell.exec ".into(),
            "shell.exec".into(),
            "*".into(),
            "  ".into(),
        ],
        ApprovalRoute::Connection,
        60_000,
        SessionId::new(),
        None,
        BlobRef::parse(&"0".repeat(64)).expect("a 64-digit hex blob ref is valid"),
        None,
        rsia_core::tools::shell::ExecutionBackend::Process,
    );
    assert_eq!(
        policy
            .always_ask
            .iter()
            .map(ToolId::as_str)
            .collect::<Vec<_>>(),
        ["*", "shell.exec"]
    );
    assert!(policy.asks_always(&ToolId::new("fs.read").unwrap()));
}

#[test]
fn effective_timeout_is_the_smallest_and_zero_spec_means_no_deadline() {
    let spec = spec_with_timeout(5_000);
    assert_eq!(
        effective_limits(&spec, Limits::new(3_000, 100), Some(Limits::new(4_000, 0))).unwrap(),
        EffectiveLimits {
            timeout_ms: Some(3_000),
            max_output_bytes: Some(100)
        }
    );
    let unlimited = spec_with_timeout(0);
    assert_eq!(
        effective_limits(&unlimited, Limits::new(u64::MAX, 0), None).unwrap(),
        EffectiveLimits {
            timeout_ms: None,
            max_output_bytes: None
        }
    );
}

#[test]
fn a_spec_max_timeout_is_unbounded() {
    assert_eq!(
        effective_limits(&spec_with_timeout(u64::MAX), Limits::new(u64::MAX, 0), None).unwrap(),
        EffectiveLimits {
            timeout_ms: None,
            max_output_bytes: None
        }
    );
}

#[test]
fn request_timeout_zero_is_invalid_params() {
    let error = effective_limits(
        &spec_with_timeout(1_000),
        Limits::new(u64::MAX, 0),
        Some(Limits::new(0, 0)),
    )
    .unwrap_err();
    assert_eq!(error.code(), ErrorCode::InvalidParams);
    assert_eq!(error.details()["field"], "request_limits.timeout_ms");
}

#[test]
fn approval_denial_maps_to_the_wire_reason() {
    let failure = PolicyError::ApprovalDenied {
        reason: ApprovalDenyReason::Timeout,
        message: "approval timed out".into(),
    }
    .into_failure();
    assert_eq!(failure.code, ErrorCode::ApprovalDenied);
    assert_eq!(failure.details["reason"], "timeout");
}

#[test]
fn the_approval_denial_vocabulary_names_every_terminal_word() {
    for (reason, name) in [
        (ApprovalDenyReason::Denied, "denied"),
        (ApprovalDenyReason::Timeout, "timeout"),
        (ApprovalDenyReason::Cancelled, "cancelled"),
        (ApprovalDenyReason::NoApprover, "no_approver"),
        (ApprovalDenyReason::RouteFailed, "route_failed"),
        (ApprovalDenyReason::TooManyPending, "too_many_pending"),
        (ApprovalDenyReason::Estop, "estop"),
        (ApprovalDenyReason::Conflict, "conflict"),
    ] {
        assert_eq!(reason.as_str(), name);
        assert_eq!(
            serde_json::to_value(reason).unwrap(),
            serde_json::json!(name)
        );
    }
}
