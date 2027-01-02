#![allow(dead_code, unused_imports)]
//! The channel conversation vocabulary shared by every later adapter task
//! (spec 110.2 group chat).

use rsia_protocol::{
    BotId, ChannelId, ConversationKey, GroupToolProfile, MemberRole, MemberState, MemoryInjection,
    PairingId, PeerId, TargetKind, ThreadId,
};

#[test]
fn thread_id_rejects_an_empty_value_and_round_trips() {
    assert!(ThreadId::parse("").is_err());
    let id = ThreadId::parse("omt_123").unwrap();
    assert_eq!(id.as_str(), "omt_123");
    assert_eq!(serde_json::to_string(&id).unwrap(), "\"omt_123\"");
}

#[test]
fn conversation_key_json_is_stable_and_orders_directly_first() {
    let direct = ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("work"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("ou_1"),
        thread_id: None,
    };
    let group = ConversationKey {
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_1"),
        ..direct.clone()
    };
    assert_eq!(direct.target_kind.as_str(), "direct");
    assert_eq!(group.target_kind.as_str(), "group");
    assert!(direct < group);
}

#[test]
fn profile_and_member_wire_names_are_snake_case() {
    assert_eq!(GroupToolProfile::ReadOnly.as_str(), "read_only");
    assert_eq!(
        GroupToolProfile::parse("none"),
        Some(GroupToolProfile::None)
    );
    assert_eq!(MemberRole::Owner.as_str(), "owner");
    assert_eq!(MemberState::Candidate.as_str(), "candidate");
    assert_eq!(MemoryInjection::parse("off"), Some(MemoryInjection::Off));
    assert_eq!(
        serde_json::to_string(&TargetKind::Group).unwrap(),
        "\"group\""
    );
}

#[test]
fn pairing_id_round_trips_through_its_transparent_form() {
    let id = PairingId::new();
    assert_eq!(PairingId::parse(&id.to_string()).unwrap(), id);
    assert!(PairingId::parse("not-a-ulid").is_err());
}
