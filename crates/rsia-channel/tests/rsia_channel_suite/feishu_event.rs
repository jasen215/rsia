//! Feishu `im.message.receive_v1` event mapping (spec 110 §3.3).
//!
//! The fixtures are recorded platform payloads; the parser is pure, so each
//! one maps to the same contract fields every time.

use std::path::Path;

use rsia_channel::feishu::event::{
    EVENT_BOT_REMOVED, EVENT_CHAT_DISBANDED, EVENT_MESSAGE_RECEIVE, parse_lifecycle_event,
    parse_message_event, peer_hash,
};
use rsia_channel::feishu::event::{EVENT_CARD_ACTION, parse_card_action};
use rsia_channel::{
    BotId, ChannelError, ChannelId, ChannelLifecycleKind, PeerId, TargetKind, ThreadId, Timestamp,
};
use serde_json::{Value, json};

fn load(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/rsia_channel_suite/fixtures/feishu")
        .join(name);
    let bytes = std::fs::read(&path).unwrap_or_else(|error| {
        panic!("read fixture {}: {error}", path.display());
    });
    serde_json::from_slice(&bytes).unwrap_or_else(|error| {
        panic!("parse fixture {}: {error}", path.display());
    })
}

fn bot() -> BotId {
    BotId::parse("pa").unwrap()
}

fn identity() -> PeerId {
    PeerId::new("ou_bot")
}

fn parse(value: &Value) -> rsia_channel::InboundEvent {
    parse_message_event(value, &bot(), Some(&identity()), Timestamp::from_millis(7))
        .unwrap()
        .unwrap()
}

fn group_payload(chat_type: &str, mentions: Value, extra: Value) -> Value {
    json!({
        "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_g"},
        "event": {
            "sender": {
                "sender_id": {"open_id": "ou_bob"},
                "sender_type": "user"
            },
            "message": {
                "message_id": "om_g",
                "chat_id": "oc_1",
                "chat_type": chat_type,
                "msg_type": "text",
                "content": json!({"text": "@_user_1 hi"}).to_string(),
                "mentions": mentions,
                "thread_id": extra.pointer("/thread_id").and_then(Value::as_str),
                "parent_id": extra.pointer("/parent_id").and_then(Value::as_str),
                "root_id": extra.pointer("/root_id").and_then(Value::as_str),
            }
        }
    })
}

#[test]
fn private_text_event_maps_every_contract_field() {
    let event = parse(&load("p2p_text.json"));
    assert_eq!(event.channel_id, ChannelId::new("feishu"));
    assert_eq!(event.bot_id, bot());
    assert_eq!(event.external_id, "evt_1");
    assert_eq!(event.platform_message_id, "om_1");
    assert_eq!(event.sender_id, PeerId::new("ou_alice"));
    assert_eq!(event.target_kind, Some(TargetKind::Direct));
    assert_eq!(event.target_id, PeerId::new("ou_alice"));
    assert!(!event.mentions_bot);
    assert!(event.bot_identity_known);
    assert!(!event.sender_is_bot);
    assert_eq!(event.text.as_deref(), Some("hello"));
    assert_eq!(event.received_at, Timestamp::from_millis(7));
}

#[test]
fn mention_placeholders_are_replaced_with_readable_names() {
    let event = parse(&load("p2p_mention.json"));
    assert_eq!(event.text.as_deref(), Some("@Alice hello"));
}

#[test]
fn group_event_reports_the_chat_as_its_target() {
    let event = parse(&load("group_text.json"));
    assert_eq!(event.target_kind, Some(TargetKind::Group));
    assert_eq!(event.target_id, PeerId::new("oc_group_eng"));
    assert_eq!(event.sender_id, PeerId::new("ou_bob"));
    assert_eq!(event.parent_message_id.as_deref(), Some("om_3"));
    assert_eq!(event.root_message_id.as_deref(), Some("om_3"));
    assert_eq!(event.text.as_deref(), Some("good morning everyone"));
}

#[test]
fn a_group_event_reports_every_addressing_fact() {
    let payload = group_payload(
        "group",
        json!([
            {"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Bot"},
            {"key": "@_user_2", "id": {"open_id": "ou_all"}, "name": "all"}
        ]),
        json!({
            "thread_id": "omt_1",
            "parent_id": "om_parent",
            "root_id": "om_root"
        }),
    );
    let event = parse(&payload);
    assert_eq!(event.target_kind, Some(TargetKind::Group));
    assert_eq!(event.target_id, PeerId::new("oc_1"));
    assert!(event.mentions_bot);
    assert!(!event.sender_is_bot);
    assert_eq!(event.thread_id, Some(ThreadId::parse("omt_1").unwrap()));
    assert_eq!(event.parent_message_id.as_deref(), Some("om_parent"));
    assert_eq!(event.root_message_id.as_deref(), Some("om_root"));
    // The bot's own mention is dropped from the text.
    assert_eq!(event.text.as_deref(), Some("hi"));
}

#[test]
fn at_all_alone_is_not_a_mention_of_the_bot() {
    let payload = group_payload(
        "group",
        json!([{"key": "@_all", "id": {"open_id": "ou_all"}, "name": "all"}]),
        json!({}),
    );
    let event = parse(&payload);
    assert!(!event.mentions_bot);
}

#[test]
fn a_post_message_mention_counts() {
    let payload = json!({
        "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_post"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_bob"}, "sender_type": "user"},
            "message": {
                "message_id": "om_post",
                "chat_id": "oc_1",
                "chat_type": "topic_group",
                "msg_type": "post",
                "content": json!({
                    "title": "Greeting",
                    "content": [[
                        {"tag": "at", "user_id": "ou_bot", "user_name": "Bot"},
                        {"tag": "text", "text": " hello"}
                    ]]
                }).to_string(),
                "mentions": []
            }
        }
    });
    let event = parse(&payload);
    assert!(event.mentions_bot);
    assert_eq!(event.target_kind, Some(TargetKind::Group));
    assert_eq!(event.text.as_deref(), Some("Greeting\n hello"));
}

#[test]
fn an_app_or_bot_sender_is_flagged() {
    for sender_type in ["app", "bot"] {
        let payload = json!({
            "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_bot"},
            "event": {
                "sender": {"sender_id": {"open_id": "ou_other"}, "sender_type": sender_type},
                "message": {
                    "message_id": "om_bot",
                    "chat_type": "p2p",
                    "msg_type": "text",
                    "content": json!({"text": "hi"}).to_string(),
                    "mentions": []
                }
            }
        });
        assert!(parse(&payload).sender_is_bot, "{sender_type}");
    }
}

#[test]
fn an_unknown_chat_type_reports_no_target_kind() {
    let payload = group_payload("secret_chat", json!([]), json!({}));
    let event = parse(&payload);
    assert_eq!(event.target_kind, None);
    // The sender is only a placeholder, never a real target.
    assert_eq!(event.target_id, PeerId::new("ou_bob"));
}

#[test]
fn an_unknown_identity_makes_mentions_unknowable() {
    let payload = group_payload(
        "group",
        json!([{"key": "@_user_1", "id": {"open_id": "ou_bot"}, "name": "Bot"}]),
        json!({}),
    );
    let event = parse_message_event(&payload, &bot(), None, Timestamp::from_millis(7))
        .unwrap()
        .unwrap();
    assert!(!event.mentions_bot);
    assert!(!event.bot_identity_known);
}

#[test]
fn image_event_has_no_text() {
    let event = parse(&load("p2p_image.json"));
    assert_eq!(event.text, None);
    assert_eq!(event.platform_message_id, "om_4");
}

#[test]
fn non_message_event_is_ignored() {
    assert!(
        parse_message_event(
            &json!({"header":{"event_type":"im.chat.updated_v1"}}),
            &bot(),
            None,
            Timestamp::from_millis(1),
        )
        .unwrap()
        .is_none()
    );
}

#[test]
fn missing_required_fields_are_protocol_errors() {
    let cases = [
        json!({
            "header": {"event_type": EVENT_MESSAGE_RECEIVE},
            "event": {"sender": {"sender_id": {"open_id": "ou_alice"}},
                      "message": {"message_id": "om_1", "chat_type": "p2p"}}
        }),
        json!({
            "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_1"},
            "event": {"sender": {"sender_id": {"open_id": "ou_alice"}},
                      "message": {"chat_type": "p2p"}}
        }),
        json!({
            "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_1"},
            "event": {"sender": {"sender_id": {}},
                      "message": {"message_id": "om_1", "chat_type": "p2p"}}
        }),
        json!({
            "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_1"},
            "event": {"sender": {"sender_id": {"open_id": "ou_alice"}},
                      "message": {"message_id": "om_1"}}
        }),
    ];
    for case in cases {
        let result = parse_message_event(&case, &bot(), None, Timestamp::from_millis(1));
        assert!(matches!(result, Err(ChannelError::Protocol(_))), "{case}");
    }
}

#[test]
fn live_message_type_spelling_is_accepted() {
    let payload = json!({
        "header": {"event_type": EVENT_MESSAGE_RECEIVE, "event_id": "evt_live"},
        "event": {
            "sender": {"sender_id": {"open_id": "ou_alice"}},
            "message": {
                "message_id": "om_live",
                "chat_type": "p2p",
                "message_type": "text",
                "content": "{\"text\":\"hello\"}"
            }
        }
    });
    let event = parse(&payload);
    assert_eq!(event.text.as_deref(), Some("hello"));
}

#[test]
fn lifecycle_events_map_to_their_kind() {
    let removed = json!({
        "header": {"event_type": EVENT_BOT_REMOVED},
        "event": {"chat_id": "oc_1"}
    });
    let event = parse_lifecycle_event(&removed, &bot()).unwrap().unwrap();
    assert_eq!(event.kind, ChannelLifecycleKind::BotRemoved);
    assert_eq!(event.target_kind, TargetKind::Group);
    assert_eq!(event.target_id, PeerId::new("oc_1"));
    assert_eq!(event.channel_id, ChannelId::new("feishu"));

    let disbanded = json!({
        "header": {"event_type": EVENT_CHAT_DISBANDED},
        "event": {"chat_id": "oc_2"}
    });
    let event = parse_lifecycle_event(&disbanded, &bot()).unwrap().unwrap();
    assert_eq!(event.kind, ChannelLifecycleKind::ChatDisbanded);

    assert!(
        parse_lifecycle_event(
            &json!({"header": {"event_type": "im.chat.updated_v1"}}),
            &bot()
        )
        .unwrap()
        .is_none()
    );
}

fn card_payload(value: Value) -> Value {
    json!({
        "header": {"event_id": "evt_card", "event_type": EVENT_CARD_ACTION},
        "event": {
            "operator": {"open_id": "ou_owner"},
            "action": {"value": value},
            "context": {"open_message_id": "om_card", "open_chat_id": "oc_dm"}
        }
    })
}

#[test]
fn card_action_synthesizes_an_approve_command() {
    let event = parse_card_action(
        &card_payload(json!({"c": "/approve a1b2"})),
        &bot(),
        Timestamp::from_millis(9),
    )
    .unwrap()
    .unwrap();
    assert_eq!(event.external_id, "card:evt_card");
    assert_eq!(event.platform_message_id, "om_card");
    assert_eq!(event.sender_id, PeerId::new("ou_owner"));
    assert_eq!(event.target_kind, Some(TargetKind::Direct));
    assert_eq!(event.target_id, PeerId::new("ou_owner"));
    assert_eq!(event.text.as_deref(), Some("/approve a1b2"));
    assert!(event.mentions_bot);
    assert!(event.bot_identity_known);
    assert!(!event.sender_is_bot);
    assert_eq!(event.received_at, Timestamp::from_millis(9));
}

#[test]
fn a_non_card_event_is_none() {
    let value = json!({
        "header": {"event_id": "evt_1", "event_type": EVENT_MESSAGE_RECEIVE},
        "event": {"message": {"message_id": "om_1", "chat_type": "p2p"}}
    });
    assert!(
        parse_card_action(&value, &bot(), Timestamp::from_millis(1))
            .unwrap()
            .is_none()
    );
}

#[test]
fn a_bare_or_over_long_command_is_rejected() {
    for value in [
        json!({"c": "/approve"}),
        json!({"c": "/approve a b"}),
        json!({"c": "/stop a1b2"}),
        json!({"c": 42}),
        json!("not an object"),
    ] {
        assert!(
            parse_card_action(&card_payload(value), &bot(), Timestamp::from_millis(1)).is_err()
        );
    }
}

#[test]
fn a_missing_operator_or_message_id_is_rejected() {
    let mut missing_operator = card_payload(json!({"c": "/deny a1b2"}));
    missing_operator["event"]["operator"] = json!({});
    assert!(parse_card_action(&missing_operator, &bot(), Timestamp::from_millis(1)).is_err());

    let mut missing_message = card_payload(json!({"c": "/deny a1b2"}));
    missing_message["event"]["context"] = json!({});
    assert!(parse_card_action(&missing_message, &bot(), Timestamp::from_millis(1)).is_err());
}

#[test]
fn peer_hash_is_eight_lowercase_hex_characters() {
    let hash = peer_hash(&PeerId::new("ou_alice"));
    assert_eq!(hash.len(), 8);
    assert!(
        hash.chars()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
    );
    assert_eq!(hash, "9cbb18e8");
}
