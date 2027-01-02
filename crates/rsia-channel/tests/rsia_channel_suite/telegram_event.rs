//! Telegram update mapping tests (spec 110.1 task 5).

use rsia_channel::ChannelError;
use rsia_channel::telegram::{ParsedUpdate, TelegramIdentity, parse_update};
use rsia_channel::{
    BotId, ChannelId, ChannelLifecycle, ChannelLifecycleKind, InboundEvent, TargetKind, Timestamp,
};
use serde_json::{Value, json};

fn me() -> TelegramIdentity {
    TelegramIdentity {
        id: 99,
        username: Some("rsia_bot".into()),
    }
}

fn bot() -> BotId {
    BotId::parse("pa").unwrap()
}

fn ts() -> Timestamp {
    Timestamp::from_millis(1_793_232_000_000)
}

fn update(kind: &str, value: Value) -> Value {
    json!({ "update_id": 7, kind: value })
}

fn parse(value: Value) -> Result<ParsedUpdate, ChannelError> {
    parse_update(&value, &bot(), &me(), ts())
}

fn event(value: Value) -> InboundEvent {
    match parse(value).expect("update parses") {
        ParsedUpdate::Message(event) => event,
        other => panic!("expected a message, got {other:?}"),
    }
}

fn lifecycle(value: Value) -> ChannelLifecycle {
    match parse(value).expect("update parses") {
        ParsedUpdate::Lifecycle(lifecycle) => lifecycle,
        other => panic!("expected a lifecycle event, got {other:?}"),
    }
}

fn ignored(value: Value) -> &'static str {
    match parse(value).expect("update parses") {
        ParsedUpdate::Ignore(reason) => reason,
        other => panic!("expected an ignore, got {other:?}"),
    }
}

fn private_message(text: &str) -> Value {
    update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": 42, "type": "private" },
            "from": { "id": 42, "first_name": "Ada" },
            "text": text,
        }),
    )
}

fn group_message(text: &str) -> Value {
    update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": -100, "type": "group", "title": "Team" },
            "from": { "id": 42, "first_name": "Ada" },
            "text": text,
        }),
    )
}

#[test]
fn a_private_message_maps_to_a_direct_event() {
    let event = event(private_message("hi"));
    assert_eq!(event.channel_id, ChannelId::new("telegram"));
    assert_eq!(event.bot_id, bot());
    assert_eq!(event.target_kind, Some(TargetKind::Direct));
    assert_eq!(event.target_id.as_str(), "42");
    assert_eq!(event.thread_id, None);
    assert_eq!(event.external_id, "m:42:1001");
    assert_eq!(event.platform_message_id, "1001");
    assert_eq!(event.sender_id.as_str(), "42");
    assert_eq!(event.sender_name.as_deref(), Some("Ada"));
    assert_eq!(event.text.as_deref(), Some("hi"));
    assert!(event.bot_identity_known);
    assert!(!event.mentions_bot);
    assert!(!event.sender_is_bot);
    assert_eq!(event.received_at, ts());
    assert_eq!(event.parent_message_id, None);
    assert_eq!(event.root_message_id, None);
    assert_eq!(event.target_label, None);
}

#[test]
fn a_group_message_maps_to_a_group_event_with_the_chat_id() {
    let event = event(group_message("hi"));
    assert_eq!(event.target_kind, Some(TargetKind::Group));
    assert_eq!(event.target_id.as_str(), "-100");
    assert_eq!(event.target_label.as_deref(), Some("Team"));
    assert_eq!(event.sender_id.as_str(), "42");
    assert_eq!(event.external_id, "m:-100:1001");
}

#[test]
fn a_supergroup_topic_message_carries_its_thread() {
    let mut value = group_message("hi");
    value["message"]["chat"]["type"] = json!("supergroup");
    value["message"]["message_thread_id"] = json!(17);
    assert_eq!(
        event(value).thread_id.as_ref().map(ToString::to_string),
        Some("17".into())
    );

    let mut value = group_message("hi");
    value["message"]["message_thread_id"] = json!("17");
    assert_eq!(
        event(value).thread_id.as_ref().map(ToString::to_string),
        Some("17".into())
    );
}

#[test]
fn a_zero_thread_id_is_the_general_topic() {
    for thread in [json!(0), json!(""), json!("not-a-number")] {
        let mut value = group_message("hi");
        value["message"]["message_thread_id"] = thread.clone();
        assert_eq!(event(value).thread_id, None, "{thread}");
    }
}

#[test]
fn an_unknown_chat_type_is_ignored() {
    let mut value = private_message("hi");
    value["message"]["chat"]["type"] = json!("channel");
    assert_eq!(ignored(value), "unsupported_chat");
}

#[test]
fn a_media_message_has_no_text() {
    let value = update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": 42, "type": "private" },
            "from": { "id": 42, "first_name": "Ada" },
            "voice": { "file_id": "v1" },
        }),
    );
    assert_eq!(event(value).text, None);
}

#[test]
fn a_photo_with_a_caption_is_media_not_text() {
    let value = update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": 42, "type": "private" },
            "from": { "id": 42, "first_name": "Ada" },
            "photo": [{ "file_id": "p1" }],
            "caption": "look",
        }),
    );
    assert_eq!(event(value).text, None);
}

#[test]
fn a_service_message_without_text_is_ignored() {
    let value = update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": 42, "type": "private" },
            "from": { "id": 42, "first_name": "Ada" },
            "new_chat_members": [{ "id": 7, "first_name": "Bob" }],
        }),
    );
    assert_eq!(ignored(value), "service_message");
}

#[test]
fn a_migration_message_is_ignored_as_chat_migrated() {
    let value = update(
        "message",
        json!({
            "message_id": 1001,
            "chat": { "id": -100, "type": "group" },
            "from": { "id": 42, "first_name": "Ada" },
            "migrate_to_chat_id": -100_200,
        }),
    );
    assert_eq!(ignored(value), "chat_migrated");
}

#[test]
fn a_callback_becomes_a_direct_command_event() {
    let value = update(
        "callback_query",
        json!({
            "id": "cb1",
            "from": { "id": 42, "first_name": "Ada" },
            "data": "/approve a1b2",
            "message": { "message_id": 1001 },
        }),
    );
    let event = event(value);
    assert_eq!(event.text.as_deref(), Some("/approve a1b2"));
    assert_eq!(event.target_kind, Some(TargetKind::Direct));
    assert_eq!(event.target_id.as_str(), "42");
    assert_eq!(event.sender_id.as_str(), "42");
    assert_eq!(event.sender_name.as_deref(), Some("Ada"));
    assert_eq!(event.external_id, "card:cb1");
    assert_eq!(event.platform_message_id, "1001");
    assert!(event.mentions_bot);
    assert!(event.bot_identity_known);
    assert!(!event.sender_is_bot);
    assert_eq!(event.parent_message_id, None);
    assert_eq!(event.thread_id, None);
    assert_eq!(event.target_label, None);
}

#[test]
fn an_inline_callback_is_ignored() {
    let value = update(
        "callback_query",
        json!({
            "id": "cb1",
            "from": { "id": 42 },
            "data": "/approve a1b2",
            "inline_message_id": "inline1",
        }),
    );
    assert_eq!(ignored(value), "inline_callback");
}

#[test]
fn a_bare_or_over_long_command_is_a_protocol_error() {
    for data in ["/approve", "/approve a b", "/stop a1b2"] {
        let value = update(
            "callback_query",
            json!({
                "id": "cb1",
                "from": { "id": 42 },
                "data": data,
                "message": { "message_id": 1001 },
            }),
        );
        assert_eq!(parse(value).unwrap_err().label(), "protocol", "{data}");
    }
}

#[test]
fn a_membership_change_maps_to_bot_removed() {
    let value = update(
        "my_chat_member",
        json!({
            "chat": { "id": -100, "type": "supergroup", "title": "Team" },
            "new_chat_member": { "status": "left", "user": { "id": 99, "is_bot": true } },
        }),
    );
    let lifecycle = lifecycle(value);
    assert_eq!(lifecycle.channel_id, ChannelId::new("telegram"));
    assert_eq!(lifecycle.bot_id, bot());
    assert_eq!(lifecycle.kind, ChannelLifecycleKind::BotRemoved);
    assert_eq!(lifecycle.target_kind, TargetKind::Group);
    assert_eq!(lifecycle.target_id.as_str(), "-100");
    assert_eq!(lifecycle.thread_id, None);
}

#[test]
fn a_membership_that_does_not_remove_the_bot_is_ignored() {
    let value = update(
        "my_chat_member",
        json!({
            "chat": { "id": -100, "type": "group" },
            "new_chat_member": { "status": "member" },
        }),
    );
    assert_eq!(ignored(value), "membership_unchanged");
}

#[test]
fn an_unsupported_update_is_ignored() {
    for kind in ["edited_message", "channel_post", "message_reaction"] {
        assert_eq!(
            ignored(update(kind, json!({ "id": 1 }))),
            "unsupported_update"
        );
    }
}

#[test]
fn an_update_without_an_update_id_is_a_protocol_error() {
    let mut value = private_message("hi");
    value.as_object_mut().unwrap().remove("update_id");
    assert_eq!(parse(value).unwrap_err().label(), "protocol");

    let mut value = private_message("hi");
    value["update_id"] = json!("not-a-number");
    assert_eq!(parse(value).unwrap_err().label(), "protocol");
}

#[test]
fn a_mention_entity_addresses_the_bot() {
    let mut value = private_message("@rsia_bot hello");
    value["message"]["entities"] = json!([{ "type": "mention", "offset": 0, "length": 9 }]);
    assert!(event(value).mentions_bot);
}

#[test]
fn a_text_mention_addresses_only_the_bot() {
    let mut value = private_message("Ada");
    value["message"]["entities"] =
        json!([{ "type": "text_mention", "offset": 0, "length": 3, "user": { "id": 99 } }]);
    assert!(event(value).mentions_bot);

    let mut value = private_message("Ada");
    value["message"]["entities"] =
        json!([{ "type": "text_mention", "offset": 0, "length": 3, "user": { "id": 7 } }]);
    assert!(!event(value).mentions_bot);
}

#[test]
fn a_command_with_the_bot_suffix_addresses_the_bot() {
    let mut value = private_message("/stop@rsia_bot");
    value["message"]["entities"] = json!([{ "type": "bot_command", "offset": 0, "length": 14 }]);
    assert!(event(value).mentions_bot);
}

#[test]
fn a_mention_inside_inline_code_does_not_address_the_bot() {
    let mut value = private_message("`@rsia_bot` is a sample");
    value["message"]["entities"] = json!([{ "type": "code", "offset": 0, "length": 11 }]);
    assert!(!event(value).mentions_bot);
}

#[test]
fn an_entity_after_an_emoji_is_sliced_by_utf16_units() {
    let mut value = group_message("😀 @rsia_bot hi");
    value["message"]["entities"] = json!([{ "type": "mention", "offset": 3, "length": 9 }]);
    let event = event(value);
    assert!(event.mentions_bot);
    assert_eq!(event.text.as_deref(), Some("😀 hi"));
}

#[test]
fn an_out_of_range_entity_is_ignored() {
    let mut value = private_message("@rsia_bot hello");
    value["message"]["entities"] = json!([{ "type": "mention", "offset": 500, "length": 9 }]);
    assert!(!event(value).mentions_bot);
}

#[test]
fn a_group_mention_is_removed_and_spaces_collapsed() {
    let mut value = group_message("hello @rsia_bot world");
    value["message"]["entities"] = json!([{ "type": "mention", "offset": 6, "length": 9 }]);
    assert_eq!(event(value).text.as_deref(), Some("hello world"));
}

#[test]
fn a_command_suffix_is_stripped() {
    let mut value = private_message("/stop@rsia_bot");
    value["message"]["entities"] = json!([{ "type": "bot_command", "offset": 0, "length": 14 }]);
    assert_eq!(event(value).text.as_deref(), Some("/stop"));
}

#[test]
fn start_becomes_help_in_every_chat() {
    for (text, entities) in [
        ("/start", json!(null)),
        (
            "/start@rsia_bot",
            json!([{ "type": "bot_command", "offset": 0, "length": 15 }]),
        ),
        (
            "/start@rsia_bot payload",
            json!([{ "type": "bot_command", "offset": 0, "length": 15 }]),
        ),
        ("/start payload", json!(null)),
    ] {
        let mut value = private_message(text);
        if !entities.is_null() {
            value["message"]["entities"] = entities;
        }
        assert_eq!(event(value).text.as_deref(), Some("/help"), "{text}");
    }

    let mut value = group_message("/start@rsia_bot");
    value["message"]["entities"] = json!([{ "type": "bot_command", "offset": 0, "length": 15 }]);
    assert_eq!(event(value).text.as_deref(), Some("/help"));
}

#[test]
fn an_anonymous_admin_is_a_bot_sender() {
    let mut value = private_message("hi");
    value["message"]["from"]["is_bot"] = json!(true);
    assert!(event(value).sender_is_bot);
}

#[test]
fn a_reply_carries_its_parent_message() {
    let mut value = private_message("hi");
    value["message"]["reply_to_message"] = json!({ "message_id": 77 });
    assert_eq!(event(value).parent_message_id.as_deref(), Some("77"));
}

#[test]
fn external_ids_are_stable_and_never_use_update_id() {
    let mut first = private_message("hi");
    first["update_id"] = json!(1);
    let mut second = private_message("hi");
    second["update_id"] = json!(2);
    assert_eq!(event(first).external_id, "m:42:1001");
    assert_eq!(event(second).external_id, "m:42:1001");
}

#[test]
fn a_direct_message_never_carries_a_thread() {
    let mut value = private_message("hi");
    value["message"]["message_thread_id"] = json!(17);
    assert_eq!(event(value).thread_id, None);
}

#[test]
fn a_migration_is_ignored_before_sender_and_message_id_are_required() {
    let value = update(
        "message",
        json!({
            "chat": { "id": -100, "type": "group" },
            "migrate_to_chat_id": -100_200,
        }),
    );
    assert_eq!(ignored(value), "chat_migrated");
}

#[test]
fn a_service_message_is_ignored_before_sender_and_message_id_are_required() {
    let value = update(
        "message",
        json!({
            "chat": { "id": 42, "type": "private" },
            "new_chat_members": [{ "id": 7 }],
        }),
    );
    assert_eq!(ignored(value), "service_message");
}

#[test]
fn a_command_suffix_must_match_the_whole_bot_name() {
    for (text, length, expected_mention, expected_text) in [
        ("/foo@rsia_botx", 14, false, "/foo@rsia_botx"),
        ("/stop", 5, false, "/stop"),
        ("/foo@rsia_bot", 13, true, "/foo"),
    ] {
        let mut value = group_message(text);
        value["message"]["entities"] =
            json!([{ "type": "bot_command", "offset": 0, "length": length }]);
        let event = event(value);
        assert_eq!(event.mentions_bot, expected_mention, "{text}");
        assert_eq!(event.text.as_deref(), Some(expected_text), "{text}");
    }
}

#[test]
fn a_removed_mention_collapses_the_space_run_at_the_cut() {
    for (text, offset, expected) in [
        ("hello  @rsia_bot  world", 7, "hello world"),
        ("@rsia_bot hello", 0, "hello"),
        ("hello @rsia_bot", 6, "hello"),
        ("(@rsia_bot)", 1, "()"),
        ("a@rsia_botb", 1, "ab"),
    ] {
        let mut value = group_message(text);
        value["message"]["entities"] =
            json!([{ "type": "mention", "offset": offset, "length": 9 }]);
        assert_eq!(event(value).text.as_deref(), Some(expected), "{text}");
    }
}

#[test]
fn a_group_text_mention_addresses_only_the_bot() {
    let mut value = group_message("@Ada hello");
    value["message"]["entities"] =
        json!([{ "type": "text_mention", "offset": 0, "length": 4, "user": { "id": 99 } }]);
    let mentioned = event(value);
    assert!(mentioned.mentions_bot);
    assert_eq!(mentioned.text.as_deref(), Some("hello"));

    let mut value = group_message("@Bob hello");
    value["message"]["entities"] =
        json!([{ "type": "text_mention", "offset": 0, "length": 4, "user": { "id": 7 } }]);
    let not_mentioned = event(value);
    assert!(!not_mentioned.mentions_bot);
    assert_eq!(not_mentioned.text.as_deref(), Some("@Bob hello"));
}
