//! Telegram update parsing: one raw update becomes an inbound event, a
//! lifecycle event, or an explicit ignore reason.
//!
//! The parser is pure: it reads the Bot API JSON, the bot identity, and the
//! receive time, and never touches the network. Anything it does not
//! understand is an explicit [`ParsedUpdate::Ignore`], not a guess.

use rsia_protocol::Timestamp;
use serde_json::Value;

use super::api::TelegramIdentity;
use crate::{
    BotId, ChannelError, ChannelId, ChannelLifecycle, ChannelLifecycleKind, InboundEvent, PeerId,
    TargetKind, ThreadId,
};

/// The outcome of parsing one raw Telegram update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedUpdate {
    /// A user message, or a synthesized card callback command.
    Message(InboundEvent),
    /// A change to the bot's membership in a chat.
    Lifecycle(ChannelLifecycle),
    /// The update is deliberately not handled; the reason is log-safe.
    Ignore(&'static str),
}

/// The message fields that name media rather than text.
const MEDIA_FIELDS: [&str; 10] = [
    "photo",
    "voice",
    "audio",
    "document",
    "video",
    "video_note",
    "sticker",
    "animation",
    "contact",
    "location",
];

/// The poll field is checked separately so the list above stays a simple scan.
const POLL_FIELD: &str = "poll";

/// The callback verbs a rendered approval card may send.
const CALLBACK_VERBS: [&str; 3] = ["/approve", "/deny", "/always"];

/// Parse one raw update.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when a required field is missing or has
/// the wrong type. Unknown-but-well-formed updates are [`ParsedUpdate::Ignore`].
pub fn parse_update(
    update: &Value,
    bot: &BotId,
    me: &TelegramIdentity,
    received_at: Timestamp,
) -> Result<ParsedUpdate, ChannelError> {
    update
        .get("update_id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("update has no update_id".into()))?;

    if let Some(member) = update.get("my_chat_member") {
        return parse_membership(member, bot);
    }
    if let Some(callback) = update.get("callback_query") {
        return parse_callback(callback, bot, received_at);
    }
    if let Some(message) = update.get("message") {
        return parse_message(message, bot, me, received_at);
    }
    Ok(ParsedUpdate::Ignore("unsupported_update"))
}

/// Map one `message` update.
fn parse_message(
    message: &Value,
    bot: &BotId,
    me: &TelegramIdentity,
    received_at: Timestamp,
) -> Result<ParsedUpdate, ChannelError> {
    let chat = message
        .get("chat")
        .and_then(Value::as_object)
        .ok_or_else(|| ChannelError::Protocol("message has no chat".into()))?;
    let Some(target_kind) = chat_kind(chat.get("type").and_then(Value::as_str)) else {
        return Ok(ParsedUpdate::Ignore("unsupported_chat"));
    };
    let chat_id = chat
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("message chat has no id".into()))?;

    if message.get("migrate_to_chat_id").is_some() {
        return Ok(ParsedUpdate::Ignore("chat_migrated"));
    }
    let has_media = MEDIA_FIELDS
        .iter()
        .any(|field| message.get(*field).is_some())
        || message.get(POLL_FIELD).is_some();
    let text = message.get("text").and_then(Value::as_str);

    let (text, mentions_bot) = if has_media {
        (None, false)
    } else {
        let Some(text) = text else {
            return Ok(ParsedUpdate::Ignore("service_message"));
        };
        if text.is_empty() {
            return Ok(ParsedUpdate::Ignore("service_message"));
        }
        let entities = message
            .get("entities")
            .and_then(Value::as_array)
            .map(Vec::as_slice);
        let mentions_bot = mentions_bot(text, entities, me);
        let normalized = normalize_text(text, entities, target_kind, me);
        (Some(normalized), mentions_bot)
    };

    let sender = message
        .get("from")
        .and_then(Value::as_object)
        .ok_or_else(|| ChannelError::Protocol("message has no sender".into()))?;
    let sender_id = sender
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("message sender has no id".into()))?;
    let message_id = message
        .get("message_id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("message has no message_id".into()))?;

    let target_id = match target_kind {
        TargetKind::Direct => sender_id,
        TargetKind::Group => chat_id,
    };
    let target_label = match target_kind {
        TargetKind::Direct => None,
        TargetKind::Group => chat
            .get("title")
            .and_then(Value::as_str)
            .map(ToString::to_string),
    };
    let parent_message_id = message
        .get("reply_to_message")
        .and_then(|reply| reply.get("message_id"))
        .and_then(Value::as_i64)
        .map(|id| id.to_string());

    Ok(ParsedUpdate::Message(InboundEvent {
        channel_id: ChannelId::new("telegram"),
        bot_id: bot.clone(),
        external_id: format!("m:{chat_id}:{message_id}"),
        platform_message_id: message_id.to_string(),
        sender_id: PeerId::new(sender_id.to_string()),
        sender_name: sender_name(sender),
        target_kind: Some(target_kind),
        target_id: PeerId::new(target_id.to_string()),
        target_label,
        thread_id: thread_id(message, target_kind),
        parent_message_id,
        root_message_id: None,
        mentions_bot,
        bot_identity_known: true,
        sender_is_bot: sender
            .get("is_bot")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        text,
        received_at,
    }))
}

/// Map one `callback_query` update to a synthesized direct command.
fn parse_callback(
    callback: &Value,
    bot: &BotId,
    received_at: Timestamp,
) -> Result<ParsedUpdate, ChannelError> {
    let Some(message) = callback.get("message") else {
        return Ok(ParsedUpdate::Ignore("inline_callback"));
    };
    let data = callback
        .get("data")
        .and_then(Value::as_str)
        .ok_or_else(|| ChannelError::Protocol("callback carries no data".into()))?;
    let callback_id = callback
        .get("id")
        .and_then(Value::as_str)
        .ok_or_else(|| ChannelError::Protocol("callback carries no id".into()))?;
    let sender = callback
        .get("from")
        .and_then(Value::as_object)
        .ok_or_else(|| ChannelError::Protocol("callback carries no sender".into()))?;
    let sender_id = sender
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("callback sender has no id".into()))?;
    let message_id = message
        .get("message_id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("callback message has no message_id".into()))?;

    let tokens: Vec<&str> = data.split_whitespace().collect();
    let [verb, argument] = tokens.as_slice() else {
        return Err(ChannelError::Protocol(
            "callback does not carry a known two-token command".into(),
        ));
    };
    if !CALLBACK_VERBS.contains(verb) {
        return Err(ChannelError::Protocol(
            "callback does not carry a known two-token command".into(),
        ));
    }
    let text = format!("{verb} {argument}");
    let sender_id = PeerId::new(sender_id.to_string());

    Ok(ParsedUpdate::Message(InboundEvent {
        channel_id: ChannelId::new("telegram"),
        bot_id: bot.clone(),
        external_id: format!("card:{callback_id}"),
        platform_message_id: message_id.to_string(),
        sender_id: sender_id.clone(),
        sender_name: sender_name(sender),
        target_kind: Some(TargetKind::Direct),
        target_id: sender_id,
        target_label: None,
        thread_id: None,
        parent_message_id: None,
        root_message_id: None,
        mentions_bot: true,
        bot_identity_known: true,
        sender_is_bot: false,
        text: Some(text),
        received_at,
    }))
}

/// Map one `my_chat_member` update to a lifecycle event.
fn parse_membership(member: &Value, bot: &BotId) -> Result<ParsedUpdate, ChannelError> {
    let chat = member
        .get("chat")
        .and_then(Value::as_object)
        .ok_or_else(|| ChannelError::Protocol("membership has no chat".into()))?;
    let Some(target_kind) = chat_kind(chat.get("type").and_then(Value::as_str)) else {
        return Ok(ParsedUpdate::Ignore("unsupported_chat"));
    };
    let chat_id = chat
        .get("id")
        .and_then(Value::as_i64)
        .ok_or_else(|| ChannelError::Protocol("membership chat has no id".into()))?;
    let status = member
        .get("new_chat_member")
        .and_then(|changed| changed.get("status"))
        .and_then(Value::as_str)
        .ok_or_else(|| ChannelError::Protocol("membership has no member update".into()))?;
    if !matches!(status, "left" | "kicked") {
        return Ok(ParsedUpdate::Ignore("membership_unchanged"));
    }

    Ok(ParsedUpdate::Lifecycle(ChannelLifecycle {
        channel_id: ChannelId::new("telegram"),
        bot_id: bot.clone(),
        target_kind,
        target_id: PeerId::new(chat_id.to_string()),
        thread_id: None,
        kind: ChannelLifecycleKind::BotRemoved,
    }))
}

/// The conversation kind one `chat.type` names.
fn chat_kind(chat_type: Option<&str>) -> Option<TargetKind> {
    match chat_type {
        Some("private") => Some(TargetKind::Direct),
        Some("group" | "supergroup") => Some(TargetKind::Group),
        _ => None,
    }
}

/// The display name of one sender: a first name, then a username.
fn sender_name(sender: &serde_json::Map<String, Value>) -> Option<String> {
    sender
        .get("first_name")
        .and_then(Value::as_str)
        .or_else(|| sender.get("username").and_then(Value::as_str))
        .map(ToString::to_string)
}

/// The message thread, accepting an integer or a numeric string.
///
/// Zero, empty, missing, and non-numeric values all mean the general topic.
/// Direct conversations never carry one.
fn thread_id(message: &Value, target_kind: TargetKind) -> Option<ThreadId> {
    if target_kind == TargetKind::Direct {
        return None;
    }
    let value = message.get("message_thread_id")?;
    let number = value
        .as_i64()
        .or_else(|| value.as_str().and_then(|text| text.parse::<i64>().ok()))?;
    (number > 0).then(|| ThreadId::new(number.to_string()))
}

/// Whether any entity addresses this bot.
fn mentions_bot(text: &str, entities: Option<&[Value]>, me: &TelegramIdentity) -> bool {
    entities.is_some_and(|entities| {
        entities.iter().any(|entity| {
            entity_slice(text, entity).is_some_and(|slice| entity_addresses_bot(entity, slice, me))
        })
    })
}

/// Whether one entity, with its resolved slice, addresses this bot.
fn entity_addresses_bot(entity: &Value, slice: &str, me: &TelegramIdentity) -> bool {
    match entity.get("type").and_then(Value::as_str) {
        Some("mention") => me
            .username
            .as_deref()
            .is_some_and(|username| slice.eq_ignore_ascii_case(&format!("@{username}"))),
        Some("text_mention") => {
            entity
                .get("user")
                .and_then(|user| user.get("id"))
                .and_then(Value::as_i64)
                == Some(me.id)
        }
        Some("bot_command") => me
            .username
            .as_deref()
            .is_some_and(|username| bot_command_addresses(slice, username)),
        _ => false,
    }
}

/// Whether one command token carries this bot's `@username` suffix.
fn bot_command_addresses(slice: &str, username: &str) -> bool {
    slice.rsplit_once('@').is_some_and(|(command, suffix)| {
        command.starts_with('/') && suffix.eq_ignore_ascii_case(username)
    })
}

/// Normalize message text for the model.
///
/// In a group, bot-addressing mentions are removed and the space run at each
/// cut collapses to one space. A bot-addressing command suffix is stripped in
/// every chat, and a leading `/start` becomes `/help` with its payload dropped.
fn normalize_text(
    text: &str,
    entities: Option<&[Value]>,
    target_kind: TargetKind,
    me: &TelegramIdentity,
) -> String {
    let mut edits: Vec<Edit<'_>> = Vec::new();
    if let Some(entities) = entities {
        for entity in entities {
            let Some((start, end)) = entity_range(text, entity) else {
                continue;
            };
            let slice = &text[start..end];
            if !entity_addresses_bot(entity, slice, me) {
                continue;
            }
            let entity_type = entity
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or_default();
            if entity_type == "bot_command" {
                let Some(username) = me.username.as_deref() else {
                    continue;
                };
                edits.push(Edit {
                    start,
                    end,
                    replacement: Some(strip_command_suffix(slice, username)),
                });
            } else if target_kind == TargetKind::Group {
                edits.push(Edit {
                    start,
                    end,
                    replacement: None,
                });
            }
        }
    }
    edits.sort_by_key(|edit| edit.start);

    let mut output = String::new();
    let mut cursor = 0;
    for edit in edits {
        if edit.start < cursor {
            continue;
        }
        output.push_str(&text[cursor..edit.start]);
        cursor = edit.end;
        if let Some(replacement) = edit.replacement {
            output.push_str(replacement);
        } else {
            let had_space = output.ends_with(' ') || text[cursor..].starts_with(' ');
            while output.ends_with(' ') {
                output.pop();
            }
            while text[cursor..].starts_with(' ') {
                cursor += 1;
            }
            if had_space && !output.is_empty() && !text[cursor..].is_empty() {
                output.push(' ');
            }
        }
    }
    output.push_str(&text[cursor..]);

    rewrite_start(output.trim(), me)
}

/// One text edit: remove `start..end`, or replace it with `replacement`.
struct Edit<'a> {
    start: usize,
    end: usize,
    replacement: Option<&'a str>,
}

/// Strip this bot's `@username` suffix from one command token.
fn strip_command_suffix<'a>(slice: &'a str, username: &str) -> &'a str {
    match slice.rsplit_once('@') {
        Some((command, suffix)) if suffix.eq_ignore_ascii_case(username) => command,
        _ => slice,
    }
}

/// Rewrite a leading `/start` (with or without a suffix or payload) to `/help`.
fn rewrite_start(text: &str, me: &TelegramIdentity) -> String {
    let Some(first) = text.split_whitespace().next() else {
        return String::new();
    };
    let is_start = first.eq_ignore_ascii_case("/start")
        || me
            .username
            .as_deref()
            .is_some_and(|username| first.eq_ignore_ascii_case(&format!("/start@{username}")));
    if is_start {
        "/help".to_string()
    } else {
        text.to_string()
    }
}

/// The byte range one entity names, when its UTF-16 units land on characters.
fn entity_range(text: &str, entity: &Value) -> Option<(usize, usize)> {
    let (offset, length) = entity_bounds(entity)?;
    utf16_range(text, offset, length)
}

/// The entity slice, when its UTF-16 units land on characters.
fn entity_slice<'a>(text: &'a str, entity: &Value) -> Option<&'a str> {
    let (offset, length) = entity_bounds(entity)?;
    utf16_slice(text, offset, length)
}

/// The UTF-16 offset and length one entity names.
fn entity_bounds(entity: &Value) -> Option<(u32, u32)> {
    let offset = u32::try_from(entity.get("offset")?.as_u64()?).ok()?;
    let length = u32::try_from(entity.get("length")?.as_u64()?).ok()?;
    Some((offset, length))
}

/// Slice `text` by Bot API UTF-16 offsets.
///
/// Returns `None` when an offset or the end falls inside a surrogate pair or
/// past the end of the text. It never panics.
fn utf16_slice(text: &str, offset: u32, length: u32) -> Option<&str> {
    utf16_range(text, offset, length).map(|(start, end)| &text[start..end])
}

/// The byte range for a UTF-16 offset and length.
fn utf16_range(text: &str, offset: u32, length: u32) -> Option<(usize, usize)> {
    let end_units = offset.checked_add(length)?;
    Some((
        byte_at_utf16_offset(text, offset)?,
        byte_at_utf16_offset(text, end_units)?,
    ))
}

/// The byte index at a UTF-16 offset, or `None` inside a surrogate pair.
fn byte_at_utf16_offset(text: &str, units: u32) -> Option<usize> {
    let mut seen = 0_u32;
    for (byte, character) in text.char_indices() {
        if seen == units {
            return Some(byte);
        }
        if seen > units {
            return None;
        }
        seen += u32::try_from(character.len_utf16()).ok()?;
    }
    (seen == units).then_some(text.len())
}
