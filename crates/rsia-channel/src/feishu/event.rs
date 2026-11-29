//! Feishu event mapping (spec 110 §3.3).
//!
//! The adapter maps one decoded platform envelope to [`InboundEvent`] or
//! [`ChannelLifecycle`]. It does not admit, deduplicate, or bind: those
//! decisions belong to the ingress and the binding store, which see only the
//! normalized event.

use rsia_protocol::{BotId, ChannelDomain, PeerId, ThreadId, Timestamp};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::types::{
    ChannelError, ChannelLifecycle, ChannelLifecycleKind, InboundEvent, TargetKind,
};

/// The Feishu event type that carries one chat message.
pub const EVENT_MESSAGE_RECEIVE: &str = "im.message.receive_v1";

/// The event type that reports the bot was removed from a chat.
pub const EVENT_BOT_REMOVED: &str = "im.chat.member.bot.deleted_v1";

/// The event type that reports a chat was disbanded.
pub const EVENT_CHAT_DISBANDED: &str = "im.chat.disbanded_v1";

/// The only chat type that carries a thread.
pub const CHAT_TYPE_TOPIC_GROUP: &str = "topic_group";

/// The Feishu event type that carries one interactive-card callback.
pub const EVENT_CARD_ACTION: &str = "card.action.trigger";

/// The first token of every command a card button may synthesize.
const CARD_COMMANDS: [&str; 3] = ["/approve", "/deny", "/always"];

/// The ordinary group chat type; it never carries a thread.
pub const CHAT_TYPE_GROUP: &str = "group";

/// The `@all` pseudo-open-id the platform sends alongside its placeholder key.
const AT_ALL_OPEN_ID: &str = "ou_all";

/// The `@all` placeholder key.
const AT_ALL_KEY: &str = "@_all";

/// Map one decoded event envelope, or `None` when the event is not a message.
///
/// `bot_identity` is the open id the adapter cached for itself this listen
/// cycle. `None` means the identity is unknown, so `mentions_bot` is false and
/// `bot_identity_known` is false; the daemon decides what to do with that.
///
/// `received_at` is the adapter's clock, not the platform's `create_time`:
/// the contract records when the daemon observed the event.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when a message event is missing a
/// required field or carries malformed text content.
pub fn parse_message_event(
    value: &Value,
    bot: &BotId,
    bot_identity: Option<&PeerId>,
    received_at: Timestamp,
) -> Result<Option<InboundEvent>, ChannelError> {
    let event_type = value
        .pointer("/header/event_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if event_type != EVENT_MESSAGE_RECEIVE {
        return Ok(None);
    }

    let external_id = required_str(value, &["header", "event_id"])?;
    let platform_message_id = required_str(value, &["event", "message", "message_id"])?;
    let open_id = required_str(value, &["event", "sender", "sender_id", "open_id"])?;
    let chat_type = required_str(value, &["event", "message", "chat_type"])?;

    let sender_id = PeerId::parse(open_id)
        .map_err(|_| ChannelError::Protocol("event carries an empty open_id".to_string()))?;
    let sender_name = optional_str(value.pointer("/event/sender/sender_name"));
    let sender_type = optional_str(value.pointer("/event/sender/sender_type"));
    let sender_is_bot = matches!(sender_type.as_deref(), Some("app" | "bot"));

    let thread_id = optional_str(value.pointer("/event/message/thread_id"))
        .filter(|thread| !thread.is_empty())
        .and_then(|thread| ThreadId::parse(&thread).ok());
    let parent_message_id =
        optional_str(value.pointer("/event/message/parent_id")).filter(|id| !id.is_empty());
    let root_message_id =
        optional_str(value.pointer("/event/message/root_id")).filter(|id| !id.is_empty());

    let (target_kind, target_id) = match chat_type {
        "p2p" => (Some(TargetKind::Direct), sender_id.clone()),
        CHAT_TYPE_GROUP | CHAT_TYPE_TOPIC_GROUP => {
            let chat_id = required_str(value, &["event", "message", "chat_id"])?;
            let chat_id = PeerId::parse(chat_id).map_err(|_| {
                ChannelError::Protocol("event carries an empty chat_id".to_string())
            })?;
            (Some(TargetKind::Group), chat_id)
        }
        // An unknown chat type is not guessed at: the daemon rejects a target
        // kind it cannot name. The sender open id is only a placeholder.
        _ => (None, sender_id.clone()),
    };

    // The brief and spec 110 name this field `msg_type`; Feishu's live v2
    // envelope spells it `message_type`. Accept either so a recorded payload
    // and a live one map the same way.
    let msg_type = value
        .pointer("/event/message/msg_type")
        .and_then(Value::as_str)
        .or_else(|| {
            value
                .pointer("/event/message/message_type")
                .and_then(Value::as_str)
        })
        .unwrap_or_default();

    let mentions = parse_mentions(value);
    let mentions_bot = mentions_bot_in_list(&mentions, bot_identity)
        || rich_text_mentions_bot(value, msg_type, bot_identity);

    let text = match msg_type {
        "text" => Some(parse_text_content(value, &mentions, bot_identity)?),
        "post" => Some(parse_post_content(value, bot_identity)?),
        _ => None,
    };

    Ok(Some(InboundEvent {
        channel_id: ChannelDomain::Feishu.channel_id(),
        bot_id: bot.clone(),
        external_id: external_id.to_string(),
        platform_message_id: platform_message_id.to_string(),
        sender_id,
        sender_name,
        target_kind,
        target_id,
        target_label: None,
        thread_id,
        parent_message_id,
        root_message_id,
        mentions_bot,
        bot_identity_known: bot_identity.is_some(),
        sender_is_bot,
        text,
        received_at,
    }))
}

/// Map one card callback envelope into the command it carries.
///
/// A card action is not a message: the platform sends it when a user presses a
/// button on an approval card. The card carries one command as its button
/// value, so the adapter synthesizes a direct event from the operator's own
/// open id and hands it to the ordinary ingress pipeline.
///
/// `Ok(None)` means the envelope is not a card action. `Err` means a card
/// action that must be acknowledged and dropped: it is addressed at this bot,
/// but it cannot be turned into a command. The error never repeats the token,
/// the command, or a payload value, so it is safe to log.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when a card action is missing a required
/// field or carries a command that is not exactly one verb and one argument.
pub fn parse_card_action(
    value: &Value,
    bot: &BotId,
    received_at: Timestamp,
) -> Result<Option<InboundEvent>, ChannelError> {
    let event_type = value
        .pointer("/header/event_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if event_type != EVENT_CARD_ACTION {
        return Ok(None);
    }

    let event_id = required_str(value, &["header", "event_id"])?;
    let operator_open_id = required_str(value, &["event", "operator", "open_id"])?;
    let command = required_str(value, &["event", "action", "value", "c"])?;
    let platform_message_id = required_str(value, &["event", "context", "open_message_id"])?;

    let operator = PeerId::parse(operator_open_id).map_err(|_| {
        ChannelError::Protocol("card action has an empty operator open_id".to_string())
    })?;

    let text = card_command_text(command)?;

    Ok(Some(InboundEvent {
        channel_id: ChannelDomain::Feishu.channel_id(),
        bot_id: bot.clone(),
        external_id: format!("card:{event_id}"),
        platform_message_id: platform_message_id.to_string(),
        sender_id: operator.clone(),
        sender_name: None,
        target_kind: Some(TargetKind::Direct),
        target_id: operator,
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

/// Validate one card command and return its normalized two-token text.
fn card_command_text(command: &str) -> Result<String, ChannelError> {
    let mut tokens = command.split_whitespace();
    let verb = tokens.next();
    let argument = tokens.next();
    let extra = tokens.next();
    match (verb, argument, extra) {
        (Some(verb), Some(argument), None) if CARD_COMMANDS.contains(&verb) => {
            Ok(format!("{verb} {argument}"))
        }
        _ => Err(ChannelError::Protocol(
            "card action does not carry a known two-token command".to_string(),
        )),
    }
}

/// Map one membership lifecycle envelope.
///
/// # Errors
///
/// Returns [`ChannelError::Protocol`] when a lifecycle event lacks a chat id.
pub fn parse_lifecycle_event(
    value: &Value,
    bot: &BotId,
) -> Result<Option<ChannelLifecycle>, ChannelError> {
    let event_type = value
        .pointer("/header/event_type")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let kind = match event_type {
        EVENT_BOT_REMOVED => ChannelLifecycleKind::BotRemoved,
        EVENT_CHAT_DISBANDED => ChannelLifecycleKind::ChatDisbanded,
        _ => return Ok(None),
    };
    let chat_id = required_str(value, &["event", "chat_id"])?;
    let target_id = PeerId::parse(chat_id)
        .map_err(|_| ChannelError::Protocol("lifecycle event has an empty chat_id".to_string()))?;
    Ok(Some(ChannelLifecycle {
        channel_id: ChannelDomain::Feishu.channel_id(),
        bot_id: bot.clone(),
        target_kind: TargetKind::Group,
        target_id,
        thread_id: None,
        kind,
    }))
}

/// The log-safe display of one peer: the first 8 lowercase hex characters of
/// SHA-256 over the raw platform id.
pub fn peer_hash(peer: &PeerId) -> String {
    hash_prefix(peer.as_str().as_bytes())
}

/// The log-safe 8-hex-character prefix of SHA-256 over `bytes`.
pub(crate) fn hash_prefix(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest[..4]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// One mention entry of a message.
#[derive(Debug, Clone)]
struct Mention {
    key: Option<String>,
    name: String,
    open_id: Option<String>,
}

fn parse_mentions(value: &Value) -> Vec<Mention> {
    value
        .pointer("/event/message/mentions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|mention| {
            let name = mention.get("name").and_then(Value::as_str)?;
            Some(Mention {
                key: mention
                    .get("key")
                    .and_then(Value::as_str)
                    .filter(|key| !key.is_empty())
                    .map(str::to_string),
                name: name.to_string(),
                open_id: mention
                    .pointer("/id/open_id")
                    .and_then(Value::as_str)
                    .filter(|id| !id.is_empty())
                    .map(str::to_string),
            })
        })
        .collect()
}

/// Whether one mention names this bot, excluding `@all`.
fn mentions_bot_in_list(mentions: &[Mention], identity: Option<&PeerId>) -> bool {
    let Some(identity) = identity else {
        return false;
    };
    mentions.iter().any(|mention| {
        let open_id = mention.open_id.as_deref();
        let key = mention.key.as_deref();
        !is_at_all(open_id, key) && open_id == Some(identity.as_str())
    })
}

fn is_at_all(open_id: Option<&str>, key: Option<&str>) -> bool {
    open_id == Some(AT_ALL_OPEN_ID) || key == Some(AT_ALL_KEY)
}

/// Read the text body and substitute mention placeholders.
fn parse_text_content(
    value: &Value,
    mentions: &[Mention],
    identity: Option<&PeerId>,
) -> Result<String, ChannelError> {
    let raw = required_str(value, &["event", "message", "content"])?;
    let content: Value = serde_json::from_str(raw)
        .map_err(|_| ChannelError::Protocol("message content is not a JSON object".to_string()))?;
    let text = content
        .get("text")
        .and_then(Value::as_str)
        .ok_or_else(|| ChannelError::Protocol("text message has no text field".to_string()))?;
    Ok(substitute_mentions(text, mentions, identity)
        .trim()
        .to_string())
}

/// Replace every mention key with `@name`.
///
/// A mention of this bot is dropped: the model must not read its own name as
/// part of the instruction.
fn substitute_mentions(text: &str, mentions: &[Mention], identity: Option<&PeerId>) -> String {
    let replacements: Vec<(&str, String)> = mentions
        .iter()
        .filter_map(|mention| {
            let key = mention.key.as_deref()?;
            let drop = identity.is_some_and(|bot| mention.open_id.as_deref() == Some(bot.as_str()));
            Some((
                key,
                if drop {
                    String::new()
                } else {
                    format!("@{}", mention.name)
                },
            ))
        })
        .collect();

    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    loop {
        let next = replacements
            .iter()
            .filter_map(|(key, replacement)| rest.find(key).map(|at| (at, *key, replacement)))
            .min_by_key(|(at, _, _)| *at);
        let Some((at, key, replacement)) = next else {
            out.push_str(rest);
            return out;
        };
        out.push_str(&rest[..at]);
        out.push_str(replacement);
        rest = &rest[at + key.len()..];
    }
}

/// Whether a rich-text `post` body carries an `<at>` tag for this bot.
fn rich_text_mentions_bot(value: &Value, msg_type: &str, identity: Option<&PeerId>) -> bool {
    if msg_type != "post" {
        return false;
    }
    let Some(identity) = identity else {
        return false;
    };
    post_body(value)
        .as_ref()
        .and_then(|body| body.get("content"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(Value::as_array)
        .flatten()
        .any(|node| {
            node.get("tag").and_then(Value::as_str) == Some("at")
                && node.get("user_id").and_then(Value::as_str) == Some(identity.as_str())
        })
}

/// Read a rich-text body and flatten it into readable text.
fn parse_post_content(value: &Value, identity: Option<&PeerId>) -> Result<String, ChannelError> {
    let raw = required_str(value, &["event", "message", "content"])?;
    let content: Value = serde_json::from_str(raw)
        .map_err(|_| ChannelError::Protocol("message content is not a JSON object".to_string()))?;
    let body = post_body_from(&content)
        .ok_or_else(|| ChannelError::Protocol("post message has no content".to_string()))?;
    let title = body.get("title").and_then(Value::as_str).unwrap_or("");
    let lines: Vec<String> = body
        .get("content")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|line| {
            line.as_array()
                .into_iter()
                .flatten()
                .filter_map(|node| post_node_text(node, identity))
                .collect::<String>()
        })
        .collect();
    let mut text = lines
        .into_iter()
        .filter(|line| !line.is_empty())
        .collect::<Vec<_>>()
        .join("\n");
    if !title.is_empty() {
        text = if text.is_empty() {
            title.to_string()
        } else {
            format!("{title}\n{text}")
        };
    }
    Ok(text)
}

fn post_body(value: &Value) -> Option<Value> {
    let raw = value
        .pointer("/event/message/content")
        .and_then(Value::as_str)?;
    let content: Value = serde_json::from_str(raw).ok()?;
    post_body_from(&content).cloned()
}

fn post_body_from(content: &Value) -> Option<&Value> {
    if content.get("content").is_some() {
        return Some(content);
    }
    content
        .as_object()?
        .values()
        .find(|entry| entry.get("content").is_some())
}

/// The text one rich-text node contributes.
fn post_node_text(node: &Value, identity: Option<&PeerId>) -> Option<String> {
    match node.get("tag").and_then(Value::as_str)? {
        "text" | "a" => node.get("text").and_then(Value::as_str).map(str::to_string),
        "at" => {
            let user_id = node.get("user_id").and_then(Value::as_str);
            if identity.is_some_and(|bot| user_id == Some(bot.as_str())) {
                None
            } else if user_id == Some(AT_ALL_OPEN_ID) {
                Some("@all".to_string())
            } else {
                node.get("user_name")
                    .and_then(Value::as_str)
                    .map(|name| format!("@{name}"))
            }
        }
        _ => None,
    }
}

/// Read a nested string field, naming the whole path when it is absent.
fn required_str<'a>(value: &'a Value, path: &[&str]) -> Result<&'a str, ChannelError> {
    let mut cursor = value;
    for key in path {
        cursor = cursor.get(*key).ok_or_else(|| {
            ChannelError::Protocol(format!("event is missing {}", path.join(".")))
        })?;
    }
    cursor.as_str().ok_or_else(|| {
        ChannelError::Protocol(format!("event field {} is not a string", path.join(".")))
    })
}

fn optional_str(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}
