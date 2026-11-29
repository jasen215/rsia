//! The Telegram Bot API client: identity, long polling, and the send paths.
//!
//! Every call goes through the [`TelegramHttp`] seam. The bot token travels
//! only in the request URL path; it is never formatted into an error, a log
//! line, or a protocol detail.

use std::borrow::Cow;
use std::sync::Arc;
use std::time::Duration;

use rsia_extension::SecretValue;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use super::transport::{REQUEST_TIMEOUT, TelegramHttp, TelegramResponse};
use crate::{
    ChannelError, ConversationKey, OutboundPart, PartFormat, SendErrorKind, SendFailure, SentPart,
    TargetKind,
};

/// The command menu the bot publishes with `setMyCommands`.
///
/// The order is the user-facing order: the everyday commands first, then the
/// approval answers.
pub const COMMANDS: [(&str, &str); 7] = [
    ("stop", "Stop the running turn"),
    ("new", "Start a new session"),
    ("status", "Show the current session status"),
    ("help", "List the available commands"),
    ("approve", "Approve a pending action"),
    ("deny", "Deny a pending action"),
    ("always", "Approve this action and stop asking"),
];

/// The wire form of one rendered card part.
///
/// `html` is the Telegram HTML body and `kb` the inline keyboard rows. The
/// envelope is versioned so a plain-text fallback is never mistaken for one.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct CardEnvelope {
    pub v: u8,
    pub html: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kb: Vec<Vec<KeyboardButton>>,
}

/// One inline keyboard button in a [`CardEnvelope`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub(crate) struct KeyboardButton {
    pub text: String,
    pub data: String,
}

impl CardEnvelope {
    /// Encode the envelope as compact JSON, in `v`, `html`, `kb` order.
    pub(crate) fn encode(&self) -> String {
        serde_json::to_string(self).expect("a card envelope of strings always serializes to JSON")
    }

    /// Decode a v1 envelope; any other version or a missing body is `None`.
    pub(crate) fn decode(text: &str) -> Option<Self> {
        let envelope: Self = serde_json::from_str(text).ok()?;
        if envelope.v == 1 && !envelope.html.is_empty() {
            Some(envelope)
        } else {
            None
        }
    }
}

/// One bot's identity as the platform reports it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelegramIdentity {
    pub id: i64,
    pub username: Option<String>,
}

/// The bot credentials and endpoint one client talks to.
pub struct TelegramApiConfig {
    pub api_base: String,
    pub bot_token: SecretValue,
}

/// One bot's Telegram Bot API client.
pub struct TelegramApi {
    http: Arc<dyn TelegramHttp>,
    config: TelegramApiConfig,
}

impl TelegramApi {
    /// Build one bot's client.
    pub fn new(http: Arc<dyn TelegramHttp>, config: TelegramApiConfig) -> Self {
        Self { http, config }
    }

    /// The Bot API method path, `{base}/bot{token}/{method}`.
    fn url(&self, method: &str) -> String {
        format!(
            "{}/bot{}/{}",
            self.config.api_base.trim_end_matches('/'),
            self.config.bot_token.expose(),
            method
        )
    }

    /// Post one method call and return its parsed body.
    ///
    /// The `ok` flag is checked before the HTTP status because the Bot API
    /// reports most failures in the body. Failure text names only the method
    /// and the status, never the URL.
    async fn call(
        &self,
        method: &str,
        body: &Value,
        timeout: Duration,
    ) -> Result<Value, ChannelError> {
        let response = self
            .http
            .post_json(&self.url(method), body, timeout)
            .await?;
        if is_ok(&response.body) {
            return Ok(response.body);
        }
        let code = error_code(&response.body);
        if response.status == 401 || code == Some(401) {
            return Err(ChannelError::Auth);
        }
        if response.status == 409 || code == Some(409) {
            return Err(ChannelError::Conflict);
        }
        Err(ChannelError::Transport(format!(
            "{method} failed with {}",
            response.status
        )))
    }

    /// Read the bot identity with `getMe`.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Auth`] when the platform rejects the token,
    /// [`ChannelError::Conflict`] when another poller owns the bot, and
    /// [`ChannelError::Protocol`] when the result carries no bot id.
    pub async fn get_me(&self) -> Result<TelegramIdentity, ChannelError> {
        let body = self.call("getMe", &json!({}), REQUEST_TIMEOUT).await?;
        let result = &body["result"];
        let id = result
            .get("id")
            .and_then(Value::as_i64)
            .ok_or_else(|| ChannelError::Protocol("getMe carried no bot id".into()))?;
        let username = result
            .get("username")
            .and_then(Value::as_str)
            .map(ToString::to_string);
        Ok(TelegramIdentity { id, username })
    }

    /// Long-poll up to `limit` pending updates.
    ///
    /// The HTTP deadline is the long-poll timeout plus a ten second margin, so
    /// the request outlives the platform's own hold.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError`] when the platform call fails or its result is
    /// not an update array.
    pub async fn get_updates(
        &self,
        offset: i64,
        limit: u32,
        timeout_secs: u32,
    ) -> Result<Vec<Value>, ChannelError> {
        let body = json!({
            "offset": offset,
            "limit": limit,
            "timeout": timeout_secs,
            "allowed_updates": ["message", "callback_query", "my_chat_member"],
        });
        let timeout = Duration::from_secs(u64::from(timeout_secs) + 10);
        let mut response = self.call("getUpdates", &body, timeout).await?;
        response
            .get_mut("result")
            .map(Value::take)
            .and_then(|result| match result {
                Value::Array(updates) => Some(updates),
                _ => None,
            })
            .ok_or_else(|| ChannelError::Protocol("getUpdates carried no update list".into()))
    }

    /// Send one rendered part, optionally as a reply.
    ///
    /// A card part carries a [`CardEnvelope`]: its `html` is the message text
    /// and the part is sent with `parse_mode: "HTML"`. Every other part sends
    /// its text unchanged and unparsed.
    ///
    /// # Errors
    ///
    /// Returns the classified platform failure. Local shape failures (a
    /// non-numeric chat, thread, or reply anchor; an undecodable card; a
    /// missing result id) are permanent `Unknown`, except an undecodable card,
    /// which is `BadFormat`.
    pub async fn send_message(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> Result<SentPart, SendFailure> {
        let payload = part_payload(part)?;
        let chat_id = numeric_chat_id(key).map_err(|error| {
            tracing::warn!("telegram chat id is not numeric");
            seam_send_failure(error)
        })?;
        let thread_id = numeric_thread_id(key).map_err(|error| {
            tracing::warn!("telegram message thread id is not numeric");
            seam_send_failure(error)
        })?;

        let mut body = serde_json::Map::new();
        body.insert("chat_id".into(), json!(chat_id));
        insert_message(&mut body, &payload);
        if let Some(reply) = reply_to {
            let reply_id = reply.parse::<i64>().map_err(|_| {
                tracing::warn!("telegram reply anchor is not numeric");
                SendFailure::Permanent {
                    kind: SendErrorKind::Unknown,
                }
            })?;
            body.insert(
                "reply_parameters".into(),
                json!({ "message_id": reply_id, "allow_sending_without_reply": true }),
            );
        }
        if let Some(thread_id) = thread_id {
            body.insert("message_thread_id".into(), json!(thread_id));
        }

        let response = self
            .post_for_send("sendMessage", &Value::Object(body))
            .await?;
        if !is_ok(&response.body) {
            return Err(classify_failure(response.status, &response.body));
        }
        let message_id = response
            .body
            .get("result")
            .and_then(|result| result.get("message_id"))
            .and_then(Value::as_i64)
            .ok_or(SendFailure::Permanent {
                kind: SendErrorKind::Unknown,
            })?;
        Ok(SentPart {
            platform_message_id: Some(message_id.to_string()),
        })
    }

    /// Replace the text of one sent message.
    ///
    /// Telegram reports an unchanged edit as a 400 `message is not modified`;
    /// that is the desired end state, so it is success.
    ///
    /// # Errors
    ///
    /// Returns the classified platform failure.
    pub async fn edit_message_text(
        &self,
        key: &ConversationKey,
        message_id: &str,
        part: &OutboundPart,
    ) -> Result<(), SendFailure> {
        let payload = part_payload(part)?;
        let chat_id = numeric_chat_id(key).map_err(|error| {
            tracing::warn!("telegram chat id is not numeric");
            seam_send_failure(error)
        })?;
        let message_id = message_id.parse::<i64>().map_err(|_| {
            tracing::warn!("telegram message id is not numeric");
            SendFailure::Permanent {
                kind: SendErrorKind::Unknown,
            }
        })?;

        let mut body = serde_json::Map::new();
        body.insert("chat_id".into(), json!(chat_id));
        body.insert("message_id".into(), json!(message_id));
        insert_message(&mut body, &payload);

        let response = self
            .post_for_send("editMessageText", &Value::Object(body))
            .await?;
        if is_ok(&response.body) {
            return Ok(());
        }
        if response.status == 400 && description_is(&response.body, "message is not modified") {
            return Ok(());
        }
        Err(classify_failure(response.status, &response.body))
    }

    /// Show the typing indicator in one conversation.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError`] when the platform call fails.
    pub async fn send_chat_action(&self, key: &ConversationKey) -> Result<(), ChannelError> {
        let mut body = serde_json::Map::new();
        body.insert("chat_id".into(), json!(numeric_chat_id(key)?));
        body.insert("action".into(), json!("typing"));
        if let Some(thread_id) = numeric_thread_id(key)? {
            body.insert("message_thread_id".into(), json!(thread_id));
        }
        self.call("sendChatAction", &Value::Object(body), REQUEST_TIMEOUT)
            .await
            .map(|_| ())
    }

    /// Acknowledge one callback button press.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError`] when the platform call fails.
    pub async fn answer_callback_query(&self, id: &str) -> Result<(), ChannelError> {
        self.call(
            "answerCallbackQuery",
            &json!({ "callback_query_id": id }),
            REQUEST_TIMEOUT,
        )
        .await
        .map(|_| ())
    }

    /// Publish the command menu.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError`] when the platform call fails.
    pub async fn set_my_commands(&self) -> Result<(), ChannelError> {
        let commands: Vec<Value> = COMMANDS
            .iter()
            .map(|(command, description)| json!({ "command": command, "description": description }))
            .collect();
        self.call(
            "setMyCommands",
            &json!({ "commands": commands }),
            REQUEST_TIMEOUT,
        )
        .await
        .map(|_| ())
    }

    /// Post one send-path call and return the raw response for classification.
    async fn post_for_send(
        &self,
        method: &str,
        body: &Value,
    ) -> Result<TelegramResponse, SendFailure> {
        self.http
            .post_json(&self.url(method), body, REQUEST_TIMEOUT)
            .await
            .map_err(seam_send_failure)
    }
}

/// One part resolved for a send path.
struct Payload<'a> {
    /// The message text: the part's own text or the card's HTML body.
    text: Cow<'a, str>,
    /// Whether the text is an HTML card body.
    card: bool,
    /// The card's inline keyboard rows; empty for plain text.
    kb: Vec<Vec<KeyboardButton>>,
}

/// Resolve the message text, its form, and its inline keyboard.
fn part_payload(part: &OutboundPart) -> Result<Payload<'_>, SendFailure> {
    match part.format {
        PartFormat::Plain => Ok(Payload {
            text: Cow::Borrowed(part.text.as_str()),
            card: false,
            kb: Vec::new(),
        }),
        PartFormat::Card => CardEnvelope::decode(&part.text)
            .map(|envelope| Payload {
                text: Cow::Owned(envelope.html),
                card: true,
                kb: envelope.kb,
            })
            .ok_or(SendFailure::Permanent {
                kind: SendErrorKind::BadFormat,
            }),
    }
}

/// Insert the fields every rendered message body shares: the text, the HTML
/// parse mode for a card, and the inline keyboard when it has buttons.
fn insert_message(body: &mut serde_json::Map<String, Value>, payload: &Payload<'_>) {
    body.insert("text".into(), json!(payload.text.as_ref()));
    if payload.card {
        body.insert("parse_mode".into(), json!("HTML"));
    }
    if !payload.kb.is_empty() {
        body.insert("reply_markup".into(), reply_markup(&payload.kb));
    }
}

/// The Bot API inline keyboard: each button's envelope `data` becomes
/// `callback_data`.
fn reply_markup(kb: &[Vec<KeyboardButton>]) -> Value {
    let rows: Vec<Vec<Value>> = kb
        .iter()
        .map(|row| {
            row.iter()
                .map(|button| json!({ "text": button.text, "callback_data": button.data }))
                .collect()
        })
        .collect();
    json!({ "inline_keyboard": rows })
}

/// The chat id a conversation addresses, parsed as the Bot API requires.
fn numeric_chat_id(key: &ConversationKey) -> Result<i64, ChannelError> {
    key.target_id
        .as_str()
        .parse::<i64>()
        .map_err(|_| ChannelError::Protocol("chat id is not numeric".into()))
}

/// The thread id a conversation addresses; `Direct` conversations never have
/// one, even if the key carries a stale value.
fn numeric_thread_id(key: &ConversationKey) -> Result<Option<i64>, ChannelError> {
    if key.target_kind == TargetKind::Direct {
        return Ok(None);
    }
    key.thread_id
        .as_ref()
        .map(|thread| {
            thread
                .as_str()
                .parse::<i64>()
                .map_err(|_| ChannelError::Protocol("thread id is not numeric".into()))
        })
        .transpose()
}

/// Classify one seam failure on a send path.
fn seam_send_failure(error: ChannelError) -> SendFailure {
    match error {
        ChannelError::Auth => SendFailure::Permanent {
            kind: SendErrorKind::Auth,
        },
        ChannelError::Config(_)
        | ChannelError::Secret(_)
        | ChannelError::Protocol(_)
        | ChannelError::Unsupported => SendFailure::Permanent {
            kind: SendErrorKind::Unknown,
        },
        ChannelError::Conflict | ChannelError::Transport(_) => SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            retry_after: None,
        },
    }
}

/// Whether one Bot API body reports success.
#[must_use]
fn is_ok(body: &Value) -> bool {
    body["ok"] == true
}

/// The platform error code of one Bot API body, when present.
fn error_code(body: &Value) -> Option<i64> {
    body.get("error_code").and_then(Value::as_i64)
}

/// Classify one non-ok Bot API response on a send path.
#[must_use]
pub fn classify_failure(status: u16, body: &Value) -> SendFailure {
    let code = error_code(body);
    let retryable = |kind, retry_after| SendFailure::Retryable { kind, retry_after };
    let permanent = |kind| SendFailure::Permanent { kind };

    if status == 429 || code == Some(429) {
        return retryable(SendErrorKind::RateLimited, retry_after(body));
    }
    if status == 401 || code == Some(401) {
        return permanent(SendErrorKind::Auth);
    }
    if status == 403 || code == Some(403) {
        return permanent(SendErrorKind::Forbidden);
    }
    if status >= 500 {
        return retryable(SendErrorKind::Transient, None);
    }
    if status == 400 || code == Some(400) {
        if description_is(body, "message is too long") {
            return permanent(SendErrorKind::TooLong);
        }
        if description_is(body, "can't parse entities")
            || description_is(body, "can not parse entities")
        {
            return permanent(SendErrorKind::BadFormat);
        }
        if description_is(body, "chat not found")
            || description_is(body, "message to edit not found")
        {
            return permanent(SendErrorKind::NotFound);
        }
    }
    retryable(SendErrorKind::Unknown, None)
}

/// Whether the body description contains `needle`, case-insensitively.
fn description_is(body: &Value, needle: &str) -> bool {
    body.get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_ascii_lowercase()
        .contains(needle)
}

/// The delay the platform asks for in `parameters.retry_after`.
fn retry_after(body: &Value) -> Option<Duration> {
    body.get("parameters")?
        .get("retry_after")
        .and_then(Value::as_u64)
        .map(Duration::from_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_card_envelope_round_trips_without_a_keyboard() {
        let envelope = CardEnvelope {
            v: 1,
            html: "<b>hi</b>".into(),
            kb: Vec::new(),
        };
        let text = envelope.encode();
        assert_eq!(text, r#"{"v":1,"html":"<b>hi</b>"}"#);
        assert_eq!(CardEnvelope::decode(&text), Some(envelope));
    }

    #[test]
    fn a_card_envelope_keeps_the_keyboard_rows_in_order() {
        let envelope = CardEnvelope {
            v: 1,
            html: "<b>hi</b>".into(),
            kb: vec![
                vec![
                    KeyboardButton {
                        text: "Approve".into(),
                        data: "/approve a1".into(),
                    },
                    KeyboardButton {
                        text: "Deny".into(),
                        data: "/deny a1".into(),
                    },
                ],
                vec![KeyboardButton {
                    text: "Always".into(),
                    data: "/always a1".into(),
                }],
            ],
        };
        let text = envelope.encode();
        assert_eq!(
            text,
            r#"{"v":1,"html":"<b>hi</b>","kb":[[{"text":"Approve","data":"/approve a1"},{"text":"Deny","data":"/deny a1"}],[{"text":"Always","data":"/always a1"}]]}"#
        );
        assert_eq!(CardEnvelope::decode(&text), Some(envelope.clone()));
        assert_eq!(envelope.encode(), text);
    }

    #[test]
    fn a_card_envelope_rejects_other_versions_and_empty_bodies() {
        for text in [
            r#"{"v":2,"html":"hi"}"#,
            r#"{"v":0,"html":"hi"}"#,
            r#"{"v":1}"#,
            r#"{"v":1,"html":""}"#,
            "not json",
        ] {
            assert_eq!(CardEnvelope::decode(text), None, "{text}");
        }
    }

    #[test]
    fn the_command_menu_names_the_seven_commands_in_order() {
        let names: Vec<&str> = COMMANDS.iter().map(|(name, _)| *name).collect();
        assert_eq!(
            names,
            ["stop", "new", "status", "help", "approve", "deny", "always"]
        );
    }
}
