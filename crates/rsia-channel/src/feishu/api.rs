//! The Feishu token cache and platform calls (spec 110 §3.6).
//!
//! One [`FeishuApi`] serves one bot. It owns the app credentials, a cached
//! tenant token, and the [`FeishuHttp`] seam. The app secret travels only into
//! the two platform requests that require it; it is never logged or rendered.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex as StdMutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_extension::SecretValue;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use super::transport::{FeishuHttp, HttpResponse};
use crate::{
    ChannelDomain, ChannelError, ConversationKey, OutboundPart, PartFormat, PeerId, SendErrorKind,
    SendFailure, SentPart, TargetKind, ThreadId,
};

/// Refresh a cached token once it is within this window of expiry.
const TOKEN_REFRESH_MARGIN: Duration = Duration::from_secs(5 * 60);

/// The platform code for an expired tenant token.
const TOKEN_EXPIRED_CODE: i64 = 99_991_663;

/// The default WebSocket ping interval when the endpoint omits it.
const DEFAULT_PING_INTERVAL: Duration = Duration::from_secs(120);

/// The default reconnect interval when the endpoint omits it.
const DEFAULT_RECONNECT_INTERVAL: Duration = Duration::from_secs(30);

/// How long a resolved user or chat name is trusted.
const NAME_TTL: Duration = Duration::from_secs(10 * 60);

/// How long a missing user name suppresses a repeated lookup.
const MISSING_USER_TTL: Duration = Duration::from_secs(30 * 60);

/// The app identity one bot authenticates with.
pub struct FeishuApiConfig {
    pub domain: ChannelDomain,
    pub app_id: String,
    pub app_secret: SecretValue,
}

/// The tenant token and the instant it stops being usable.
struct CachedToken {
    value: Arc<SecretValue>,
    expires_at: Instant,
}

/// One resolved name, positive or negative, and the instant it expires.
#[derive(Debug, Clone)]
struct CachedName {
    value: Option<String>,
    expires_at: Instant,
}

/// Whether a name lookup addresses a user or a chat; the negative TTL differs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameKind {
    User,
    Chat,
}

/// One name lookup result: a platform answer, or a failure that must not be
/// cached as a negative.
enum NameLookup {
    Value(Option<String>),
    Failed,
}

/// One bot's Feishu platform client.
pub struct FeishuApi {
    http: Arc<dyn FeishuHttp>,
    config: FeishuApiConfig,
    token: Mutex<Option<CachedToken>>,
    user_names: StdMutex<BTreeMap<PeerId, CachedName>>,
    chat_names: StdMutex<BTreeMap<PeerId, CachedName>>,
}

/// Where the long connection should attach.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WsEndpoint {
    pub url: String,
    /// The `service_id` query parameter, echoed in every heartbeat ping.
    ///
    /// The platform sometimes omits it; the adapter then sends zero.
    pub service_id: Option<i32>,
    pub ping_interval: Duration,
    pub reconnect_interval: Duration,
}

/// Why one send attempt failed.
enum AttemptFailure {
    /// The platform rejected the token; one refresh and retry may help.
    TokenExpired,
    /// The attempt failed in a way the caller classifies.
    Send(SendFailure),
}

impl AttemptFailure {
    fn into_send_failure(self) -> SendFailure {
        match self {
            Self::TokenExpired => SendFailure::Permanent {
                kind: SendErrorKind::Auth,
            },
            Self::Send(failure) => failure,
        }
    }
}

impl FeishuApi {
    /// Build one bot's client.
    pub fn new(http: Arc<dyn FeishuHttp>, config: FeishuApiConfig) -> Self {
        Self {
            http,
            config,
            token: Mutex::new(None),
            user_names: StdMutex::new(BTreeMap::new()),
            chat_names: StdMutex::new(BTreeMap::new()),
        }
    }

    /// Prove the app credentials and return the bot's own open id.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Auth`] when either the token exchange or the
    /// bot info call fails.
    pub async fn bot_info(&self) -> Result<Option<PeerId>, ChannelError> {
        let token = self.access_token().await.map_err(|_| ChannelError::Auth)?;
        let url = self.url("/open-apis/bot/v3/info");
        let response = self
            .http
            .get(&url, Some(token.expose()))
            .await
            .map_err(|_| ChannelError::Auth)?;
        if !succeeded(&response) {
            return Err(ChannelError::Auth);
        }
        // The documented payload puts the bot under `bot`; tolerate `data` too
        // so a recorded fixture and a live response map the same way.
        let open_id = response.body["data"]["open_id"]
            .as_str()
            .or_else(|| response.body["bot"]["open_id"].as_str());
        Ok(open_id.and_then(|open_id| PeerId::parse(open_id).ok()))
    }

    /// Resolve the name of one user, or `None` when it cannot be read.
    pub async fn user_name(&self, open_id: &PeerId) -> Result<Option<String>, ChannelError> {
        self.name(
            NameKind::User,
            open_id,
            &format!(
                "/open-apis/contact/v3/users/{}?user_id_type=open_id",
                open_id.as_str()
            ),
            &["data", "user", "name"],
        )
        .await
    }

    /// Resolve the name of one chat, or `None` when it cannot be read.
    pub async fn chat_name(&self, chat_id: &PeerId) -> Result<Option<String>, ChannelError> {
        self.name(
            NameKind::Chat,
            chat_id,
            &format!("/open-apis/im/v1/chats/{}", chat_id.as_str()),
            &["data", "name"],
        )
        .await
    }

    /// Resolve one message's thread id.
    ///
    /// # Errors
    ///
    /// Never fails: an unreadable message degrades to `None` so it cannot
    /// block an event.
    pub async fn message_thread(&self, message_id: &str) -> Result<Option<ThreadId>, ChannelError> {
        let Ok(token) = self.access_token().await else {
            return Ok(None);
        };
        let url = self.url(&format!("/open-apis/im/v1/messages/{message_id}"));
        let Ok(response) = self.http.get(&url, Some(token.expose())).await else {
            return Ok(None);
        };
        if !succeeded(&response) {
            return Ok(None);
        }
        Ok(response.body["data"]["items"][0]["thread_id"]
            .as_str()
            .filter(|thread| !thread.is_empty())
            .and_then(|thread| ThreadId::parse(thread).ok()))
    }

    /// Resolve one cached name, degrading every failure to `None`.
    async fn name(
        &self,
        kind: NameKind,
        id: &PeerId,
        path: &str,
        value_path: &[&str],
    ) -> Result<Option<String>, ChannelError> {
        if let Some(cached) = self.cached_name(kind, id) {
            return Ok(cached);
        }
        let value = match self.fetch_name(path, value_path).await {
            // A transport, auth, or platform failure says nothing about the
            // name; caching it would hide the name for the whole TTL.
            NameLookup::Failed => return Ok(None),
            NameLookup::Value(value) => value,
        };
        let ttl = match (&value, kind) {
            (Some(_), _) => NAME_TTL,
            (None, NameKind::User) => MISSING_USER_TTL,
            (None, NameKind::Chat) => NAME_TTL,
        };
        let cache = match kind {
            NameKind::User => &self.user_names,
            NameKind::Chat => &self.chat_names,
        };
        cache.lock().unwrap_or_else(PoisonError::into_inner).insert(
            id.clone(),
            CachedName {
                value: value.clone(),
                expires_at: Instant::now() + ttl,
            },
        );
        Ok(value)
    }

    fn cached_name(&self, kind: NameKind, id: &PeerId) -> Option<Option<String>> {
        let cache = match kind {
            NameKind::User => &self.user_names,
            NameKind::Chat => &self.chat_names,
        };
        let guard = cache.lock().unwrap_or_else(PoisonError::into_inner);
        guard
            .get(id)
            .filter(|cached| cached.expires_at > Instant::now())
            .map(|cached| cached.value.clone())
    }

    async fn fetch_name(&self, path: &str, value_path: &[&str]) -> NameLookup {
        let Ok(token) = self.access_token().await else {
            return NameLookup::Failed;
        };
        let Ok(response) = self.http.get(&self.url(path), Some(token.expose())).await else {
            return NameLookup::Failed;
        };
        if !succeeded(&response) {
            return NameLookup::Failed;
        }
        let mut cursor = &response.body;
        for key in value_path {
            let Some(next) = cursor.get(*key) else {
                return NameLookup::Value(None);
            };
            cursor = next;
        }
        NameLookup::Value(
            cursor
                .as_str()
                .filter(|name| !name.is_empty())
                .map(str::to_string),
        )
    }

    /// Fetch the WebSocket endpoint and its heartbeat timings.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Auth`] when the platform rejects the app
    /// credentials, and [`ChannelError::Protocol`] when the payload lacks a
    /// URL.
    pub async fn ws_endpoint(&self) -> Result<WsEndpoint, ChannelError> {
        let url = self.url("/callback/ws/endpoint");
        let body = json!({
            "AppID": self.config.app_id,
            "AppSecret": self.config.app_secret.expose(),
        });
        let response = self.http.post_json(&url, None, &body).await?;
        if !succeeded(&response) {
            return Err(ChannelError::Auth);
        }
        let data = &response.body["data"];
        let url = data["URL"]
            .as_str()
            .ok_or_else(|| ChannelError::Protocol("ws endpoint without a URL".into()))?
            .to_string();
        let config = client_config(&data["ClientConfig"]);
        let service_id = url_service_id(&url);
        Ok(WsEndpoint {
            url,
            service_id,
            ping_interval: interval(&config, "PingInterval", DEFAULT_PING_INTERVAL),
            reconnect_interval: interval(&config, "ReconnectInterval", DEFAULT_RECONNECT_INTERVAL),
        })
    }

    /// Send one rendered part, optionally as a reply to `reply_to`.
    ///
    /// An expired token is refreshed and the request retried exactly once.
    ///
    /// # Errors
    ///
    /// Returns the classified [`SendFailure`] when the platform rejects the
    /// part.
    pub async fn send(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> Result<SentPart, SendFailure> {
        match self.send_once(key, part, reply_to).await {
            Ok(sent) => Ok(sent),
            Err(AttemptFailure::TokenExpired) => {
                self.forget_token().await;
                self.send_once(key, part, reply_to)
                    .await
                    .map_err(AttemptFailure::into_send_failure)
            }
            Err(failure) => Err(failure.into_send_failure()),
        }
    }

    /// Edit a sent card in place via `im.message.patch`.
    ///
    /// An expired token is refreshed and the request retried exactly once.
    ///
    /// # Errors
    ///
    /// Returns the classified [`SendFailure`] when the platform rejects the
    /// edit.
    pub async fn update_message(
        &self,
        _peer: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> Result<(), SendFailure> {
        match self.patch_once(platform_message_id, part).await {
            Ok(()) => Ok(()),
            Err(AttemptFailure::TokenExpired) => {
                self.forget_token().await;
                self.patch_once(platform_message_id, part)
                    .await
                    .map_err(AttemptFailure::into_send_failure)
            }
            Err(failure) => Err(failure.into_send_failure()),
        }
    }

    /// Add `emoji` to one message, returning the platform reaction id.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Protocol`] when the platform refuses the
    /// reaction; the caller only logs it.
    pub async fn add_reaction(
        &self,
        _key: &ConversationKey,
        message_id: &str,
        emoji: &str,
    ) -> Result<Option<String>, ChannelError> {
        let token = self.access_token().await?;
        let url = self.url(&format!("/open-apis/im/v1/messages/{message_id}/reactions"));
        let body = json!({"reaction_type": {"emoji_type": emoji}});
        let response = self
            .http
            .post_json(&url, Some(token.expose()), &body)
            .await?;
        if !succeeded(&response) {
            return Err(protocol_refusal("reaction add", &response));
        }
        Ok(response.body["data"]["reaction_id"]
            .as_str()
            .map(str::to_string))
    }

    /// Remove one reaction. A reaction that is already gone is success.
    ///
    /// # Errors
    ///
    /// Returns [`ChannelError::Protocol`] when the platform refuses the
    /// delete and the reaction still exists.
    pub async fn remove_reaction(
        &self,
        _key: &ConversationKey,
        message_id: &str,
        reaction_id: &str,
    ) -> Result<(), ChannelError> {
        let token = self.access_token().await?;
        let url = self.url(&format!(
            "/open-apis/im/v1/messages/{message_id}/reactions/{reaction_id}"
        ));
        let response = self.http.delete(&url, Some(token.expose())).await?;
        if response.status == 404 || platform_code(&response.body) == Some(230_002) {
            return Ok(());
        }
        if succeeded(&response) {
            Ok(())
        } else {
            Err(protocol_refusal("reaction delete", &response))
        }
    }

    fn base_url(&self) -> &'static str {
        self.config.domain.api_base()
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url())
    }

    async fn send_once(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> Result<SentPart, AttemptFailure> {
        let token = self.access_token().await.map_err(map_channel_failure)?;
        let (url, body) = self.message_request(key, part, reply_to);
        let response = self
            .http
            .post_json(&url, Some(token.expose()), &body)
            .await
            .map_err(map_channel_failure)?;
        let code = platform_code(&response.body);
        if code == Some(TOKEN_EXPIRED_CODE) {
            return Err(AttemptFailure::TokenExpired);
        }
        if succeeded(&response) {
            return Ok(SentPart {
                platform_message_id: response.body["data"]["message_id"]
                    .as_str()
                    .map(str::to_string),
            });
        }
        Err(AttemptFailure::Send(classify_failure(
            response.status,
            &response.headers,
            &response.body,
        )))
    }

    async fn patch_once(
        &self,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> Result<(), AttemptFailure> {
        let token = self.access_token().await.map_err(map_channel_failure)?;
        let url = self.url(&format!("/open-apis/im/v1/messages/{platform_message_id}"));
        let body = json!({"content": part.text});
        let response = self
            .http
            .patch_json(&url, Some(token.expose()), &body)
            .await
            .map_err(map_channel_failure)?;
        if platform_code(&response.body) == Some(TOKEN_EXPIRED_CODE) {
            return Err(AttemptFailure::TokenExpired);
        }
        if succeeded(&response) {
            return Ok(());
        }
        Err(AttemptFailure::Send(classify_failure(
            response.status,
            &response.headers,
            &response.body,
        )))
    }

    fn message_request(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> (String, Value) {
        let (msg_type, content) = match part.format {
            PartFormat::Card => ("interactive", part.text.clone()),
            PartFormat::Plain => ("text", json!({"text": part.text}).to_string()),
        };

        // A thread send replies inside the thread, anchored at the message being
        // answered. Without an anchor there is nothing to reply to: an `omt_`
        // thread id is not an `om_` message id, so a plain chat send is the only
        // call the platform accepts.
        if key
            .thread_id
            .as_ref()
            .is_some_and(|id| !id.as_str().is_empty())
            && let Some(anchor) = reply_to
        {
            return (
                self.url(&format!("/open-apis/im/v1/messages/{anchor}/reply")),
                json!({
                    "msg_type": msg_type,
                    "content": content,
                    "reply_in_thread": true,
                }),
            );
        }

        if let Some(message_id) = reply_to {
            return (
                self.url(&format!("/open-apis/im/v1/messages/{message_id}/reply")),
                json!({"msg_type": msg_type, "content": content}),
            );
        }

        let receive_id_type = match key.target_kind {
            TargetKind::Direct => "open_id",
            TargetKind::Group => "chat_id",
        };
        (
            self.url(&format!(
                "/open-apis/im/v1/messages?receive_id_type={receive_id_type}"
            )),
            json!({
                "receive_id": key.target_id.as_str(),
                "msg_type": msg_type,
                "content": content,
            }),
        )
    }

    /// Return the cached token when it is more than the refresh margin from
    /// expiry. The guard is dropped before any caller awaits HTTP.
    async fn cached_token(&self) -> Option<Arc<SecretValue>> {
        let guard = self.token.lock().await;
        guard
            .as_ref()
            .filter(|cached| cached.expires_at > Instant::now() + TOKEN_REFRESH_MARGIN)
            .map(|cached| Arc::clone(&cached.value))
    }

    async fn access_token(&self) -> Result<Arc<SecretValue>, ChannelError> {
        if let Some(token) = self.cached_token().await {
            return Ok(token);
        }
        let (value, expires_in) = self.exchange_token().await?;
        let value = Arc::new(value);
        let expires_at = Instant::now() + expires_in;
        *self.token.lock().await = Some(CachedToken {
            value: Arc::clone(&value),
            expires_at,
        });
        Ok(value)
    }

    async fn exchange_token(&self) -> Result<(SecretValue, Duration), ChannelError> {
        let url = self.url("/open-apis/auth/v3/tenant_access_token/internal");
        let body = json!({
            "app_id": self.config.app_id,
            "app_secret": self.config.app_secret.expose(),
        });
        let response = self.http.post_json(&url, None, &body).await?;
        if !succeeded(&response) {
            return Err(ChannelError::Auth);
        }
        let value = response.body["tenant_access_token"]
            .as_str()
            .ok_or(ChannelError::Auth)?;
        let expire = response.body["expire"].as_u64().unwrap_or(0);
        Ok((SecretValue::new(value), Duration::from_secs(expire)))
    }

    async fn forget_token(&self) {
        *self.token.lock().await = None;
    }
}

/// Classify one rejected platform response by whether a retry can help.
#[must_use]
pub fn classify_failure(
    status: u16,
    headers: &BTreeMap<String, String>,
    body: &Value,
) -> SendFailure {
    let code = platform_code(body);
    let permanent = |kind| SendFailure::Permanent { kind };
    if status == 401 || status == 403 || code == Some(99_991_672) {
        return permanent(SendErrorKind::Forbidden);
    }
    if code == Some(TOKEN_EXPIRED_CODE) {
        return permanent(SendErrorKind::Auth);
    }
    if status == 404 || code == Some(230_002) {
        return permanent(SendErrorKind::NotFound);
    }
    if code == Some(230_020) || code == Some(99_991_400) {
        return SendFailure::Retryable {
            kind: SendErrorKind::RateLimited,
            retry_after: Some(rate_limit_delay(headers)),
        };
    }
    if status == 400 && matches!(code, Some(230_001 | 230_025 | 11_310)) {
        return permanent(SendErrorKind::BadFormat);
    }
    if status == 400 && code == Some(230_003) {
        return permanent(SendErrorKind::TooLong);
    }
    if status >= 500 {
        return SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            retry_after: None,
        };
    }
    SendFailure::Retryable {
        kind: SendErrorKind::Unknown,
        retry_after: None,
    }
}

fn map_channel_failure(error: ChannelError) -> AttemptFailure {
    let failure = match error {
        ChannelError::Transport(_) => SendFailure::Retryable {
            kind: SendErrorKind::Transient,
            retry_after: None,
        },
        ChannelError::Auth => SendFailure::Permanent {
            kind: SendErrorKind::Auth,
        },
        _ => SendFailure::Retryable {
            kind: SendErrorKind::Unknown,
            retry_after: None,
        },
    };
    AttemptFailure::Send(failure)
}

fn platform_code(body: &Value) -> Option<i64> {
    body.get("code").and_then(Value::as_i64)
}

fn succeeded(response: &HttpResponse) -> bool {
    (200..300).contains(&response.status) && platform_code(&response.body) == Some(0)
}

fn protocol_refusal(operation: &str, response: &HttpResponse) -> ChannelError {
    ChannelError::Protocol(format!(
        "{operation} failed with code {}",
        platform_code(&response.body).unwrap_or(-1)
    ))
}

fn rate_limit_delay(headers: &BTreeMap<String, String>) -> Duration {
    headers
        .get("x-ogw-ratelimit-reset")
        .and_then(|value| value.trim().parse::<f64>().ok())
        .map_or(Duration::from_secs(1), |seconds| {
            Duration::from_secs_f64(seconds.max(0.0))
        })
}

/// The real endpoint payload carries `ClientConfig` as a JSON string; accept
/// an object too so the parser does not depend on that encoding detail.
fn client_config(raw: &Value) -> Value {
    match raw {
        Value::String(text) => serde_json::from_str(text).unwrap_or(Value::Null),
        other => other.clone(),
    }
}

fn interval(config: &Value, key: &str, default: Duration) -> Duration {
    config
        .get(key)
        .and_then(Value::as_f64)
        .map_or(default, |seconds| Duration::from_secs_f64(seconds.max(0.0)))
}

/// Read the `service_id` query parameter from a long-connection URL.
///
/// A missing or unparseable value is `None`; a URL fragment is ignored. The
/// parser stays local because the endpoint URL is the only URL this client
/// reads a query from.
fn url_service_id(url: &str) -> Option<i32> {
    let without_fragment = url.split_once('#').map_or(url, |(base, _)| base);
    let query = without_fragment.split_once('?')?.1;
    query
        .split('&')
        .filter_map(|pair| pair.split_once('='))
        .find(|(key, _)| *key == "service_id")
        .and_then(|(_, value)| value.parse().ok())
}
