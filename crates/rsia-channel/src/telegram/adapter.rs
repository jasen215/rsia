//! The Telegram polling adapter (spec 110.1 §3.3).
//!
//! One adapter serves one bot. It long-polls `getUpdates`, feeds messages to
//! the ingress, and acknowledges only callbacks the ingress has concluded.
//! Health, the reconnect cadence, and the typing indicator are owned here;
//! sending and editing are the two network paths the outbox and drafts drive.

use std::collections::HashMap;
use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rsia_extension::SeamFuture;
use serde_json::Value;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep};

use super::api::{CardEnvelope, KeyboardButton, TelegramApi, TelegramIdentity};
use super::event::{ParsedUpdate, parse_update};
use super::render::{TELEGRAM_MAX_UNITS, escape_html, telegram_parts, visible_units};
use crate::adapter::{ChannelAdapter, InboundIngress};
use crate::time::now_timestamp;
use crate::types::{
    ApprovalCard, ChannelCapabilities, ChannelError, ConversationKey, ListenerHealth,
    OutboundDraft, OutboundPart, PartFormat, SendErrorKind, SendFailure, SentPart,
};
use crate::{BotId, ChannelId};

/// The most updates one poll asks for.
const POLL_LIMIT: u32 = 100;

/// The long-poll hold the platform may use.
const POLL_TIMEOUT_SECS: u32 = 30;

/// The wait after a non-specific poll failure.
const POLL_RETRY: Duration = Duration::from_secs(5);

/// The wait before retrying one update whose ingest failed.
const UPDATE_RETRY: Duration = Duration::from_secs(2);

/// The wait after the platform reports another poller owns the bot.
const CONFLICT_RETRY: Duration = Duration::from_secs(35);

/// The wait after the platform rejects the token.
const AUTH_RETRY: Duration = Duration::from_secs(60);

/// The ceiling of the `getMe` retry backoff.
const GET_ME_MAX_BACKOFF: Duration = Duration::from_secs(30);

/// How long without a round trip makes the listener degraded.
const HEALTH_STALE: Duration = Duration::from_secs(90);

/// How often the typing indicator is refreshed.
const TYPING_REFRESH: Duration = Duration::from_secs(4);

/// The platform calls the adapter makes. [`TelegramApi`] is the production
/// implementation; tests script it.
pub trait TelegramClient: Send + Sync {
    fn get_me(&self) -> SeamFuture<'_, Result<TelegramIdentity, ChannelError>>;

    fn get_updates(
        &self,
        offset: i64,
        limit: u32,
        timeout_secs: u32,
    ) -> SeamFuture<'_, Result<Vec<Value>, ChannelError>>;

    fn set_my_commands(&self) -> SeamFuture<'_, Result<(), ChannelError>>;

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>>;

    fn update_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>>;

    fn send_chat_action<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> SeamFuture<'a, Result<(), ChannelError>>;

    fn answer_callback_query<'a>(&'a self, id: &'a str)
    -> SeamFuture<'a, Result<(), ChannelError>>;
}

impl TelegramClient for TelegramApi {
    fn get_me(&self) -> SeamFuture<'_, Result<TelegramIdentity, ChannelError>> {
        Box::pin(async move { TelegramApi::get_me(self).await })
    }

    fn get_updates(
        &self,
        offset: i64,
        limit: u32,
        timeout_secs: u32,
    ) -> SeamFuture<'_, Result<Vec<Value>, ChannelError>> {
        Box::pin(async move { TelegramApi::get_updates(self, offset, limit, timeout_secs).await })
    }

    fn set_my_commands(&self) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async move { TelegramApi::set_my_commands(self).await })
    }

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        Box::pin(async move { TelegramApi::send_message(self, key, part, reply_to).await })
    }

    fn update_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        Box::pin(async move {
            TelegramApi::edit_message_text(self, key, platform_message_id, part).await
        })
    }

    fn send_chat_action<'a>(
        &'a self,
        key: &'a ConversationKey,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move { TelegramApi::send_chat_action(self, key).await })
    }

    fn answer_callback_query<'a>(
        &'a self,
        id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move { TelegramApi::answer_callback_query(self, id).await })
    }
}

/// One bot's adapter settings, resolved from the channel configuration.
pub struct TelegramAdapterConfig {
    pub bot_id: BotId,
    /// Whether approval prompts render as inline keyboard cards.
    pub approval_buttons: bool,
}

/// One per-conversation typing indicator.
struct TypingTask {
    handle: JoinHandle<()>,
    notify: Arc<Notify>,
}

impl TypingTask {
    /// Stop the refresh loop: notify it, then abort it.
    ///
    /// The notify lets a task sleeping in `select!` return before the abort,
    /// and the abort covers a task parked in a network call.
    fn stop(self) {
        self.notify.notify_one();
        self.handle.abort();
    }
}

/// One bot's Telegram poller, renderer, and sender.
pub struct TelegramAdapter {
    config: TelegramAdapterConfig,
    client: Arc<dyn TelegramClient>,
    health: Mutex<ListenerHealth>,
    reconnects: Mutex<u32>,
    started: AtomicBool,
    last_activity: Mutex<Instant>,
    stopping: AtomicBool,
    stop: Notify,
    typing: Mutex<HashMap<ConversationKey, TypingTask>>,
}

impl TelegramAdapter {
    /// Build one bot's adapter.
    #[must_use]
    pub fn new(config: TelegramAdapterConfig, client: Arc<dyn TelegramClient>) -> Self {
        Self {
            config,
            client,
            health: Mutex::new(ListenerHealth::Unknown),
            reconnects: Mutex::new(0),
            started: AtomicBool::new(false),
            last_activity: Mutex::new(Instant::now()),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
            typing: Mutex::new(HashMap::new()),
        }
    }

    fn set_health(&self, health: ListenerHealth) {
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = health;
    }

    fn degrade(&self, error: &ChannelError) {
        self.set_degraded(degraded_label(error));
    }

    fn set_degraded(&self, label: &str) {
        self.set_health(ListenerHealth::Degraded(label.to_string()));
    }

    fn bump_reconnects(&self) {
        let mut count = self
            .reconnects
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *count = count.saturating_add(1);
    }

    fn stop_requested(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
    }

    fn touch(&self) {
        *self
            .last_activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Instant::now();
    }

    /// Sleep for `delay`, returning `true` when `stop` interrupted the sleep.
    async fn sleep_or_stop(&self, delay: Duration) -> bool {
        if self.stop_requested() {
            return true;
        }
        tokio::select! {
            () = sleep(delay) => false,
            () = self.stop.notified() => true,
        }
    }

    /// Await one platform call, giving up when `stop` is called first.
    async fn until_stop<F, T>(&self, future: F) -> Option<T>
    where
        F: Future<Output = T>,
    {
        tokio::select! {
            value = future => Some(value),
            () = self.stop.notified() => None,
        }
    }

    /// Resolve the bot identity, retrying until it succeeds or `stop` is called.
    async fn identify(&self) -> Result<Option<TelegramIdentity>, ChannelError> {
        let mut backoff = POLL_RETRY;
        loop {
            if self.stop_requested() {
                return Ok(None);
            }
            let Some(result) = self.until_stop(self.client.get_me()).await else {
                return Ok(None);
            };
            match result {
                Ok(me) => return Ok(Some(me)),
                Err(ChannelError::Config(detail)) => return Err(ChannelError::Config(detail)),
                Err(error) => {
                    self.degrade(&error);
                    let delay = if error == ChannelError::Auth {
                        AUTH_RETRY
                    } else {
                        backoff
                    };
                    backoff = (backoff * 2).min(GET_ME_MAX_BACKOFF);
                    if self.sleep_or_stop(delay).await {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Poll until `stop` is called, processing each update in order.
    async fn poll(
        &self,
        me: &TelegramIdentity,
        ingress: &dyn InboundIngress,
    ) -> Result<(), ChannelError> {
        let mut offset = 0_i64;
        loop {
            if self.stop_requested() {
                return Ok(());
            }
            let Some(result) = self
                .until_stop(
                    self.client
                        .get_updates(offset, POLL_LIMIT, POLL_TIMEOUT_SECS),
                )
                .await
            else {
                return Ok(());
            };
            let batch = match result {
                Ok(batch) => batch,
                Err(error) => {
                    self.degrade(&error);
                    self.bump_reconnects();
                    let delay = match error {
                        ChannelError::Conflict => CONFLICT_RETRY,
                        ChannelError::Auth => AUTH_RETRY,
                        _ => POLL_RETRY,
                    };
                    if self.sleep_or_stop(delay).await {
                        return Ok(());
                    }
                    continue;
                }
            };

            self.touch();
            self.set_health(ListenerHealth::Healthy);

            let mut index = 0;
            while index < batch.len() {
                if self.stop_requested() {
                    return Ok(());
                }
                let update = &batch[index];
                let update_id = update.get("update_id").and_then(Value::as_i64);
                match self.handle_update(update, me, ingress).await {
                    Ok(()) => {
                        if let Some(update_id) = update_id {
                            offset = update_id.saturating_add(1);
                        }
                        index += 1;
                    }
                    Err(error) => {
                        self.degrade(&error);
                        if self.sleep_or_stop(UPDATE_RETRY).await {
                            return Ok(());
                        }
                        // Re-poll with the same offset so the platform
                        // redelivers this update; the rest of the batch is
                        // dropped rather than half-processed.
                        break;
                    }
                }
            }
        }
    }

    /// Feed one raw update to the ingress and acknowledge what may be acked.
    async fn handle_update(
        &self,
        update: &Value,
        me: &TelegramIdentity,
        ingress: &dyn InboundIngress,
    ) -> Result<(), ChannelError> {
        match parse_update(update, &self.config.bot_id, me, now_timestamp()) {
            Ok(ParsedUpdate::Message(event)) => {
                let callback_id = event.external_id.strip_prefix("card:").map(str::to_string);
                ingress.ingest(event).await?;
                if let Some(id) = callback_id {
                    self.ack_callback(&id).await;
                }
                Ok(())
            }
            Ok(ParsedUpdate::Lifecycle(event)) => ingress.lifecycle(event).await,
            Ok(ParsedUpdate::Ignore("chat_migrated")) => {
                let chat = update
                    .get("message")
                    .and_then(|message| message.get("chat"))
                    .and_then(|chat| chat.get("id"))
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                let date = update
                    .get("message")
                    .and_then(|message| message.get("date"))
                    .and_then(Value::as_i64)
                    .unwrap_or_default();
                tracing::info!(
                    bot = %self.config.bot_id,
                    chat = %chat_hash(chat, date),
                    "channel.telegram.chat_migrated",
                );
                Ok(())
            }
            Ok(ParsedUpdate::Ignore(reason)) => {
                tracing::debug!(
                    bot = %self.config.bot_id,
                    reason,
                    "channel.telegram.update_ignored",
                );
                Ok(())
            }
            Err(error) => {
                if let Some(id) = update
                    .get("callback_query")
                    .and_then(|callback| callback.get("id"))
                    .and_then(Value::as_str)
                {
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        reason = error.label(),
                        "channel.action.malformed",
                    );
                    self.ack_callback(id).await;
                } else {
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        reason = error.label(),
                        "channel.telegram.update_rejected",
                    );
                }
                // A parse result cannot change on redelivery, so it is settled.
                Ok(())
            }
        }
    }

    /// Answer one callback query, warning once when the answer fails.
    ///
    /// A failed answer leaves the client spinning; it never fails the update,
    /// which the ingress has already settled.
    async fn ack_callback(&self, id: &str) {
        if let Err(error) = self.client.answer_callback_query(id).await {
            tracing::warn!(
                bot = %self.config.bot_id,
                reason = error.label(),
                "channel.telegram.callback_ack_failed",
            );
        }
    }

    /// Abort every typing indicator.
    fn abort_typing(&self) {
        let tasks: Vec<TypingTask> = self
            .typing
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, task)| task)
            .collect();
        for task in tasks {
            task.stop();
        }
    }
}

impl ChannelAdapter for TelegramAdapter {
    fn id(&self) -> ChannelId {
        ChannelId::new("telegram")
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: false,
            supports_message_edit: true,
        }
    }

    fn start<'a>(
        &'a self,
        ingress: Arc<dyn InboundIngress>,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move {
            self.stopping.store(false, Ordering::SeqCst);
            self.started.store(false, Ordering::SeqCst);

            let Some(me) = self.identify().await? else {
                return Ok(());
            };
            let Some(commands) = self.until_stop(self.client.set_my_commands()).await else {
                return Ok(());
            };
            if let Err(error) = commands {
                tracing::debug!(
                    bot = %self.config.bot_id,
                    reason = error.label(),
                    "channel.telegram.command_menu_failed",
                );
            }

            self.started.store(true, Ordering::SeqCst);
            self.touch();
            self.poll(&me, ingress.as_ref()).await
        })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async move {
            self.stopping.store(true, Ordering::SeqCst);
            self.abort_typing();
            // A stopped bot must not be reported degraded for being quiet.
            self.started.store(false, Ordering::SeqCst);
            self.stop.notify_one();
        })
    }

    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        Ok(telegram_parts(&draft.text))
    }

    fn render_approval(&self, card: &ApprovalCard) -> OutboundPart {
        if !self.config.approval_buttons || card.choices.is_empty() {
            return card.plain_part();
        }
        let html = format!(
            "<b>{}</b>\n\n{}",
            escape_html(&card.title),
            escape_html(&card.body)
        );
        if visible_units(&html) > TELEGRAM_MAX_UNITS {
            return card.plain_part();
        }
        let kb = card
            .choices
            .iter()
            .map(|choice| KeyboardButton {
                text: choice.label.clone(),
                data: choice.command.clone(),
            })
            .collect::<Vec<_>>();
        let text = CardEnvelope {
            v: 1,
            html,
            kb: vec![kb],
        }
        .encode();
        OutboundPart {
            part_no: 1,
            text,
            plain_text: card.text.clone(),
            format: PartFormat::Card,
        }
    }

    fn activity_start(&self, key: &ConversationKey) -> SeamFuture<'_, ()> {
        let key = key.clone();
        Box::pin(async move {
            let mut typing = self.typing.lock().unwrap_or_else(PoisonError::into_inner);
            if self.stop_requested() || typing.contains_key(&key) {
                return;
            }
            let client = Arc::clone(&self.client);
            let task_key = key.clone();
            let notify = Arc::new(Notify::new());
            let task_notify = Arc::clone(&notify);
            let handle = tokio::spawn(async move {
                let mut failed = false;
                loop {
                    // The spec asks for one debug line per outage, not one per
                    // refresh: a platform that stays down must not flood the log.
                    match client.send_chat_action(&task_key).await {
                        Ok(()) => failed = false,
                        Err(error) => {
                            if !failed {
                                tracing::debug!(
                                    reason = error.label(),
                                    "channel.telegram.typing_failed",
                                );
                                failed = true;
                            }
                        }
                    }
                    tokio::select! {
                        () = sleep(TYPING_REFRESH) => {}
                        () = task_notify.notified() => return,
                    }
                }
            });
            typing.insert(key, TypingTask { handle, notify });
        })
    }

    fn activity_stop(&self, key: &ConversationKey) -> SeamFuture<'_, ()> {
        let key = key.clone();
        Box::pin(async move {
            let task = self
                .typing
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&key);
            if let Some(task) = task {
                task.stop();
            }
        })
    }

    fn send(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        let key = key.clone();
        let part = part.clone();
        let reply_to = reply_to.map(str::to_string);
        Box::pin(async move {
            let result = self.client.send(&key, &part, reply_to.as_deref()).await;
            if matches!(
                result,
                Err(SendFailure::Permanent {
                    kind: SendErrorKind::Auth
                })
            ) {
                self.set_degraded("auth");
            }
            result
        })
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn remove_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Err(ChannelError::Unsupported) })
    }

    fn update_message(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let part = part.clone();
        Box::pin(async move {
            match self
                .client
                .update_message(&key, &platform_message_id, &part)
                .await
            {
                Ok(()) => true,
                Err(failure) => {
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        reason = ?failure,
                        "channel.telegram.edit_failed",
                    );
                    false
                }
            }
        })
    }

    fn health(&self) -> ListenerHealth {
        if self.started.load(Ordering::SeqCst) {
            let elapsed = self
                .last_activity
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .elapsed();
            if elapsed > HEALTH_STALE {
                return ListenerHealth::Degraded("transport".to_string());
            }
        }
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn reconnect_attempts(&self) -> u32 {
        *self
            .reconnects
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The health label one platform failure reports.
fn degraded_label(error: &ChannelError) -> &'static str {
    match error {
        ChannelError::Conflict => "poll_conflict",
        other => other.label(),
    }
}

/// The log-safe hash of one migrated chat and its update time.
fn chat_hash(chat: i64, date: i64) -> String {
    crate::feishu::event::hash_prefix(format!("{chat}:{date}").as_bytes())
}
