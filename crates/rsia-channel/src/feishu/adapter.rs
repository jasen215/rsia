//! The Feishu long-connection adapter (spec 110 §3.3).
//!
//! One adapter serves one bot. It proves the app credentials, attaches to the
//! long-connection endpoint, acknowledges only events the ingress has already
//! concluded, and records its health so `channel.status` can expose it.
//!
//! The platform client and the socket are seams ([`FeishuClient`],
//! [`FeishuSocket`]); this module owns the lifecycle and the retry policy.

use std::future::Future;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use lark_websocket_protobuf::pbbp2::Frame;
use rsia_extension::SeamFuture;
use tokio::sync::Notify;
use tokio::time::{Instant, sleep, sleep_until};

use super::api::{FeishuApi, WsEndpoint};
use super::card::approval_card_json;
use super::event::{
    CHAT_TYPE_TOPIC_GROUP, parse_card_action, parse_lifecycle_event, parse_message_event, peer_hash,
};
use super::frame::{
    EVENT_TYPE, PING_TYPE, PONG_TYPE, Reassembler, TYPE_HEADER, ack_frame, decode, encode,
    event_payload, ping_frame, pong_frame,
};
use super::ws::{FeishuSocket, WsConnection};
use crate::adapter::{ChannelAdapter, InboundIngress};
use crate::render::{CARD_MAX_BYTES, card_parts};
use crate::time::now_timestamp;
use crate::types::{
    ApprovalCard, ApprovalCardTone, ChannelCapabilities, ChannelError, ConversationKey,
    ListenerHealth, OutboundDraft, OutboundPart, PartFormat, SendErrorKind, SendFailure, SentPart,
};
use crate::{BotId, ChannelDomain, PeerId, TargetKind, ThreadId};

/// How long the adapter waits after the platform rejects the credentials or
/// reports that another process owns the connection.
const REJECTED_RETRY: Duration = Duration::from_secs(60);

/// The reconnect interval used before an endpoint has supplied its own.
const DEFAULT_RECONNECT: Duration = Duration::from_secs(30);

/// The floor applied to platform-supplied intervals. A zero period would make
/// the legacy ping tick or the reconnect loop spin.
const MIN_INTERVAL: Duration = Duration::from_secs(1);

/// The shortest heartbeat a platform value may set.
const MIN_HEARTBEAT: Duration = Duration::from_secs(10);

/// The longest heartbeat; a longer liveness window would hide a dead peer for
/// more than 7.5 minutes.
const MAX_HEARTBEAT: Duration = Duration::from_secs(300);

/// How long an event may spend resolving platform metadata before it is handed
/// to the ingress as-is.
///
/// The platform expects an acknowledgement within three seconds; a name or a
/// thread is never worth delaying the event for.
pub const ENRICH_BUDGET: Duration = Duration::from_secs(1);

/// How long an incomplete multi-frame event is kept.
///
/// The platform expects an acknowledgement within three seconds, so a fragment
/// this old will never be completed by frames still to arrive.
const REASSEMBLY_TTL_MILLIS: i64 = 30_000;

/// The platform calls one bot's adapter makes. [`FeishuApi`] is the production
/// implementation; tests script it.
pub trait FeishuClient: Send + Sync {
    fn bot_info(&self) -> SeamFuture<'_, Result<Option<PeerId>, ChannelError>>;

    fn ws_endpoint(&self) -> SeamFuture<'_, Result<WsEndpoint, ChannelError>>;

    fn message_thread(
        &self,
        message_id: &str,
    ) -> SeamFuture<'_, Result<Option<ThreadId>, ChannelError>>;

    fn user_name(&self, open_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>>;

    fn chat_name(&self, chat_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>>;

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>>;

    fn add_reaction<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        emoji: &'a str,
    ) -> SeamFuture<'a, Result<Option<String>, ChannelError>>;

    fn remove_reaction<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        reaction_id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>>;

    fn update_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>>;
}

impl FeishuClient for FeishuApi {
    fn bot_info(&self) -> SeamFuture<'_, Result<Option<PeerId>, ChannelError>> {
        Box::pin(async move { FeishuApi::bot_info(self).await })
    }

    fn ws_endpoint(&self) -> SeamFuture<'_, Result<WsEndpoint, ChannelError>> {
        Box::pin(async move { FeishuApi::ws_endpoint(self).await })
    }

    fn message_thread(
        &self,
        message_id: &str,
    ) -> SeamFuture<'_, Result<Option<ThreadId>, ChannelError>> {
        let message_id = message_id.to_string();
        Box::pin(async move { FeishuApi::message_thread(self, &message_id).await })
    }

    fn user_name(&self, open_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let open_id = open_id.clone();
        Box::pin(async move { FeishuApi::user_name(self, &open_id).await })
    }

    fn chat_name(&self, chat_id: &PeerId) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let chat_id = chat_id.clone();
        Box::pin(async move { FeishuApi::chat_name(self, &chat_id).await })
    }

    fn send<'a>(
        &'a self,
        key: &'a ConversationKey,
        part: &'a OutboundPart,
        reply_to: Option<&'a str>,
    ) -> SeamFuture<'a, Result<SentPart, SendFailure>> {
        Box::pin(async move { FeishuApi::send(self, key, part, reply_to).await })
    }

    fn add_reaction<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        emoji: &'a str,
    ) -> SeamFuture<'a, Result<Option<String>, ChannelError>> {
        Box::pin(
            async move { FeishuApi::add_reaction(self, key, platform_message_id, emoji).await },
        )
    }

    fn remove_reaction<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        reaction_id: &'a str,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move {
            FeishuApi::remove_reaction(self, key, platform_message_id, reaction_id).await
        })
    }

    fn update_message<'a>(
        &'a self,
        key: &'a ConversationKey,
        platform_message_id: &'a str,
        part: &'a OutboundPart,
    ) -> SeamFuture<'a, Result<(), SendFailure>> {
        Box::pin(
            async move { FeishuApi::update_message(self, key, platform_message_id, part).await },
        )
    }
}

/// One bot's adapter settings, resolved from the channel configuration.
pub struct FeishuAdapterConfig {
    pub bot_id: BotId,
    pub app_id: String,
    pub domain: ChannelDomain,
    /// The reaction that marks a message while its turn runs.
    pub ack_emoji: String,
    /// Whether approval prompts render as clickable cards.
    pub approval_buttons: bool,
    /// Whether the long-connection heartbeat ping is sent.
    pub heartbeat: bool,
}

/// One bot's long-connection listener, renderer, and sender.
pub struct FeishuAdapter {
    config: FeishuAdapterConfig,
    client: Arc<dyn FeishuClient>,
    socket: Arc<dyn FeishuSocket>,
    health: Mutex<ListenerHealth>,
    reconnects: Mutex<u32>,
    stopping: AtomicBool,
    stop: Notify,
    /// The bot's own open id, refreshed once per listen cycle.
    identity: Mutex<Option<PeerId>>,
}

/// How one attached connection ended.
#[derive(Debug, Clone, Copy)]
enum ListenEnd {
    /// `stop` was called.
    Stopped,
    /// The connection failed or closed; the caller reconnects.
    Failed(ReconnectReason),
}

/// Why one attached connection ended, for the reconnect log.
#[derive(Debug, Clone, Copy)]
enum ReconnectReason {
    /// No pong and no event arrived within the liveness deadline.
    PongTimeout,
    /// A read or write failed.
    Transport,
    /// The platform closed the connection.
    Closed,
    /// Another process owns the same application's long connection.
    Conflict,
}

impl ReconnectReason {
    /// The reason a failed attach or read maps to.
    fn from_error(error: &ChannelError) -> Self {
        if matches!(error, ChannelError::Conflict) {
            Self::Conflict
        } else {
            Self::Transport
        }
    }

    fn as_str(self) -> &'static str {
        match self {
            Self::PongTimeout => "pong_timeout",
            Self::Transport => "transport",
            Self::Closed => "closed",
            Self::Conflict => "conflict",
        }
    }
}

/// What one inbound frame produced.
struct FrameReply {
    /// The frames to write back, in order.
    frames: Vec<Frame>,
    /// The acknowledgement written, and what it acknowledged.
    ack: Option<AckKind>,
    /// Whether the frame proved the platform is alive.
    alive: bool,
}

/// What one acknowledgement answered.
#[derive(Debug, Clone, Copy)]
enum AckKind {
    /// A message event.
    Message,
    /// A lifecycle or other non-message event.
    Lifecycle,
}

impl AckKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Message => "message",
            Self::Lifecycle => "lifecycle",
        }
    }
}

impl FrameReply {
    /// Nothing to write, and no liveness evidence.
    fn quiet() -> Self {
        Self {
            frames: Vec::new(),
            ack: None,
            alive: false,
        }
    }

    /// Nothing to write, but the frame proved the platform is alive.
    fn alive() -> Self {
        Self {
            frames: Vec::new(),
            ack: None,
            alive: true,
        }
    }

    /// The pong that answers `frame`, which does not prove liveness.
    fn pong(frame: &Frame) -> Self {
        Self {
            frames: vec![pong_frame(frame)],
            ack: None,
            alive: false,
        }
    }

    /// The acknowledgement of `frame`.
    fn acknowledged(frame: &Frame, kind: AckKind) -> Self {
        Self {
            frames: vec![ack_frame(frame)],
            ack: Some(kind),
            alive: true,
        }
    }
}

impl FeishuAdapter {
    /// Build one bot's adapter.
    #[must_use]
    pub fn new(
        config: FeishuAdapterConfig,
        client: Arc<dyn FeishuClient>,
        socket: Arc<dyn FeishuSocket>,
    ) -> Self {
        Self {
            config,
            client,
            socket,
            health: Mutex::new(ListenerHealth::Unknown),
            reconnects: Mutex::new(0),
            stopping: AtomicBool::new(false),
            stop: Notify::new(),
            identity: Mutex::new(None),
        }
    }

    fn set_health(&self, health: ListenerHealth) {
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = health;
    }

    fn degrade(&self, error: &ChannelError) {
        self.set_health(ListenerHealth::Degraded(error.label().to_string()));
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

    /// The bot's own open id, refreshed at the start of every listen cycle.
    fn identity(&self) -> Option<PeerId> {
        self.identity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_identity(&self, identity: Option<PeerId>) {
        *self.identity.lock().unwrap_or_else(PoisonError::into_inner) = identity;
    }

    fn stop_requested(&self) -> bool {
        self.stopping.load(Ordering::SeqCst)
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

    /// Attach once and read until the connection ends or `stop` is called.
    async fn listen(
        &self,
        mut connection: Box<dyn WsConnection>,
        ingress: &dyn InboundIngress,
        endpoint: &WsEndpoint,
    ) -> ListenEnd {
        let mut reassembler = Reassembler::new();
        let heartbeat = self.config.heartbeat;
        let heartbeat_interval = endpoint.ping_interval.clamp(MIN_HEARTBEAT, MAX_HEARTBEAT);
        // The legacy silence rule uses the raw interval (the platform's own
        // ping cadence), while the heartbeat ping period follows the clamped
        // interval so a ping is always sent well before the 1.5x liveness
        // deadline. Otherwise an endpoint interval above `MAX_HEARTBEAT`
        // would declare a healthy connection dead before its next ping.
        let ping_interval = endpoint.ping_interval.max(MIN_INTERVAL);
        let ping_period = if heartbeat {
            heartbeat_interval
        } else {
            ping_interval
        };
        let liveness = heartbeat_interval + heartbeat_interval / 2;
        // The legacy clock is only read when the heartbeat is off; keeping it
        // updated in both modes makes the closed-mode rule independent of the
        // heartbeat branch.
        let mut last_inbound = Instant::now();
        // `last_alive` is refreshed only by a pong or an event frame; a ping we
        // send proves nothing about the peer.
        let mut last_alive = Instant::now();
        let mut seq: u64 = 0;
        let mut ping = tokio::time::interval_at(Instant::now() + ping_period, ping_period);
        ping.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let service = endpoint.service_id.unwrap_or(0);

        if heartbeat {
            // The first ping establishes the liveness baseline and tells the
            // platform this connection is live without waiting an interval.
            seq = 1;
            if let Err(error) = self
                .write_ping(connection.as_mut(), service, seq, heartbeat_interval)
                .await
            {
                return self.fail_write(connection.as_mut(), &error).await;
            }
        }

        loop {
            tokio::select! {
                biased;
                () = self.stop.notified() => {
                    connection.close().await;
                    return ListenEnd::Stopped;
                }
                // A per-iteration deadline, not a ping tick: the check lands on
                // exactly 1.5 heartbeats instead of 1.5 to 2.5.
                () = sleep_until(last_alive + liveness), if heartbeat => {
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        silent_ms = last_alive.elapsed().as_millis(),
                        heartbeat_ms = heartbeat_interval.as_millis(),
                        "channel.ws.pong_timeout"
                    );
                    self.set_degraded("transport");
                    connection.close().await;
                    return ListenEnd::Failed(ReconnectReason::PongTimeout);
                }
                _ = ping.tick() => {
                    // An event the platform never completed must not pin its
                    // fragments for the life of the connection.
                    reassembler.evict_before(now_timestamp().as_millis() - REASSEMBLY_TTL_MILLIS);
                    if heartbeat {
                        seq = seq.saturating_add(1);
                        if let Err(error) = self
                            .write_ping(connection.as_mut(), service, seq, heartbeat_interval)
                            .await
                        {
                            return self.fail_write(connection.as_mut(), &error).await;
                        }
                        continue;
                    }
                    // Heartbeat off keeps the legacy rule: the platform pings
                    // within its own interval, and a whole interval of silence
                    // plus half an interval of grace means the channel is dead
                    // even though the socket still looks open.
                    let deadline = ping_interval + ping_interval / 2;
                    if last_inbound.elapsed() < deadline {
                        continue;
                    }
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        "feishu long connection was silent for the ping interval; reconnecting",
                    );
                    // One ChannelError variant name: a silent peer is a
                    // transport failure (spec rule 22).
                    self.set_degraded("transport");
                    connection.close().await;
                    return ListenEnd::Failed(ReconnectReason::Transport);
                }
                message = connection.next() => {
                    let bytes = match message {
                        Ok(Some(bytes)) => bytes,
                        Ok(None) => {
                            tracing::warn!(bot = %self.config.bot_id, "feishu closed the long connection");
                            self.set_degraded("transport");
                            connection.close().await;
                            return ListenEnd::Failed(ReconnectReason::Closed);
                        }
                        Err(error) => {
                            tracing::warn!(
                                bot = %self.config.bot_id,
                                reason = error.label(),
                                "feishu long connection failed",
                            );
                            self.degrade(&error);
                            connection.close().await;
                            return ListenEnd::Failed(ReconnectReason::Transport);
                        }
                    };
                    let received_at = Instant::now();
                    last_inbound = received_at;

                    match self.handle_frame(&bytes, ingress, &mut reassembler).await {
                        Ok(reply) => {
                            if reply.alive {
                                last_alive = received_at;
                            }
                            for frame in reply.frames {
                                if let Err(error) = connection.send(encode(&frame)).await {
                                    return self.fail_write(connection.as_mut(), &error).await;
                                }
                            }
                            // Only a complete write proves the acknowledgement
                            // reached the platform, so the latency is measured
                            // after the last frame.
                            if let Some(kind) = reply.ack {
                                tracing::debug!(
                                    bot = %self.config.bot_id,
                                    kind = kind.as_str(),
                                    ms = received_at.elapsed().as_millis(),
                                    "channel.inbound.ack_latency_ms"
                                );
                            }
                        }
                        Err(error) => {
                            // A frame the adapter cannot understand is dropped
                            // unacknowledged; the connection stays open.
                            tracing::warn!(
                                bot = %self.config.bot_id,
                                reason = error.label(),
                                "feishu frame rejected",
                            );
                            self.degrade(&error);
                        }
                    }
                }
            }
        }
    }

    /// Mark one failed write as a transport failure and close the connection.
    async fn fail_write(
        &self,
        connection: &mut dyn WsConnection,
        error: &ChannelError,
    ) -> ListenEnd {
        tracing::warn!(
            bot = %self.config.bot_id,
            reason = error.label(),
            "feishu frame write failed",
        );
        self.degrade(error);
        connection.close().await;
        ListenEnd::Failed(ReconnectReason::Transport)
    }

    /// Write one heartbeat ping and log `channel.ws.ping_sent`.
    async fn write_ping(
        &self,
        connection: &mut dyn WsConnection,
        service: i32,
        seq: u64,
        heartbeat_interval: Duration,
    ) -> Result<(), ChannelError> {
        connection.send(encode(&ping_frame(service, seq))).await?;
        tracing::debug!(
            bot = %self.config.bot_id,
            seq,
            heartbeat_ms = heartbeat_interval.as_millis(),
            "channel.ws.ping_sent"
        );
        Ok(())
    }

    /// Turn one wire frame into a [`FrameReply`].
    ///
    /// A ping is answered with a pong. A pong proves the platform is alive when
    /// the heartbeat is on. An event is reassembled, parsed, and handed to the
    /// ingress; it is acknowledged only when the ingress returns `Ok`.
    async fn handle_frame(
        &self,
        bytes: &[u8],
        ingress: &dyn InboundIngress,
        reassembler: &mut Reassembler,
    ) -> Result<FrameReply, ChannelError> {
        let frame = decode(bytes)?;
        match frame_type(&frame) {
            PING_TYPE => {
                return Ok(FrameReply::pong(&frame));
            }
            // A pong is only liveness evidence when we are the ones pinging.
            // With the heartbeat off it falls through to the unknown branch.
            PONG_TYPE if self.config.heartbeat => return Ok(FrameReply::alive()),
            EVENT_TYPE => {}
            other => {
                tracing::debug!(
                    bot = %self.config.bot_id,
                    frame_type = other,
                    "ignoring an unknown feishu frame type",
                );
                return Ok(FrameReply::quiet());
            }
        }

        // The acknowledgement echoes the frame that completed the event.
        let ack_basis = frame.clone();
        let Some(payload) = reassembler.push(frame)? else {
            return Ok(FrameReply::alive());
        };
        // The reassembled payload is parsed through `event_payload`, the one
        // place that decides the `type=event` default and the JSON decoding.
        let mut assembled = ack_basis.clone();
        assembled.payload = Some(payload);
        let value = event_payload(&assembled)?;
        // A card action is a callback, not a message. `parse_card_action`
        // decides by event type and returns `None` for everything else, so a
        // message or lifecycle event falls through to the parsers below.
        if let Some(reply) = self.handle_card_action(&value, ingress, &ack_basis).await? {
            return Ok(reply);
        }
        let identity = self.identity();
        // The plain-group rule needs the raw chat type: a group that is not a
        // topic group never has a thread, whatever else the payload says.
        let chat_type = value
            .pointer("/event/message/chat_type")
            .and_then(serde_json::Value::as_str)
            .map(str::to_string);
        let mut event = match parse_message_event(
            &value,
            &self.config.bot_id,
            identity.as_ref(),
            now_timestamp(),
        ) {
            Ok(Some(event)) => event,
            // Not a message event: a lifecycle event is offered to the ingress,
            // and anything else is acknowledged to stop redelivery.
            Ok(None) => {
                match parse_lifecycle_event(&value, &self.config.bot_id) {
                    Ok(Some(lifecycle)) => {
                        return match ingress.lifecycle(lifecycle).await {
                            Ok(()) => Ok(FrameReply::acknowledged(&ack_basis, AckKind::Lifecycle)),
                            Err(error) => {
                                tracing::warn!(
                                    bot = %self.config.bot_id,
                                    reason = error.label(),
                                    "feishu lifecycle ingest failed; leaving the event unacknowledged",
                                );
                                Ok(FrameReply::alive())
                            }
                        };
                    }
                    // A malformed lifecycle event is poison: redelivery cannot
                    // change the parse result, so acknowledge after metadata.
                    Err(error) => {
                        tracing::warn!(
                            bot = %self.config.bot_id,
                            reason = error.label(),
                            "feishu lifecycle event is malformed; acknowledging and dropping it",
                        );
                        return Ok(FrameReply::acknowledged(&ack_basis, AckKind::Lifecycle));
                    }
                    Ok(None) => {}
                }
                tracing::debug!(
                    bot = %self.config.bot_id,
                    "ignoring a non-message feishu event",
                );
                return Ok(FrameReply::acknowledged(&ack_basis, AckKind::Lifecycle));
            }
            // A malformed message event is poison: the parse result cannot
            // change on redelivery, so acknowledge it after logging metadata.
            Err(error) => {
                tracing::warn!(
                    bot = %self.config.bot_id,
                    reason = error.label(),
                    "feishu message event is malformed; acknowledging and dropping it",
                );
                return Ok(FrameReply::acknowledged(&ack_basis, AckKind::Message));
            }
        };
        let enriched = {
            // The borrow ends here, when the timed-out future is dropped. Every
            // field assigned before the deadline stays on the event.
            let future = self.enrich(&mut event, chat_type.as_deref());
            tokio::time::timeout(ENRICH_BUDGET, future).await.is_ok()
        };
        if !enriched {
            tracing::warn!(
                bot = %self.config.bot_id,
                budget_ms = ENRICH_BUDGET.as_millis(),
                kind = "message",
                "channel.inbound.enrich_timeout"
            );
            // The thread lookup is the one field whose absence changes routing.
            // Apply the same root fallback the successful path applies.
            Self::fall_back_to_root(&mut event, chat_type.as_deref());
        }

        match ingress.ingest(event).await {
            Ok(outcome) => {
                tracing::debug!(
                    bot = %self.config.bot_id,
                    outcome = ?outcome,
                    "feishu event concluded",
                );
                self.set_health(ListenerHealth::Healthy);
                Ok(FrameReply::acknowledged(&ack_basis, AckKind::Message))
            }
            Err(error) => {
                // The ingress has no conclusion, so the platform must redeliver:
                // log metadata only and do not acknowledge.
                tracing::warn!(
                    bot = %self.config.bot_id,
                    reason = error.label(),
                    "feishu ingest failed; leaving the event unacknowledged",
                );
                Ok(FrameReply::alive())
            }
        }
    }

    /// Turn one card callback into the frames to write back.
    ///
    /// Returns `None` when the payload is not a card action, so the caller can
    /// try the message and lifecycle parsers. A card action that parses is
    /// handed to the ingress exactly like a message: acknowledged only when the
    /// ingress concludes it. A malformed card action is poison, so it is
    /// acknowledged and dropped.
    async fn handle_card_action(
        &self,
        value: &serde_json::Value,
        ingress: &dyn InboundIngress,
        ack_basis: &Frame,
    ) -> Result<Option<FrameReply>, ChannelError> {
        match parse_card_action(value, &self.config.bot_id, now_timestamp()) {
            Ok(Some(event)) => {
                tracing::info!(
                    bot = %self.config.bot_id,
                    external_id = %event.external_id,
                    "channel.action.click",
                );
                match ingress.ingest(event).await {
                    Ok(outcome) => {
                        tracing::debug!(
                            bot = %self.config.bot_id,
                            ?outcome,
                            "feishu card action concluded",
                        );
                        self.set_health(ListenerHealth::Healthy);
                        Ok(Some(FrameReply::acknowledged(ack_basis, AckKind::Message)))
                    }
                    Err(error) => {
                        // The ingress has no conclusion, so the platform must
                        // redeliver: log metadata only and do not acknowledge.
                        tracing::warn!(
                            bot = %self.config.bot_id,
                            reason = error.label(),
                            "feishu card action ingest failed; leaving it unacknowledged",
                        );
                        Ok(Some(FrameReply::alive()))
                    }
                }
            }
            Ok(None) => Ok(None),
            Err(error) => {
                tracing::warn!(
                    bot = %self.config.bot_id,
                    event_id = %value
                        .pointer("/header/event_id")
                        .and_then(serde_json::Value::as_str)
                        .unwrap_or(""),
                    reason = error.label(),
                    "channel.action.malformed",
                );
                Ok(Some(FrameReply::acknowledged(ack_basis, AckKind::Message)))
            }
        }
    }

    /// Resolve the names and thread a message event could not carry itself.
    ///
    /// Every call degrades to `None`; a name or a thread is never worth
    /// delaying or dropping an event for. The thread is resolved first so a
    /// slow name lookup cannot discard it.
    async fn enrich(&self, event: &mut crate::InboundEvent, chat_type: Option<&str>) {
        if event.target_kind == Some(TargetKind::Group) {
            if chat_type == Some(CHAT_TYPE_TOPIC_GROUP) {
                if event.thread_id.is_none() {
                    // A topic group reports no thread id on the message itself,
                    // so the adapter reads it once; the root message is the
                    // last fallback.
                    let looked_up = self
                        .client
                        .message_thread(&event.platform_message_id)
                        .await
                        .ok()
                        .flatten();
                    tracing::debug!(
                        bot = %self.config.bot_id,
                        chat_hash = %peer_hash(&event.target_id),
                        found = looked_up.is_some(),
                        "channel.inbound.thread_lookup"
                    );
                    event.thread_id = looked_up;
                    Self::fall_back_to_root(event, chat_type);
                }
            } else {
                // A plain group has no threads. A `thread_id` or `root_id` on
                // the payload must not leak into the conversation key.
                event.thread_id = None;
                // A plain group's root is only the reply chain's root, never a
                // topic anchor. Dropping it here is what lets the daemon treat
                // `thread_id = None` plus a root id as a topic whose backfill
                // failed (`thread_unresolved`).
                event.root_message_id = None;
            }
        }
        if event.sender_name.is_none() {
            event.sender_name = self.client.user_name(&event.sender_id).await.ok().flatten();
        }
        if event.target_kind == Some(TargetKind::Group) && event.target_label.is_none() {
            event.target_label = self.client.chat_name(&event.target_id).await.ok().flatten();
        }
    }

    /// The thread a root message id names, if it is a valid thread id.
    fn root_thread(event: &crate::InboundEvent) -> Option<ThreadId> {
        event
            .root_message_id
            .as_deref()
            .and_then(|root| ThreadId::parse(root).ok())
    }

    /// Apply the topic-group root fallback when the thread is still unresolved.
    ///
    /// The guard matches `enrich`, so the budget-timeout path cannot derive a
    /// thread the successful path would not.
    fn fall_back_to_root(event: &mut crate::InboundEvent, chat_type: Option<&str>) {
        if event.thread_id.is_none()
            && event.target_kind == Some(TargetKind::Group)
            && chat_type == Some(CHAT_TYPE_TOPIC_GROUP)
        {
            event.thread_id = Self::root_thread(event);
        }
    }

    /// Record one reconnect attempt with its typed reason.
    fn log_reconnect(&self, reason: ReconnectReason, delay: Duration) {
        tracing::warn!(
            bot = %self.config.bot_id,
            reason = reason.as_str(),
            delay_ms = delay.as_millis(),
            reconnects = self.reconnect_attempts(),
            "channel.ws.reconnect"
        );
    }
}

impl ChannelAdapter for FeishuAdapter {
    fn id(&self) -> crate::ChannelId {
        self.config.domain.channel_id()
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: true,
            supports_message_edit: true,
        }
    }

    fn start<'a>(
        &'a self,
        ingress: Arc<dyn InboundIngress>,
    ) -> SeamFuture<'a, Result<(), ChannelError>> {
        Box::pin(async move {
            let mut reconnect_interval = DEFAULT_RECONNECT;

            loop {
                if self.stop_requested() {
                    return Ok(());
                }

                let Some(bot_info) = self.until_stop(self.client.bot_info()).await else {
                    return Ok(());
                };
                match bot_info {
                    Ok(identity) => self.set_identity(identity),
                    Err(error) => {
                        // An unreadable identity makes `mentions_bot` false, but
                        // the connection can still serve direct messages.
                        self.set_identity(None);
                        if let ChannelError::Config(detail) = error {
                            return Err(ChannelError::Config(detail));
                        }
                        self.degrade(&error);
                        let delay = retry_delay(&error, reconnect_interval);
                        if self.sleep_or_stop(delay).await {
                            return Ok(());
                        }
                        continue;
                    }
                }

                let Some(endpoint) = self.until_stop(self.client.ws_endpoint()).await else {
                    return Ok(());
                };
                let endpoint = match endpoint {
                    Ok(endpoint) => {
                        reconnect_interval = endpoint.reconnect_interval.max(MIN_INTERVAL);
                        endpoint
                    }
                    Err(error) => {
                        if let ChannelError::Config(detail) = error {
                            return Err(ChannelError::Config(detail));
                        }
                        self.degrade(&error);
                        let delay = retry_delay(&error, reconnect_interval);
                        if self.sleep_or_stop(delay).await {
                            return Ok(());
                        }
                        continue;
                    }
                };
                if self.config.heartbeat && endpoint.service_id.is_none() {
                    // With the heartbeat on, every ping carries `service = 0`;
                    // the platform omitted data the ping has to echo.
                    tracing::warn!(
                        bot = %self.config.bot_id,
                        "channel.ws.service_missing"
                    );
                }

                let Some(connection) = self.until_stop(self.socket.connect(&endpoint.url)).await
                else {
                    return Ok(());
                };
                let connection = match connection {
                    Ok(connection) => connection,
                    Err(error) => {
                        if let ChannelError::Config(detail) = error {
                            return Err(ChannelError::Config(detail));
                        }
                        tracing::warn!(
                            bot = %self.config.bot_id,
                            reason = error.label(),
                            "feishu long connection could not attach",
                        );
                        let delay = retry_delay(&error, reconnect_interval);
                        self.bump_reconnects();
                        self.log_reconnect(ReconnectReason::from_error(&error), delay);
                        self.degrade(&error);
                        if self.sleep_or_stop(delay).await {
                            return Ok(());
                        }
                        continue;
                    }
                };

                // A fresh connection has observed nothing yet.
                self.set_health(ListenerHealth::Unknown);
                match self.listen(connection, ingress.as_ref(), &endpoint).await {
                    ListenEnd::Stopped => return Ok(()),
                    ListenEnd::Failed(reason) => {
                        self.bump_reconnects();
                        self.log_reconnect(reason, reconnect_interval);
                    }
                }

                if self.sleep_or_stop(reconnect_interval).await {
                    return Ok(());
                }
            }
        })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async move {
            self.stopping.store(true, Ordering::SeqCst);
            self.stop.notify_one();
        })
    }

    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        Ok(card_parts(&draft.text))
    }

    fn render_approval(&self, card: &ApprovalCard) -> OutboundPart {
        let plain = || card.plain_part();
        if !self.config.approval_buttons {
            return plain();
        }
        if card.choices.is_empty() && card.tone == ApprovalCardTone::Pending {
            return plain();
        }
        let json = approval_card_json(card);
        if json.len() > CARD_MAX_BYTES {
            return plain();
        }
        OutboundPart {
            part_no: 1,
            text: json,
            plain_text: card.text.clone(),
            format: PartFormat::Card,
        }
    }

    fn send(
        &self,
        key: &ConversationKey,
        part: &OutboundPart,
        reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        // The contract's future outlives only `&self`, so the arguments are
        // copied into it rather than borrowed.
        let key = key.clone();
        let part = part.clone();
        let reply_to = reply_to.map(str::to_string);
        Box::pin(async move {
            let result = self.client.send(&key, &part, reply_to.as_deref()).await;
            // Expose a credential failure through `channel.status`; the outbox
            // row still follows the normal permanent-failure path.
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
        key: &ConversationKey,
        platform_message_id: &str,
        emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let emoji = emoji.to_string();
        Box::pin(async move {
            self.client
                .add_reaction(&key, &platform_message_id, &emoji)
                .await
        })
    }

    fn remove_reaction(
        &self,
        key: &ConversationKey,
        platform_message_id: &str,
        reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        let key = key.clone();
        let platform_message_id = platform_message_id.to_string();
        let reaction_id = reaction_id.to_string();
        Box::pin(async move {
            self.client
                .remove_reaction(&key, &platform_message_id, &reaction_id)
                .await
        })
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
                        "feishu card edit failed"
                    );
                    false
                }
            }
        })
    }

    fn health(&self) -> ListenerHealth {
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

/// How long to wait before retrying after `error`.
fn retry_delay(error: &ChannelError, reconnect_interval: Duration) -> Duration {
    match error {
        ChannelError::Auth | ChannelError::Conflict => REJECTED_RETRY,
        _ => reconnect_interval,
    }
}

fn frame_type(frame: &Frame) -> &str {
    frame
        .headers
        .iter()
        .find(|header| header.key == TYPE_HEADER)
        .map_or(EVENT_TYPE, |header| header.value.as_str())
}
