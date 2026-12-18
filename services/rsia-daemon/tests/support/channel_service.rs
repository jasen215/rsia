//! The channel lifecycle fixture (spec 110 §3.4, §3.6, AC-6, AC-7, AC-9,
//! AC-12, AC-25).
//!
//! The fixture runs the real `ChannelService` over the same real data root,
//! turn runtime, and `ConfigService` construction the channel config tests use,
//! with a fake adapter factory so the lifecycle is deterministic: a normal fake
//! blocks until `stop` is called, an auth-failure fake returns `Auth`
//! immediately, and both record every `start` and `stop`.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_channel::{
    ChannelAdapter, ChannelCapabilities, ChannelError, InboundIngress, ListenerHealth,
    OutboundDraft, OutboundPart, PartFormat, SendFailure, SentPart,
};
use rsia_core::turn::SystemClock;
use rsia_daemon::channel::factory::AdapterFactory;
use rsia_daemon::channel::service::{ChannelService, ChannelServiceDeps};
use rsia_daemon::channel::settings::{BotKey, BotSettings};
use rsia_daemon::turn::TurnStartHandler;
use rsia_daemon::{
    ChannelEventHub, ConfigApplyRequest, ConfigService, ConfigServiceDeps, DaemonLog,
    PublicationStore, PublicationWriter,
};
use rsia_extension::SeamFuture;
use rsia_protocol::{
    AgentId, BindingId, BindingStatus, BotId, ChannelId, ChannelPhase, ConversationKey,
    GroupToolProfile, MemoryInjection, PairingId, PeerId, SessionId, TargetKind, Timestamp,
    WorkspaceId,
};
use rsia_provider::ProviderBuilder;
use rsia_provider::diagnostics::NoDiagnostics;
use rsia_provider::reqwest_transport::ReqwestTransport;
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelConversationRow, ChannelPairingRow};
use rsia_storage::registry::{RegisterWorkspace, Registry};
use tempfile::TempDir;

use super::method_fixture::Fixture;

/// The channel every fixture bot serves.
pub const CHANNEL: &str = "feishu";

/// The first fixture second, so a row timestamp is deterministic.
pub const START: i64 = 1_793_232_000_000;

/// How long a polling assertion waits.
const POLL_DEADLINE: Duration = Duration::from_secs(2);

/// The polling interval.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// One configured bot in a generated deployment document.
#[derive(Debug, Clone)]
pub struct BotDoc {
    pub name: String,
    pub agent: AgentId,
    pub workspace: WorkspaceId,
    pub app_id: String,
    pub secret_ref: String,
    pub domain: Option<&'static str>,
    pub enabled: Option<bool>,
    pub heartbeat: Option<bool>,
}

impl BotDoc {
    /// A bot with the default domain, switch, and secret scheme.
    pub fn new(
        name: impl Into<String>,
        agent: AgentId,
        workspace: WorkspaceId,
        app_id: impl Into<String>,
    ) -> Self {
        let name = name.into();
        Self {
            secret_ref: format!(
                "keychain:{}",
                rsia_core::config::channel_account("feishu", &name)
            ),
            name,
            agent,
            workspace,
            app_id: app_id.into(),
            domain: None,
            enabled: None,
            heartbeat: None,
        }
    }

    pub fn domain(mut self, domain: &'static str) -> Self {
        self.domain = Some(domain);
        self
    }

    pub fn enabled(mut self, enabled: bool) -> Self {
        self.enabled = Some(enabled);
        self
    }

    pub fn heartbeat(mut self, heartbeat: bool) -> Self {
        self.heartbeat = Some(heartbeat);
        self
    }
}

/// Render one `[channels]` document.
#[must_use]
pub fn document(master: bool, bots: &[BotDoc]) -> String {
    let mut text = format!("[channels.feishu]\nenabled = {master}\n");
    for bot in bots {
        text.push_str(&format!(
            "\n[channels.feishu.{}]\nagent_id = \"{}\"\nworkspace_id = \"{}\"\n\
             app_id = \"{}\"\napp_secret_ref = \"{}\"\n",
            bot.name, bot.agent, bot.workspace, bot.app_id, bot.secret_ref
        ));
        if let Some(domain) = bot.domain {
            text.push_str(&format!("domain = \"{domain}\"\n"));
        }
        if let Some(enabled) = bot.enabled {
            text.push_str(&format!("enabled = {enabled}\n"));
        }
        if let Some(heartbeat) = bot.heartbeat {
            text.push_str(&format!("heartbeat = {heartbeat}\n"));
        }
    }
    text
}

/// Keeps the fake concurrency count correct when a test cancels a held send.
struct FakeSendFlight<'a>(&'a AtomicU32);
impl Drop for FakeSendFlight<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The adapter one fake factory built for one bot.
///
/// A normal fake records its ingress, reports healthy, and blocks in `start`
/// until `stop` is called. A failing fake reports `Degraded(reason)` and
/// returns its scripted error from `start` immediately.
pub struct FakeAdapter {
    /// The error `start` returns, with the health reason it reports.
    start_failure: Option<(ChannelError, String)>,
    started: AtomicU32,
    stopped: AtomicU32,
    stop_requested: AtomicBool,
    stop: tokio::sync::Notify,
    /// When set, `stop` blocks until `release_stop`.
    stop_hold: AtomicBool,
    stop_release: tokio::sync::Notify,
    health: Mutex<ListenerHealth>,
    ingress: Mutex<Option<Arc<dyn InboundIngress>>>,
    /// The text of every part this adapter was asked to send.
    sends: Mutex<Vec<String>>,
    events: Mutex<Vec<&'static str>>,
    send_hold: AtomicBool,
    send_hold_index: AtomicU32,
    send_calls: AtomicU32,
    formats: Mutex<Vec<rsia_channel::PartFormat>>,
    send_release: tokio::sync::Notify,
    send_hold_text: Mutex<Option<String>>,
    add_hold: AtomicBool,
    add_release: tokio::sync::Notify,
    parts: AtomicU32,
    render_cards: AtomicBool,
    fail_render: AtomicBool,
    /// When each `send` call began, in call order.
    send_instants: Mutex<Vec<Instant>>,
    /// A queued outcome for each `send`; an empty queue means success.
    send_script: Mutex<VecDeque<SendFailure>>,
    /// How long one `send` call takes, so a backlog can be modelled.
    send_delay: Mutex<Option<Duration>>,
    /// The number of `send` calls currently running.
    in_flight: AtomicU32,
    /// The largest number of `send` calls that ever overlapped.
    max_in_flight: AtomicU32,
    /// The reaction ids `add_reaction` returns; `None` means no id.
    reaction_script: Mutex<VecDeque<Option<String>>>,
    /// The outcomes `remove_reaction` returns; an empty queue means success.
    remove_script: Mutex<VecDeque<Result<(), ChannelError>>>,
    /// Every `add_reaction` the adapter observed.
    reaction_adds: Mutex<Vec<RecordedReaction>>,
    /// Every `remove_reaction` the adapter observed.
    reaction_removes: Mutex<Vec<RecordedReaction>>,
    /// When set, `remove_reaction` blocks until `release_remove`.
    remove_hold: AtomicBool,
    remove_release: tokio::sync::Notify,
    /// Whether the adapter reports message-edit support.
    edit_enabled: AtomicBool,
    edit_failure: AtomicBool,
    /// Whether the adapter reports acknowledgement-reaction support.
    ack_reaction: AtomicBool,
    /// Every activity call the adapter observed, in order.
    activity: Mutex<Vec<&'static str>>,
    /// The platform id a preview send reports.
    preview_id: Mutex<Option<String>>,
    /// Every in-place edit the adapter observed.
    edits: Mutex<Vec<(String, String)>>,
}

/// One reaction call the fake adapter observed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedReaction {
    /// The platform message id the call addressed.
    pub platform_message_id: String,
    /// The emoji the add asked for, or the id the remove addressed.
    pub value: String,
    /// The reaction id the platform returned, for an add.
    pub reaction_id: Option<String>,
}

impl FakeAdapter {
    fn new(fail: bool) -> Self {
        Self {
            start_failure: fail.then(|| (ChannelError::Auth, "auth".to_string())),
            started: AtomicU32::new(0),
            stopped: AtomicU32::new(0),
            stop_requested: AtomicBool::new(false),
            stop: tokio::sync::Notify::new(),
            stop_hold: AtomicBool::new(false),
            stop_release: tokio::sync::Notify::new(),
            health: Mutex::new(ListenerHealth::Unknown),
            ingress: Mutex::new(None),
            sends: Mutex::new(Vec::new()),
            events: Mutex::new(Vec::new()),
            send_hold: AtomicBool::new(false),
            send_hold_index: AtomicU32::new(0),
            send_calls: AtomicU32::new(0),
            formats: Mutex::new(Vec::new()),
            send_release: tokio::sync::Notify::new(),
            send_hold_text: Mutex::new(None),
            add_hold: AtomicBool::new(false),
            add_release: tokio::sync::Notify::new(),
            parts: AtomicU32::new(0),
            render_cards: AtomicBool::new(false),
            fail_render: AtomicBool::new(false),
            send_instants: Mutex::new(Vec::new()),
            send_script: Mutex::new(VecDeque::new()),
            send_delay: Mutex::new(None),
            in_flight: AtomicU32::new(0),
            max_in_flight: AtomicU32::new(0),
            reaction_script: Mutex::new(VecDeque::new()),
            remove_script: Mutex::new(VecDeque::new()),
            reaction_adds: Mutex::new(Vec::new()),
            reaction_removes: Mutex::new(Vec::new()),
            remove_hold: AtomicBool::new(false),
            remove_release: tokio::sync::Notify::new(),
            edit_enabled: AtomicBool::new(false),
            edit_failure: AtomicBool::new(false),
            ack_reaction: AtomicBool::new(true),
            activity: Mutex::new(Vec::new()),
            preview_id: Mutex::new(None),
            edits: Mutex::new(Vec::new()),
        }
    }

    /// Report message-edit support and answer a preview send with `id`.
    pub fn enable_edit(&self, id: &str) {
        self.edit_enabled.store(true, Ordering::SeqCst);
        *self
            .preview_id
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(id.to_string());
    }

    pub fn fail_next_edit(&self) {
        self.edit_failure.store(true, Ordering::SeqCst);
    }

    /// Report no acknowledgement reaction, so receipts use the typing path.
    pub fn without_ack_reaction(&self) {
        self.ack_reaction.store(false, Ordering::SeqCst);
    }

    pub fn release_send_text(&self) {
        self.send_hold_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        self.send_release.notify_waiters();
    }

    pub fn hold_send_index(&self, index: u32) {
        self.send_hold_index.store(index, Ordering::SeqCst);
    }
    pub fn formats(&self) -> Vec<rsia_channel::PartFormat> {
        self.formats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every activity call, in order: `"start"` or `"stop"`.
    #[must_use]
    pub fn activity(&self) -> Vec<&'static str> {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every `(platform_message_id, card text)` edit, in call order.
    #[must_use]
    pub fn edits(&self) -> Vec<(String, String)> {
        self.edits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// A fake whose `start` fails with `error` and reports `reason` degraded.
    fn failing(error: ChannelError, reason: String) -> Self {
        let mut adapter = Self::new(false);
        adapter.start_failure = Some((error, reason));
        adapter
    }

    /// How many times `start` was called.
    #[must_use]
    pub fn starts(&self) -> u32 {
        self.started.load(Ordering::SeqCst)
    }

    /// How many times `stop` was called.
    #[must_use]
    pub fn stops(&self) -> u32 {
        self.stopped.load(Ordering::SeqCst)
    }

    /// The ingress the supervisor handed to `start`.
    #[must_use]
    pub fn ingress(&self) -> Option<Arc<dyn InboundIngress>> {
        self.ingress
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Make every `stop` block until [`Self::release_stop`] is called.
    pub fn hold_stop(&self) {
        self.stop_hold.store(true, Ordering::SeqCst);
    }

    /// Release a held `stop`.
    pub fn release_stop(&self) {
        self.stop_hold.store(false, Ordering::SeqCst);
        self.stop_release.notify_one();
    }

    /// Make every `remove_reaction` block until [`Self::release_remove`].
    pub fn hold_remove(&self) {
        self.remove_hold.store(true, Ordering::SeqCst);
    }

    /// Release a held `remove_reaction`.
    pub fn release_remove(&self) {
        self.remove_hold.store(false, Ordering::SeqCst);
        self.remove_release.notify_one();
    }

    /// Ordered send and receipt observations for delivery-timing acceptance.
    pub fn events(&self) -> Vec<&'static str> {
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    pub fn hold_send(&self) {
        self.send_hold.store(true, Ordering::SeqCst);
    }
    pub fn release_send(&self) {
        self.send_hold.store(false, Ordering::SeqCst);
        self.send_hold_index.store(0, Ordering::SeqCst);
        self.send_release.notify_waiters();
    }
    pub fn hold_send_text(&self, text: &str) {
        *self
            .send_hold_text
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(text.into());
    }
    pub fn hold_add(&self) {
        self.add_hold.store(true, Ordering::SeqCst);
    }
    pub fn release_add(&self) {
        self.add_hold.store(false, Ordering::SeqCst);
        self.add_release.notify_waiters();
    }
    pub fn use_parts(&self, parts: usize) {
        self.parts
            .store(u32::try_from(parts).expect("part count"), Ordering::SeqCst);
    }
    pub fn enable_cards(&self) {
        self.render_cards.store(true, Ordering::SeqCst);
    }
    pub fn fail_render(&self) {
        self.fail_render.store(true, Ordering::SeqCst);
    }

    /// The text of every part this adapter was asked to send.
    #[must_use]
    pub fn sends(&self) -> Vec<String> {
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// When each `send` call began, in call order.
    #[must_use]
    pub fn send_instants(&self) -> Vec<Instant> {
        self.send_instants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Queue one failure for the next `send` call.
    pub fn fail_next_send(&self, failure: SendFailure) {
        self.send_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(failure);
    }

    /// Make every `send` call take `delay`.
    pub fn set_send_delay(&self, delay: Duration) {
        *self
            .send_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Some(delay);
    }

    /// The largest number of `send` calls that ever overlapped.
    #[must_use]
    pub fn max_in_flight(&self) -> u32 {
        self.max_in_flight.load(Ordering::SeqCst)
    }

    /// Make the next `add_reaction` return this platform reaction id.
    pub fn script_reaction_id(&self, reaction_id: &str) {
        self.reaction_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Some(reaction_id.to_string()));
    }

    /// Every `add_reaction` the adapter observed.
    #[must_use]
    pub fn reaction_adds(&self) -> Vec<RecordedReaction> {
        self.reaction_adds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Every `remove_reaction` the adapter observed.
    #[must_use]
    pub fn reaction_removes(&self) -> Vec<RecordedReaction> {
        self.reaction_removes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Make the next `remove_reaction` fail.
    pub fn fail_next_remove(&self) {
        self.remove_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Err(ChannelError::Transport(
                "the platform refused the withdrawal".to_string(),
            )));
    }

    /// Make the next `remove_reaction` succeed, modelling a platform that
    /// answers "already gone" (the adapter maps that to success).
    pub fn succeed_next_remove(&self) {
        self.remove_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push_back(Ok(()));
    }

    fn set_health(&self, health: ListenerHealth) {
        *self.health.lock().unwrap_or_else(PoisonError::into_inner) = health;
    }
}

impl ChannelAdapter for FakeAdapter {
    fn id(&self) -> ChannelId {
        ChannelId::new(CHANNEL)
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: self.ack_reaction.load(Ordering::SeqCst),
            supports_message_edit: self.edit_enabled.load(Ordering::SeqCst),
        }
    }

    fn start(&self, ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        self.started.fetch_add(1, Ordering::SeqCst);
        *self.ingress.lock().unwrap_or_else(PoisonError::into_inner) = Some(ingress);
        if let Some((error, reason)) = &self.start_failure {
            self.set_health(ListenerHealth::Degraded(reason.clone()));
            let error = error.clone();
            return Box::pin(async move { Err(error) });
        }
        self.set_health(ListenerHealth::Healthy);
        Box::pin(async move {
            while !self.stop_requested.load(Ordering::SeqCst) {
                tokio::select! {
                    () = self.stop.notified() => {}
                    () = tokio::time::sleep(Duration::from_millis(20)) => {}
                }
            }
            Ok(())
        })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        self.stopped.fetch_add(1, Ordering::SeqCst);
        if !self.stop_requested.swap(true, Ordering::SeqCst) {
            self.stop.notify_waiters();
        }
        if self.stop_hold.load(Ordering::SeqCst) {
            return Box::pin(async move {
                self.stop_release.notified().await;
            });
        }
        Box::pin(async {})
    }

    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        if self.fail_render.load(Ordering::SeqCst) {
            return Err(ChannelError::Protocol("test render failure".into()));
        }
        let format = if self.render_cards.load(Ordering::SeqCst) {
            PartFormat::Card
        } else {
            PartFormat::Plain
        };
        let parts = self.parts.load(Ordering::SeqCst);
        if parts > 0 {
            return Ok((1..=parts)
                .map(|part_no| {
                    let text = if part_no == 1 {
                        format!("part 1: {}", draft.text)
                    } else {
                        format!("part {part_no}")
                    };
                    OutboundPart {
                        part_no,
                        text: text.clone(),
                        plain_text: text,
                        format,
                    }
                })
                .collect());
        }
        Ok(vec![OutboundPart {
            part_no: 1,
            text: draft.text.clone(),
            plain_text: draft.text.clone(),
            format,
        }])
    }

    fn send(
        &self,
        _key: &ConversationKey,
        part: &OutboundPart,
        _reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        self.send_instants
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Instant::now());
        self.formats
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(part.format);
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(part.text.clone());
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("send_started");
        let failure = self
            .send_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front();
        let delay = *self
            .send_delay
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let held_text = part.text.clone();
        let call = self.send_calls.fetch_add(1, Ordering::SeqCst) + 1;
        Box::pin(async move {
            let running = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(running, Ordering::SeqCst);
            let _flight = FakeSendFlight(&self.in_flight);
            loop {
                let released = self.send_release.notified();
                let current_text = self
                    .send_hold_text
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                if (!self.send_hold.load(Ordering::SeqCst)
                    && current_text.as_deref() != Some(held_text.as_str()))
                    || self.send_hold_index.load(Ordering::SeqCst) == call
                {
                    break;
                }
                released.await;
            }
            if let Some(delay) = delay {
                tokio::time::sleep(delay).await;
            }
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("send_completed");
            match failure {
                Some(failure) => Err(failure),
                None => Ok(SentPart {
                    platform_message_id: self
                        .preview_id
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .clone(),
                }),
            }
        })
    }

    fn update_message(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        self.edits
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push((platform_message_id.to_string(), part.text.clone()));
        Box::pin(async move { !self.edit_failure.swap(false, Ordering::SeqCst) })
    }

    fn activity_start(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("start");
        Box::pin(async {})
    }

    fn activity_stop(&self, _key: &ConversationKey) -> SeamFuture<'_, ()> {
        self.activity
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("stop");
        Box::pin(async {})
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let reaction_id = self
            .reaction_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .flatten();
        self.reaction_adds
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedReaction {
                platform_message_id: platform_message_id.to_string(),
                value: emoji.to_string(),
                reaction_id: reaction_id.clone(),
            });
        Box::pin(async move {
            let released = self.add_release.notified();
            if self.add_hold.load(Ordering::SeqCst) {
                released.await;
            }
            self.events
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push("add_returned");
            Ok(reaction_id)
        })
    }

    fn remove_reaction(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        self.reaction_removes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(RecordedReaction {
                platform_message_id: platform_message_id.to_string(),
                value: reaction_id.to_string(),
                reaction_id: None,
            });
        self.events
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push("remove_started");
        let outcome = self
            .remove_script
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop_front()
            .unwrap_or(Ok(()));
        if self.remove_hold.load(Ordering::SeqCst) {
            return Box::pin(async move {
                self.remove_release.notified().await;
                outcome
            });
        }
        Box::pin(async move { outcome })
    }

    fn health(&self) -> ListenerHealth {
        self.health
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn reconnect_attempts(&self) -> u32 {
        0
    }
}

/// The fake adapter factory. Every `create` records one new instance.
#[derive(Default)]
pub struct FakeFactory {
    instances: Mutex<BTreeMap<BotKey, Vec<Arc<FakeAdapter>>>>,
    failures: Mutex<BTreeSet<BotKey>>,
    /// Failures `create` returns for a bot, instead of building an adapter.
    create_failures: Mutex<BTreeMap<BotKey, ChannelError>>,
    /// Start failures the next adapter for a bot returns.
    start_failures: Mutex<BTreeMap<BotKey, (ChannelError, String)>>,
    /// Adapters built before the service starts, handed out by the next
    /// `create` call for their bot.
    preloaded: Mutex<BTreeMap<BotKey, VecDeque<Arc<FakeAdapter>>>>,
}

impl FakeFactory {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Make every adapter created for `bot` report an authentication failure.
    pub fn fail(&self, bot: &str) {
        self.failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key(bot));
    }

    /// Make every `create` call for `bot` fail with `error`.
    ///
    /// The status row reports the error's label as the degraded reason, so a
    /// test can observe a factory failure and why the bot did not start.
    pub fn fail_create_with(&self, bot: &str, error: ChannelError) {
        self.create_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key(bot), error);
    }

    /// Make every adapter created for `bot` fail its `start` with `error`.
    ///
    /// The status row reports the error's label as the degraded reason, so a
    /// test can observe both the failure and why the bot stopped listening.
    pub fn fail_start_with(&self, bot: &str, error: ChannelError) {
        let label = error_label(&error).to_string();
        self.start_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key(bot), (error, label));
    }

    /// Every adapter created for `bot`, oldest first.
    #[must_use]
    pub fn instances(&self, bot: &str) -> Vec<Arc<FakeAdapter>> {
        self.instances_of(&key(bot))
    }

    /// Every adapter created for `key`, oldest first.
    #[must_use]
    pub fn instances_of(&self, key: &BotKey) -> Vec<Arc<FakeAdapter>> {
        self.instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
            .unwrap_or_default()
    }

    /// The newest adapter created for `bot`.
    #[must_use]
    pub fn latest(&self, bot: &str) -> Option<Arc<FakeAdapter>> {
        self.instances(bot).pop()
    }

    /// Build one adapter for `key` now and hand it to the next `create`.
    ///
    /// The channel startup fixture needs the adapter handle before the service
    /// starts, so it can assert on the sends. Existing fixtures never preload,
    /// so their adapter history is unchanged.
    pub fn preload(&self, key: BotKey) -> Arc<FakeAdapter> {
        let adapter = Arc::new(FakeAdapter::new(false));
        self.preloaded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(key)
            .or_default()
            .push_back(Arc::clone(&adapter));
        adapter
    }
}

impl AdapterFactory for FakeFactory {
    fn create(&self, settings: &BotSettings) -> Result<Arc<dyn ChannelAdapter>, ChannelError> {
        if let Some(error) = self
            .create_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&settings.key)
            .cloned()
        {
            return Err(error);
        }
        let start_failure = self
            .start_failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&settings.key)
            .cloned();
        let fail = self
            .failures
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&settings.key);
        let preloaded = self
            .preloaded
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get_mut(&settings.key)
            .and_then(VecDeque::pop_front);
        let adapter = match start_failure {
            Some((error, reason)) => Arc::new(FakeAdapter::failing(error, reason)),
            None => preloaded.unwrap_or_else(|| Arc::new(FakeAdapter::new(fail))),
        };
        self.instances
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(settings.key.clone())
            .or_default()
            .push(Arc::clone(&adapter));
        Ok(adapter)
    }
}

/// The real channel service over a real data root with a fake factory.
pub struct LifecycleHarness {
    pub fixture: Fixture,
    pub config: Arc<ConfigService>,
    pub factory: Arc<FakeFactory>,
    pub service: Arc<ChannelService>,
    /// The agent and workspace the first bot points at.
    pub pa_agent: AgentId,
    pub pa_workspace: WorkspaceId,
    /// A second agent, so the two bots resolve different targets.
    pub work_agent: AgentId,
    pub work_workspace: WorkspaceId,
    /// A third workspace, for the target-only reload test.
    pub other_workspace: WorkspaceId,
    _work_root: TempDir,
    _other_root: TempDir,
}

impl Default for LifecycleHarness {
    fn default() -> Self {
        Self::new()
    }
}

impl LifecycleHarness {
    pub fn new() -> Self {
        let fixture = Fixture::new(Vec::new());
        let registry = Arc::clone(&fixture.registry);

        let work_agent = AgentId::parse("agent-work").unwrap();
        let config_path = fixture.paths.root.join("config.toml");
        let mut text = std::fs::read_to_string(&config_path).expect("the fixture config");
        text.push_str("\n[agents.agent-work]\nname = \"Work\"\nworkspace_mode = \"follow\"\n");
        std::fs::write(&config_path, text).expect("append the second agent");
        // The channel targets are validated against the registry before the
        // deployment is projected, so the row must exist before reconcile.
        rsia_testkit::seed_agent(
            registry.as_ref(),
            work_agent.clone(),
            rsia_testkit::agent_config(work_agent.clone(), "Work"),
        )
        .expect("the second agent");
        let work_root = workspace_root("rsia-channel-work-");
        let work_workspace = registry
            .register_workspace(RegisterWorkspace {
                path: work_root.path().to_path_buf(),
                name: None,
            })
            .expect("the second workspace")
            .id;
        registry
            .set_workspace_trust(&work_workspace, rsia_protocol::WorkspaceTrust::Trusted)
            .expect("trust");
        let other_root = workspace_root("rsia-channel-other-");
        let other_workspace = registry
            .register_workspace(RegisterWorkspace {
                path: other_root.path().to_path_buf(),
                name: None,
            })
            .expect("the third workspace")
            .id;
        registry
            .set_workspace_trust(&other_workspace, rsia_protocol::WorkspaceTrust::Trusted)
            .expect("trust");

        let config = Arc::new(build_config(&fixture));
        config.reconcile_startup().expect("the fixture config");

        let factory = Arc::new(FakeFactory::new());
        let index = Arc::clone(&fixture.index);
        let log = Arc::clone(&fixture.runtime.log);
        let service = ChannelService::new(ChannelServiceDeps {
            index,
            registry: Arc::clone(&registry) as Arc<dyn Registry>,
            start: Arc::new(TurnStartHandler::new(Arc::clone(&fixture.runtime))),
            runtime: Arc::clone(&fixture.runtime),
            clock: Arc::clone(&fixture.runtime.clock),
            log,
            config: Arc::clone(&config),
            factory: Arc::clone(&factory) as Arc<dyn AdapterFactory>,
            events: Arc::new(ChannelEventHub::new()),
        });

        Self {
            pa_agent: fixture.agent.clone(),
            pa_workspace: fixture.workspace.clone(),
            fixture,
            config,
            factory,
            service,
            work_agent,
            work_workspace,
            other_workspace,
            _work_root: work_root,
            _other_root: other_root,
        }
    }

    /// Apply one deployment document without reloading.
    ///
    /// The document names only `[channels]`, so the fixture's Agent tables are
    /// prepended: the projection replaces the whole row set, and the channel
    /// targets are validated before it runs.
    pub fn set_config(&self, text: String) {
        let agents = format!(
            "[agents.{}]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n\n\
             [agents.{}]\nname = \"Work\"\nworkspace_mode = \"follow\"\n\n",
            self.pa_agent, self.work_agent
        );
        self.config
            .apply(ConfigApplyRequest {
                generation: None,
                dry_run: false,
                content: Some(format!("{agents}{text}")),
                expected_version: None,
            })
            .map(|_| ())
            .expect("the channel configuration applies");
    }

    /// Apply one deployment document and make the service reload it.
    pub async fn apply(&self, text: String) {
        self.set_config(text);
        self.reload().await;
    }

    /// Reload the current published snapshot without waiting for the watch.
    pub async fn reload(&self) {
        let snapshot = self.config.snapshot().0;
        self.service.reload(&snapshot).await;
    }

    /// Start the service once.
    pub async fn start(&self) {
        self.service.start().await;
    }

    /// Every status row, sorted as the service returns them.
    #[must_use]
    pub fn status(&self) -> Vec<rsia_protocol::BotStatus> {
        self.service.status()
    }

    /// The status row for one bot.
    #[must_use]
    pub fn bot(&self, bot: &str) -> Option<rsia_protocol::BotStatus> {
        self.status()
            .into_iter()
            .find(|row| row.bot_id == BotId::new(bot))
    }

    /// Poll until `bot` reaches `phase`, failing after two seconds.
    pub async fn wait_phase(&self, bot: &str, phase: ChannelPhase) {
        self.wait_until(&format!("{bot} reaches {phase:?}"), || {
            self.bot(bot).is_some_and(|row| row.phase == phase)
        })
        .await;
    }

    /// Poll until `check` holds.
    pub async fn wait_until<F>(&self, what: &str, mut check: F)
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + POLL_DEADLINE;
        while Instant::now() < deadline {
            if check() {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        panic!("{what} did not happen within {POLL_DEADLINE:?}");
    }

    /// Insert one `Normal` binding and return its id.
    pub fn bind(&self, bot: &str, peer: &str) -> BindingId {
        let binding = ChannelBindingRow {
            binding_id: BindingId::new(),
            channel_id: ChannelId::new(CHANNEL),
            bot_id: BotId::new(bot),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(START),
            updated_at: Timestamp::from_millis(START),
        };
        self.fixture
            .index
            .channel_insert_binding(&binding)
            .expect("insert a binding");
        binding.binding_id
    }

    /// Insert one pending pairing code for a peer.
    pub fn pair(&self, bot: &str, peer: &str, hash: &str) {
        let now = self.fixture.runtime.clock.now();
        self.fixture
            .index
            .channel_insert_pairing(&ChannelPairingRow {
                pending_id: PairingId::new(),
                channel_id: ChannelId::new(CHANNEL),
                bot_id: BotId::new(bot),
                target_kind: TargetKind::Direct,
                target_id: PeerId::new(peer),
                code_hash: Some(hash.to_string()),
                requester_id: PeerId::new(peer),
                requester_label: None,
                label: None,
                created_at: now,
                expires_at: now.checked_add_millis(600_000).expect("a pairing expiry"),
            })
            .expect("insert a pairing");
    }

    /// Insert one conversation row.
    pub fn conversation(&self, bot: &str, peer: &str, binding: BindingId) -> SessionId {
        let session = SessionId::new();
        self.fixture
            .index
            .channel_upsert_conversation(&ChannelConversationRow {
                channel_id: ChannelId::new(CHANNEL),
                bot_id: BotId::new(bot),
                target_kind: TargetKind::Direct,
                target_id: PeerId::new(peer),
                thread_id: None,
                binding_id: binding,
                session_id: session,
                last_turn_id: None,
                updated_at: Timestamp::from_millis(START),
            })
            .expect("insert a conversation");
        session
    }

    /// The one binding of a peer, if it is still stored.
    #[must_use]
    pub fn binding(&self, bot: &str, peer: &str) -> Option<ChannelBindingRow> {
        self.fixture
            .index
            .channel_binding(
                &ChannelId::new(CHANNEL),
                &BotId::new(bot),
                TargetKind::Direct,
                &PeerId::new(peer),
            )
            .expect("read the binding")
    }

    /// Every pending pairing row for one bot.
    #[must_use]
    pub fn pairings(&self, bot: &str) -> Vec<ChannelPairingRow> {
        self.fixture
            .index
            .channel_pairings(Some(&ChannelId::new(CHANNEL)), Some(&BotId::new(bot)))
            .expect("read the pairings")
    }

    /// One stored bot state row.
    #[must_use]
    pub fn state(&self, bot: &str) -> Option<rsia_storage::channel::ChannelStateRow> {
        self.fixture
            .index
            .channel_state(&ChannelId::new(CHANNEL), &BotId::new(bot))
            .expect("read the state")
    }

    /// Every conversation row for one bot.
    #[must_use]
    pub fn conversations(&self, bot: &str) -> Vec<ChannelConversationRow> {
        self.fixture
            .index
            .channel_conversations_for_bot(&ChannelId::new(CHANNEL), &BotId::new(bot))
            .expect("read the conversations")
    }

    /// The current daemon log text.
    #[must_use]
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(self.fixture.paths.logs.join("daemon.log")).unwrap_or_default()
    }

    /// Wait until the log contains `needle`.
    pub async fn wait_for_log(&self, needle: &str) -> String {
        let deadline = Instant::now() + POLL_DEADLINE;
        loop {
            let text = self.log_text();
            if text.contains(needle) || Instant::now() >= deadline {
                return text;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    }

    /// The index, for direct row assertions.
    #[must_use]
    pub fn index(&self) -> &Arc<SqliteIndex> {
        &self.fixture.index
    }
}

/// The same `ConfigService` construction the channel config-apply tests use.
pub fn build_config(fixture: &Fixture) -> ConfigService {
    build_config_with_store(
        fixture,
        Arc::clone(&fixture.index) as Arc<dyn PublicationStore>,
    )
}

/// The same construction over an explicit publication store.
///
/// The startup fixture keeps its `[channels]` publication out of the shared
/// index, so the runtime's own generation is unchanged by a fixture-only
/// configuration document.
pub fn build_config_with_store(
    fixture: &Fixture,
    store: Arc<dyn PublicationStore>,
) -> ConfigService {
    let builder = Arc::new(ProviderBuilder {
        transport: Arc::new(ReqwestTransport::new().expect("HTTP client")),
        diagnostics: Arc::new(NoDiagnostics),
        limits_observer: None,
    });
    ConfigService::open(ConfigServiceDeps {
        paths: fixture.paths.clone(),
        store,
        registry: Some(Arc::clone(&fixture.registry) as Arc<dyn Registry>),
        builder: builder as Arc<dyn rsia_daemon::ProviderFactory>,
        clock: Arc::new(SystemClock),
        log: Arc::clone(&fixture.runtime.log) as Arc<DaemonLog>,
        env: Arc::new(BTreeMap::<String, String>::new()),
        writer: Arc::new(rsia_storage::paths::PlatformFs) as Arc<dyn PublicationWriter>,
    })
}

fn workspace_root(prefix: &str) -> TempDir {
    tempfile::Builder::new()
        .prefix(prefix)
        .tempdir_in("/tmp")
        .expect("a workspace root")
}

fn key(bot: &str) -> BotKey {
    BotKey {
        channel_id: ChannelId::new(CHANNEL),
        bot_id: BotId::new(bot),
    }
}

/// The health label a scripted start failure reports.
fn error_label(error: &ChannelError) -> &'static str {
    error.label()
}
