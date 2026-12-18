//! The channel service lifecycle (spec 110 §3.4, §3.6, §4.1, §4.2).
//!
//! One service owns every configured bot: it resolves the published
//! configuration, reconciles the application identity, supervises one adapter
//! task per enabled bot, and runs the `TurnEnd` fan-out the outbox, receipts,
//! and peer queues depend on. A failure in one bot never stops another.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rsia_channel::{
    ChannelAdapter, ChannelError, InboundEvent, InboundIngress, IngestOutcome, ListenerHealth,
};
use rsia_core::StorageError;
use rsia_core::config::channel::ResolvedBot;
use rsia_core::config::publication::PublicationSnapshot;
use rsia_core::turn::Clock;
use rsia_protocol::{
    BindingId, BotId, BotStatus, ChannelHealth, ChannelId, ChannelPhase, ConversationKey,
    DomainError, PeerId, SessionEvent, TargetKind,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelPairingRow, ChannelStateRow};
use rsia_storage::registry::Registry;
use tokio::sync::{broadcast, watch};
use tokio::task::JoinHandle;

use crate::channel::approval::ChannelApprovalService;
use crate::channel::draft::DraftRegistry;
use crate::channel::events::ChannelEventHub;
use crate::channel::factory::AdapterFactory;
use crate::channel::ingress::{IngressDeps, IngressService};
use crate::channel::members::MemberService;
use crate::channel::outbox::OutboxService;
use crate::channel::pairing::{ApproveRequest, PairingService};
use crate::channel::queues::SessionQueues;
use crate::channel::reactions::ReactionService;
use crate::channel::registry::{AdapterRegistry, BotSlotSnapshot};
use crate::channel::settings::{AdapterLookup, BotKey, BotSettings, channel_log};
use crate::channel::shared_dir::PublishedRoots;
use crate::log::DaemonLog;
use crate::publication::ConfigService;
use crate::sync::lock;
use crate::turn::{ApprovalDeniedSink, TurnRuntime, TurnStartHandler};

/// How long shutdown waits for one supervisor task.
const SUPERVISOR_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(5);

/// The fixed body a channel peer receives when no approver is routed.
pub(crate) const APPROVAL_DENIED_BODY: &str = "This action needs your approval on the computer";

/// The inbound row cap one channel keeps after the retention window.
const INBOUND_ROW_CAP: u32 = 10_000;

/// The outbox/reaction idle tick.
const IDLE_TICK: Duration = Duration::from_secs(60);

/// The outbox worker safety tick.
///
/// A row parked for a later `next_attempt_at` is sent on the next tick even if
/// no enqueue or reschedule woke the worker since.
const OUTBOX_TICK: Duration = Duration::from_secs(1);

/// The shortest worker sleep, so a due-now report cannot spin the loop.
const MIN_WAIT: Duration = Duration::from_millis(1);

/// The send tasks one bot keeps.
const OUTBOX_WORKERS: usize = 2;

/// The services and seams one channel runtime needs.
pub struct ChannelServiceDeps {
    /// The read index every decision writes to.
    pub index: Arc<SqliteIndex>,
    /// The registry the ingress creates peer sessions in.
    pub registry: Arc<dyn Registry>,
    /// The turn starter the peer queues call.
    pub start: Arc<TurnStartHandler>,
    /// The turn runtime the ingress commands read.
    pub runtime: Arc<TurnRuntime>,
    /// The service's only time source.
    pub clock: Arc<dyn Clock>,
    /// The process log.
    pub log: Arc<DaemonLog>,
    /// The published configuration the bots resolve from.
    pub config: Arc<ConfigService>,
    /// The factory that builds one adapter per bot.
    pub factory: Arc<dyn AdapterFactory>,
    /// The hub the process writer announces committed events to.
    pub events: Arc<ChannelEventHub>,
}

/// The channel runtime: bot slots, adapter supervision, and the event fan-out.
pub struct ChannelService {
    index: Arc<SqliteIndex>,
    runtime: Arc<TurnRuntime>,
    log: Arc<DaemonLog>,
    config: Arc<ConfigService>,
    factory: Arc<dyn AdapterFactory>,
    adapters: Arc<AdapterRegistry>,
    outbox: Arc<OutboxService>,
    approval: Arc<ChannelApprovalService>,
    reactions: Arc<ReactionService>,
    /// The one streaming-draft registry the process's turns share.
    drafts: Arc<DraftRegistry>,
    pairing: Arc<PairingService>,
    members: Arc<MemberService>,
    ingress: Arc<IngressService>,
    events: Arc<ChannelEventHub>,
    shutdown: watch::Sender<bool>,
    started: AtomicBool,
    /// Serialises the direct reload tests call and the generation watch, so
    /// two snapshots cannot stop and launch the same bot concurrently.
    reload_lock: tokio::sync::Mutex<()>,
    background: Mutex<Vec<JoinHandle<()>>>,
    workers: Mutex<BTreeMap<BotKey, Vec<JoinHandle<()>>>>,
}

/// Why a cron channel delivery could not enqueue its text.
#[derive(Debug)]
pub enum CronChannelError {
    /// The requested or inferred bot is not a published bot of this channel.
    UnknownBot,
    /// Several bots have spoken to this target and the job named none.
    Ambiguous,
    /// `chat_id` is not a valid peer id for this channel.
    InvalidTarget,
    /// The outbox rejected the enqueue.
    Enqueue(ChannelError),
    /// The conversation lookup failed.
    Storage(StorageError),
}

impl CronChannelError {
    /// The `cron_runs.error` short code this failure records.
    #[must_use]
    pub fn code(&self) -> String {
        match self {
            Self::UnknownBot => "cron_channel_unknown_bot".to_owned(),
            Self::Ambiguous => "cron_channel_ambiguous".to_owned(),
            Self::InvalidTarget => "cron_channel_invalid_target".to_owned(),
            Self::Enqueue(error) => format!("cron_channel_{}", error.label()),
            Self::Storage(_) => "cron_channel_storage".to_owned(),
        }
    }
}

impl ChannelService {
    /// Resolve one bot and enqueue `text` as a direct plain-text cron message.
    ///
    /// # Errors
    ///
    /// Returns [`CronChannelError`] for an invalid target, an unpublished or
    /// ambiguous bot, a storage failure, or an outbox rejection.
    pub fn enqueue_plain_text(
        &self,
        channel: &ChannelId,
        bot_id: Option<&BotId>,
        chat_id: &str,
        text: String,
    ) -> Result<(), CronChannelError> {
        let peer = PeerId::parse(chat_id).map_err(|_| CronChannelError::InvalidTarget)?;
        let configured: Vec<BotId> = self
            .adapters
            .snapshot()
            .into_iter()
            .filter(|slot| slot.configured && slot.key.channel_id == *channel)
            .map(|slot| slot.key.bot_id)
            .collect();
        let bot_id = match bot_id {
            Some(named) if configured.contains(named) => named.clone(),
            Some(_) => return Err(CronChannelError::UnknownBot),
            None => {
                let rows = self
                    .index
                    .channel_conversations_for_target(channel, &peer)
                    .map_err(CronChannelError::Storage)?;
                let candidates: BTreeSet<BotId> = rows
                    .into_iter()
                    .map(|row| row.bot_id)
                    .filter(|candidate| configured.contains(candidate))
                    .collect();
                let mut candidates = candidates.into_iter();
                match (candidates.next(), candidates.next()) {
                    (None, _) => return Err(CronChannelError::UnknownBot),
                    (Some(bot_id), None) => bot_id,
                    (Some(_), Some(_)) => return Err(CronChannelError::Ambiguous),
                }
            }
        };
        let key = ConversationKey {
            channel_id: channel.clone(),
            bot_id: bot_id.clone(),
            target_kind: TargetKind::Direct,
            target_id: peer,
            thread_id: None,
        };
        self.log.debug(&format!(
            "cron.channel_enqueue channel={channel} bot={bot_id}"
        ));
        self.outbox
            .enqueue_text(&key, text, None)
            .map_err(CronChannelError::Enqueue)
    }
}

/// Tells the peer of a channel session that a tool call needed a computer
/// approval (spec 110 rule 20, AC-24).
///
/// The sink runs at the denial site in the tool loop, before the turn ends, so
/// the peer learns the call was rejected even though the turn itself continues
/// and ends with another reason.
struct NoApproverPromptSink {
    index: Arc<SqliteIndex>,
    outbox: Arc<OutboxService>,
    log: Arc<DaemonLog>,
    shutdown: watch::Sender<bool>,
}

impl ApprovalDeniedSink for NoApproverPromptSink {
    fn denied(&self, session: rsia_protocol::SessionId) {
        // A turn can finish after shutdown has begun; the reply is no longer
        // deliverable and the outbox row would only be recovered and dropped.
        if *self.shutdown.borrow() {
            return;
        }
        let key = match crate::channel::scope::conversation_key(&self.index, session) {
            Ok(Some(key)) => key,
            Ok(None) => return,
            Err(error) => {
                self.log.error(&format!(
                    "channel.approval_denied_lookup_failed session={session} error={error}"
                ));
                return;
            }
        };
        if let Err(error) = self
            .outbox
            .enqueue_text(&key, APPROVAL_DENIED_BODY.to_string(), None)
        {
            self.log.error(&format!(
                "channel.approval_denied_enqueue_failed channel={} bot={} error={error}",
                key.channel_id, key.bot_id
            ));
            return;
        }
        self.log.info(&channel_log(
            "channel.approval_denied",
            &BotKey {
                channel_id: key.channel_id.clone(),
                bot_id: key.bot_id.clone(),
            },
            "code=no_approver_channel",
        ));
    }
}

impl ChannelService {
    /// Build the runtime over the process services.
    #[must_use]
    pub fn new(deps: ChannelServiceDeps) -> Arc<Self> {
        let adapters = Arc::new(AdapterRegistry::new());
        let lookup = Arc::clone(&adapters) as Arc<dyn AdapterLookup>;
        let (shutdown, _) = watch::channel(false);
        // One registry over the same lookup the adapters use, so the queue
        // drain and the outbox name the same live drafts.
        let drafts = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup),
            Arc::clone(&deps.log),
        ));
        let reactions = Arc::new(ReactionService::new(
            Arc::clone(&deps.index),
            Arc::clone(&deps.clock),
            Arc::clone(&deps.log),
            Arc::clone(&lookup),
        ));
        let outbox = Arc::new(
            OutboxService::new(
                Arc::clone(&deps.index),
                Arc::clone(&deps.clock),
                Arc::clone(&deps.log),
                Arc::clone(&lookup),
                Arc::clone(&drafts),
            )
            .with_reactions(Arc::clone(&reactions)),
        );
        let roots = Arc::new(PublishedRoots::new(
            Arc::clone(&lookup),
            Arc::clone(&deps.registry),
        ));
        let approval = ChannelApprovalService::new(
            Arc::clone(&deps.index),
            Arc::clone(&outbox),
            Arc::clone(&deps.log),
            Arc::clone(&lookup),
        );
        // A second install can only mean another channel service owns the
        // runtime; the first sink stays and this one is dropped.
        let _ = deps
            .runtime
            .approval_denied
            .set(Arc::new(NoApproverPromptSink {
                index: Arc::clone(&deps.index),
                outbox: Arc::clone(&outbox),
                log: Arc::clone(&deps.log),
                shutdown: shutdown.clone(),
            }));
        let pairing = Arc::new(PairingService::new(
            Arc::clone(&deps.index),
            Arc::clone(&deps.clock),
            Arc::clone(&deps.log),
            Arc::clone(&lookup),
            Arc::clone(&outbox),
            roots,
        ));
        let members = Arc::new(MemberService::new(
            Arc::clone(&deps.index),
            Arc::clone(&deps.clock),
            Arc::clone(&deps.log),
        ));
        let ingress = IngressService::new(IngressDeps {
            index: Arc::clone(&deps.index),
            registry: Arc::clone(&deps.registry),
            start: Arc::clone(&deps.start),
            runtime: Arc::clone(&deps.runtime),
            clock: Arc::clone(&deps.clock),
            log: Arc::clone(&deps.log),
            adapters: lookup,
            pairing: Arc::clone(&pairing),
            members: Arc::clone(&members),
            outbox: Arc::clone(&outbox),
            reactions: Arc::clone(&reactions),
            drafts: Arc::clone(&drafts),
            approval: Arc::clone(&approval),
        });
        let service = Arc::new(Self {
            index: deps.index,
            runtime: deps.runtime,
            log: deps.log,
            config: deps.config,
            factory: deps.factory,
            adapters,
            outbox,
            approval,
            reactions,
            drafts,
            pairing,
            members,
            ingress,
            events: deps.events,
            shutdown,
            started: AtomicBool::new(false),
            reload_lock: tokio::sync::Mutex::new(()),
            background: Mutex::new(Vec::new()),
            workers: Mutex::new(BTreeMap::new()),
        });
        service.seed_slots();
        service
    }

    /// The event hub the daemon announces committed events to.
    #[must_use]
    pub fn events(&self) -> &Arc<ChannelEventHub> {
        &self.events
    }

    /// The outbox the service's workers drain.
    #[must_use]
    pub fn outbox(&self) -> &Arc<OutboxService> {
        &self.outbox
    }

    /// The channel approval delivery seam Task 7's `/approve` commands use.
    #[must_use]
    pub fn approval(&self) -> &Arc<ChannelApprovalService> {
        &self.approval
    }

    /// The member table the CLI methods and the group ingress share.
    #[must_use]
    pub fn members(&self) -> &Arc<MemberService> {
        &self.members
    }

    /// Admit one inbound event through the service's ingress.
    ///
    /// Adapters receive the same ingress through [`ChannelAdapter::start`];
    /// this entry point lets a fixture drive admission without a transport.
    ///
    /// # Errors
    ///
    /// Returns the ingress's [`ChannelError`] when storage or a turn start
    /// fails, exactly as the adapter path does.
    pub async fn ingest(&self, event: InboundEvent) -> Result<IngestOutcome, ChannelError> {
        self.ingress.ingest(event).await
    }

    /// The peer queues the ingress feeds.
    #[must_use]
    pub fn queues(&self) -> &Arc<SessionQueues> {
        self.ingress.queues()
    }

    /// Start recovery, every enabled bot, and the background loops.
    ///
    /// Calling this twice is a no-op; shutdown is the only thing that makes a
    /// second start useful, and a stopped daemon exits instead.
    pub async fn start(self: &Arc<Self>) {
        if self.started.swap(true, Ordering::SeqCst) {
            return;
        }
        if let Err(error) = self.outbox.recover() {
            self.log
                .warn(&format!("channel.outbox_recover_failed error={error}"));
        }

        {
            let _guard = self.reload_lock.lock().await;
            let snapshot = self.config.snapshot().0;
            self.apply_snapshot(&snapshot).await;
        }
        self.spawn_event_loop();
        self.spawn_reload_loop(Arc::clone(self));
        self.spawn_idle_tick();
    }

    /// Apply one published snapshot.
    ///
    /// Tests call this directly instead of waiting for the generation watch;
    /// the reload loop calls the same method, so the two paths cannot diverge.
    pub async fn reload(&self, snapshot: &PublicationSnapshot) {
        let _guard = self.reload_lock.lock().await;
        self.apply_snapshot(snapshot).await;
    }

    /// The `channel.status` rows, sorted by channel and bot.
    #[must_use]
    pub fn status(&self) -> Vec<BotStatus> {
        let states = self.index.channel_list_states().unwrap_or_else(|error| {
            self.log
                .error(&format!("channel.state_list_failed error={error}"));
            Vec::new()
        });
        let by_key: BTreeMap<BotKey, ChannelStateRow> = states
            .into_iter()
            .map(|state| {
                (
                    BotKey {
                        channel_id: state.channel_id.clone(),
                        bot_id: state.bot_id.clone(),
                    },
                    state,
                )
            })
            .collect();

        let mut rows = Vec::new();
        let mut seen = BTreeSet::new();
        for slot in self
            .adapters
            .snapshot()
            .into_iter()
            .filter(|slot| slot.configured)
        {
            seen.insert(slot.key.clone());
            let state = by_key.get(&slot.key);
            rows.push(self.slot_status(&slot, state));
        }
        for (key, state) in by_key {
            if seen.contains(&key) {
                continue;
            }
            rows.push(self.state_status(&key, &state));
        }
        rows.sort_by(|left, right| {
            left.channel_id
                .cmp(&right.channel_id)
                .then_with(|| left.bot_id.cmp(&right.bot_id))
        });
        rows
    }

    /// The bindings `channel.bindings` pages over.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the page cannot be read.
    pub fn bindings(
        &self,
        channel: Option<&ChannelId>,
        bot: Option<&BotId>,
        after: Option<BindingId>,
        limit: u32,
    ) -> Result<Vec<ChannelBindingRow>, StorageError> {
        self.index.channel_list_bindings(channel, bot, after, limit)
    }

    /// The pending pairing codes `channel.pair.pending` reports.
    ///
    /// # Errors
    ///
    /// Returns the storage error when the rows cannot be read.
    pub fn pending_pairings(
        &self,
        channel: Option<&ChannelId>,
        bot: Option<&BotId>,
    ) -> Result<Vec<ChannelPairingRow>, StorageError> {
        self.pairing.pending(channel, bot)
    }

    /// Approve one pending join on the trusted surface.
    ///
    /// # Errors
    ///
    /// Returns the domain error the pairing service reports.
    pub fn approve_pairing(
        &self,
        request: &ApproveRequest,
    ) -> Result<ChannelBindingRow, DomainError> {
        self.pairing.approve(request)
    }

    /// Delete one pending join by its id.
    ///
    /// A valid id that names no row is `NotFound_`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound_` for an unknown id and the pairing service's error
    /// otherwise.
    pub fn deny_pending(&self, pending_id: rsia_protocol::PairingId) -> Result<(), DomainError> {
        self.pairing.deny_pending(pending_id)
    }

    /// Delete one pending code; absent codes succeed.
    ///
    /// # Errors
    ///
    /// Returns the domain error the pairing service reports.
    pub fn deny_pairing(&self, code: &str, bot_id: Option<&BotId>) -> Result<(), DomainError> {
        self.pairing.deny(code, bot_id)
    }

    /// Change one binding's memory-injection setting.
    ///
    /// The frozen session scopes are untouched; only the intent a later
    /// `/new` reads changes.
    ///
    /// # Errors
    ///
    /// Returns `NotFound_` for an unknown binding.
    pub fn set_binding_memory(
        &self,
        binding_id: BindingId,
        injection: rsia_protocol::MemoryInjection,
    ) -> Result<ChannelBindingRow, DomainError> {
        self.pairing.set_memory(binding_id, injection)
    }

    /// Change one binding's tool posture and shared directory.
    ///
    /// The frozen session scopes are untouched; only the intent a later
    /// `/new` reads changes.
    ///
    /// # Errors
    ///
    /// Returns `NotFound_` for an unknown binding and `Validation_` for an
    /// invalid profile or shared directory.
    pub fn set_binding_tools(
        &self,
        binding_id: BindingId,
        profile: rsia_protocol::GroupToolProfile,
        shared_dir: Option<&str>,
    ) -> Result<ChannelBindingRow, DomainError> {
        self.pairing.set_tools(binding_id, profile, shared_dir)
    }

    /// Mark one binding `Deleted`.
    ///
    /// # Errors
    ///
    /// Returns `NotFound_` when the binding does not exist.
    pub fn unbind(&self, binding_id: BindingId) -> Result<(), DomainError> {
        self.pairing.unbind(binding_id)
    }

    /// Stop every adapter and every background task, bounded by
    /// [`SUPERVISOR_SHUTDOWN_TIMEOUT`] per bot.
    pub async fn shutdown(&self) {
        let _ = self.shutdown.send(true);
        // Draft drivers hold adapters and can still PATCH; stop them before the
        // adapters do.
        self.drafts.clear();
        self.outbox.waker().notify_waiters();

        for slot in self.adapters.snapshot() {
            self.stop_adapter(&slot.key).await;
        }

        for (_, workers) in std::mem::take(&mut *lock(&self.workers)) {
            for worker in workers {
                worker.abort();
            }
        }
        for task in std::mem::take(&mut *lock(&self.background)) {
            task.abort();
        }
    }

    /// Resolve the initial published configuration into slots, without
    /// starting anything.
    fn seed_slots(&self) {
        let snapshot = self.config.snapshot().0;
        let bots = match self.resolve(&snapshot) {
            Some(bots) => bots,
            None => return,
        };
        for bot in bots {
            self.adapters
                .upsert(Arc::new(BotSettings::from_resolved(&bot)), true);
        }
    }

    /// The bots one snapshot configures, logging a document the runtime cannot
    /// resolve.
    fn resolve(&self, snapshot: &PublicationSnapshot) -> Option<Vec<ResolvedBot>> {
        let Some(channels) = snapshot.deployment.channels.as_ref() else {
            return Some(Vec::new());
        };
        match channels.resolve() {
            Ok(bots) => Some(bots),
            Err(error) => {
                self.log
                    .error(&format!("channel.config_invalid error={error}"));
                None
            }
        }
    }

    /// Reconcile slots, identities, adapters, and workers against one snapshot.
    async fn apply_snapshot(&self, snapshot: &PublicationSnapshot) {
        let Some(bots) = self.resolve(snapshot) else {
            return;
        };
        let incoming: BTreeMap<BotKey, BotSettings> = bots
            .iter()
            .map(|bot| {
                let settings = BotSettings::from_resolved(bot);
                (settings.key.clone(), settings)
            })
            .collect();
        let previous: BTreeMap<BotKey, BotSlotSnapshot> = self
            .adapters
            .snapshot()
            .into_iter()
            .map(|slot| (slot.key.clone(), slot))
            .collect();

        // A bot absent from the new document stops but keeps every row.
        for slot in previous.values() {
            if slot.configured && !incoming.contains_key(&slot.key) {
                self.adapters.mark_removed(&slot.key);
                self.stop_adapter(&slot.key).await;
                self.abort_workers(&slot.key);
            }
        }

        for (key, settings) in incoming {
            let settings = Arc::new(settings);
            let prior = previous.get(&key).filter(|slot| slot.configured).cloned();
            self.adapters.upsert(Arc::clone(&settings), true);

            // Identity reconciliation must run before any adapter starts. It is
            // idempotent: an unchanged identity only refreshes the target, and
            // an absent one is written without clearing anything.
            self.reconcile_identity(&key);

            if !settings.enabled {
                self.stop_adapter(&key).await;
                self.abort_workers(&key);
                continue;
            }

            match prior {
                None => self.launch(&key, &settings),
                Some(prior) => {
                    let restart = prior.settings.credential != settings.credential
                        || prior.settings.heartbeat != settings.heartbeat;
                    if restart {
                        self.adapters.set_phase(&key, ChannelPhase::RestartPending);
                        self.adapters.set_health(&key, ChannelHealth::Unknown, None);
                        record_state(
                            &self.index,
                            &self.adapters,
                            &key,
                            ChannelPhase::RestartPending,
                            ChannelHealth::Unknown,
                            None,
                            0,
                        );
                        self.log
                            .info(&channel_log("channel.bot.restart_pending", &key, ""));
                        self.stop_adapter(&key).await;
                        self.launch(&key, &settings);
                    } else if !matches!(
                        self.adapters.phase(&key),
                        Some(
                            ChannelPhase::Starting
                                | ChannelPhase::Listening
                                | ChannelPhase::RestartPending
                        )
                    ) {
                        self.launch(&key, &settings);
                    }
                    // A target-only change already updated the slot; bindings
                    // and the running adapter stay as they are.
                }
            }
        }
    }

    /// Clear the bindings and pairings of a bot whose application identity
    /// changed, and write the new identity and target.
    ///
    /// A bot with no state row, or a row whose identity is absent, has never
    /// been reconciled: nothing is cleared.
    fn reconcile_identity(&self, key: &BotKey) {
        let Some(settings) = self.adapters.settings(key) else {
            return;
        };
        let new_identity = settings.target.app_identity.clone();
        let state = match self.index.channel_state(&key.channel_id, &key.bot_id) {
            Ok(state) => state,
            Err(error) => {
                self.log.error(&channel_log(
                    "channel.state_read_failed",
                    key,
                    &format!("error={error}"),
                ));
                return;
            }
        };
        let Some(state) = state else {
            record_state(
                &self.index,
                &self.adapters,
                key,
                ChannelPhase::Stopped,
                ChannelHealth::Unknown,
                None,
                0,
            );
            return;
        };

        if let Some(existing) = state.app_identity.as_deref()
            && existing != new_identity
        {
            let cleared = self
                .index
                .channel_clear_identity_data(&key.channel_id, &key.bot_id);
            let (bindings, pairings) = match cleared {
                Ok(counts) => counts,
                Err(error) => {
                    self.log.error(&channel_log(
                        "channel.identity_clear_failed",
                        key,
                        &format!("error={error}"),
                    ));
                    return;
                }
            };
            self.log.info(&channel_log(
                "channel.app_identity_changed",
                key,
                &format!(
                    "old_app_id={} new_app_id={} cleared_bindings={bindings} \
                     cleared_pairings={pairings}",
                    app_id_of(existing),
                    app_id_of(&new_identity)
                ),
            ));
        }

        record_state(
            &self.index,
            &self.adapters,
            key,
            state.phase.unwrap_or(ChannelPhase::Stopped),
            state.health,
            state.degraded_reason,
            state.reconnect_attempts,
        );
    }

    /// Build one adapter and spawn its supervisor and send workers.
    fn launch(&self, key: &BotKey, settings: &Arc<BotSettings>) {
        match self.factory.create(settings) {
            Ok(adapter) => {
                self.adapters.set_adapter(key, Some(Arc::clone(&adapter)));
                self.adapters.set_stop_requested(key, false);
                self.adapters.set_phase(key, ChannelPhase::Starting);
                self.adapters.set_health(key, ChannelHealth::Unknown, None);
                record_state(
                    &self.index,
                    &self.adapters,
                    key,
                    ChannelPhase::Starting,
                    ChannelHealth::Unknown,
                    None,
                    0,
                );
                self.log.info(&channel_log("channel.bot.starting", key, ""));
                let task = self.spawn_supervisor(key.clone(), adapter);
                self.adapters.set_task(key, task);
                self.spawn_workers(key);
            }
            Err(error) => {
                let reason = error.label();
                self.adapters.set_adapter(key, None);
                self.adapters.set_phase(key, ChannelPhase::Degraded);
                self.adapters
                    .set_health(key, ChannelHealth::Degraded, Some(reason.to_string()));
                record_state(
                    &self.index,
                    &self.adapters,
                    key,
                    ChannelPhase::Degraded,
                    ChannelHealth::Degraded,
                    Some(reason.to_string()),
                    0,
                );
                self.log.error(&channel_log(
                    "channel.bot.degraded",
                    key,
                    &format!("reason={reason}"),
                ));
            }
        }
    }

    /// Stop one bot's adapter and wait for its supervisor, bounded.
    async fn stop_adapter(&self, key: &BotKey) {
        let Some(adapter) = self.adapters.adapter_handle(key) else {
            self.adapters.set_phase(key, ChannelPhase::Stopped);
            self.adapters.set_health(key, ChannelHealth::Unknown, None);
            record_state(
                &self.index,
                &self.adapters,
                key,
                ChannelPhase::Stopped,
                ChannelHealth::Unknown,
                None,
                0,
            );
            return;
        };
        self.adapters.set_stop_requested(key, true);
        // Both waits are bounded: a stuck adapter must not keep the slot in a
        // half-stopped state where a later reload could launch a second one.
        if tokio::time::timeout(SUPERVISOR_SHUTDOWN_TIMEOUT, adapter.stop())
            .await
            .is_err()
        {
            self.log.warn(&channel_log(
                "channel.bot.stop_timeout",
                key,
                &format!("timeout={SUPERVISOR_SHUTDOWN_TIMEOUT:?}"),
            ));
        }
        if let Some(mut task) = self.adapters.take_task(key)
            && tokio::time::timeout(SUPERVISOR_SHUTDOWN_TIMEOUT, &mut task)
                .await
                .is_err()
        {
            task.abort();
            self.log.warn(&channel_log(
                "channel.bot.stop_timeout",
                key,
                &format!("timeout={SUPERVISOR_SHUTDOWN_TIMEOUT:?}"),
            ));
        }
        self.adapters.set_adapter(key, None);
        self.adapters.set_phase(key, ChannelPhase::Stopped);
        self.adapters.set_health(key, ChannelHealth::Unknown, None);
        record_state(
            &self.index,
            &self.adapters,
            key,
            ChannelPhase::Stopped,
            ChannelHealth::Unknown,
            None,
            0,
        );
    }

    /// Stop the send workers of a bot whose slot is gone or switched off.
    ///
    /// A bot restarted for a credential change keeps its workers: only the
    /// adapter changed, and the same outbox rows still belong to those tasks.
    fn abort_workers(&self, key: &BotKey) {
        let handles = lock(&self.workers).remove(key);
        if let Some(handles) = handles {
            for handle in handles {
                handle.abort();
            }
        }
    }

    /// Run one adapter to completion and record the phase it ended in.
    fn spawn_supervisor(&self, key: BotKey, adapter: Arc<dyn ChannelAdapter>) -> JoinHandle<()> {
        let adapters = Arc::clone(&self.adapters);
        let index = Arc::clone(&self.index);
        let log = Arc::clone(&self.log);
        let ingress = Arc::clone(&self.ingress) as Arc<dyn InboundIngress>;
        tokio::spawn(async move {
            // The adapter contract resolves `start` only when listening stops,
            // so "listening" is entered as the call begins; a refused start is
            // moved to `Degraded` when it returns.
            adapters.set_phase(&key, ChannelPhase::Listening);
            adapters.set_health(&key, ChannelHealth::Healthy, None);
            record_state(
                &index,
                &adapters,
                &key,
                ChannelPhase::Listening,
                ChannelHealth::Healthy,
                None,
                0,
            );

            let result = adapter.start(ingress).await;
            let reconnects = adapter.reconnect_attempts();
            // A restart already owns this slot: `stop_adapter` and the next
            // `launch` write the phases, so recording a terminal `Stopped`
            // here would hide `RestartPending` for the whole stop.
            if matches!(adapters.phase(&key), Some(ChannelPhase::RestartPending)) {
                if let Err(error) = result {
                    log.warn(&channel_log(
                        "channel.bot.start_failed",
                        &key,
                        &format!("error={error}"),
                    ));
                }
                return;
            }
            let (phase, health, reason) = if adapters.stop_requested(&key) {
                (ChannelPhase::Stopped, ChannelHealth::Unknown, None)
            } else {
                match adapter.health() {
                    ListenerHealth::Degraded(reason) => (
                        ChannelPhase::Degraded,
                        ChannelHealth::Degraded,
                        Some(reason),
                    ),
                    ListenerHealth::Healthy => {
                        (ChannelPhase::Degraded, ChannelHealth::Healthy, None)
                    }
                    ListenerHealth::Unknown => {
                        (ChannelPhase::Degraded, ChannelHealth::Unknown, None)
                    }
                }
            };
            adapters.set_phase(&key, phase);
            adapters.set_health(&key, health, reason.clone());
            adapters.set_reconnect_attempts(&key, reconnects);
            record_state(
                &index,
                &adapters,
                &key,
                phase,
                health,
                reason.clone(),
                reconnects,
            );

            match phase {
                ChannelPhase::Stopped => {
                    log.info(&channel_log("channel.bot.stopped", &key, ""));
                }
                _ => {
                    let detail = reason.map_or_else(
                        || "reason=listener_ended".to_string(),
                        |reason| format!("reason={reason}"),
                    );
                    log.warn(&channel_log("channel.bot.degraded", &key, &detail));
                }
            }
            if let Err(error) = result {
                log.warn(&channel_log(
                    "channel.bot.start_failed",
                    &key,
                    &format!("error={error}"),
                ));
            }
        })
    }

    /// Start the two background send workers for one bot, once.
    fn spawn_workers(&self, key: &BotKey) {
        let mut workers = lock(&self.workers);
        if workers.contains_key(key) {
            return;
        }
        let mut handles = Vec::with_capacity(OUTBOX_WORKERS);
        for _ in 0..OUTBOX_WORKERS {
            let outbox = Arc::clone(&self.outbox);
            let wake = outbox.waker();
            let mut shutdown = self.shutdown.subscribe();
            let key = key.clone();
            handles.push(tokio::spawn(async move {
                let mut wait = OUTBOX_TICK;
                loop {
                    tokio::select! {
                        () = wake.notified() => {}
                        changed = shutdown.changed() => {
                            if changed.is_err() || *shutdown.borrow() {
                                return;
                            }
                            continue;
                        }
                        () = tokio::time::sleep(wait) => {}
                    }
                    if *shutdown.borrow() {
                        return;
                    }
                    let next = outbox.drain_bot(&key, 0).await;
                    wait = next.map_or(OUTBOX_TICK, |due| due.min(OUTBOX_TICK).max(MIN_WAIT));
                }
            }));
        }
        workers.insert(key.clone(), handles);
    }

    /// Fan every `TurnEnd` out to the outbox, receipts, and the peer queue.
    fn spawn_event_loop(&self) {
        let mut receiver = self.events.subscribe();
        let mut shutdown = self.shutdown.subscribe();
        let outbox = Arc::clone(&self.outbox);
        let reactions = Arc::clone(&self.reactions);
        let ingress = Arc::clone(&self.ingress);
        let queues = Arc::clone(self.ingress.queues());
        let index = Arc::clone(&self.index);
        let log = Arc::clone(&self.log);
        let wake = outbox.waker();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                    received = receiver.recv() => {
                        match received {
                            Ok(event) => {
                                let SessionEvent::TurnEnd { turn_id, .. } = &event.event else {
                                    continue;
                                };
                                // `/new` replaces the conversation pointer, so
                                // the key is resolved from the append-only
                                // scope row when the pointer no longer names
                                // the Session that just finished.
                                let key = match crate::channel::scope::conversation_key(
                                    &index,
                                    event.session_id,
                                ) {
                                    Ok(Some(key)) => key,
                                    Ok(None) => {
                                        // Both the pointer and the frozen
                                        // scope row are gone (a binding hard
                                        // delete mid-turn). No reply can be
                                        // addressed, but the queue still owns
                                        // the turn and must release its slot.
                                        log.warn(&format!(
                                            "channel.event_conversation_missing session={} turn={}",
                                            event.session_id, turn_id
                                        ));
                                        queues.finished_by_turn(*turn_id);
                                        // The outbox never ran, so no one else
                                        // can release this turn's draft.
                                        outbox.abandon_draft(*turn_id);
                                        reactions.mark_turn_finished(*turn_id);
                                        continue;
                                    }
                                    Err(error) => {
                                        log.error(&format!(
                                            "channel.event_conversation_failed session={} error={error}",
                                            event.session_id
                                        ));
                                        queues.finished_by_turn(*turn_id);
                                        outbox.abandon_draft(*turn_id);
                                        reactions.mark_turn_finished(*turn_id);
                                        continue;
                                    }
                                };
                                // Spec 110.5 §3.2 requires the preview's final
                                // edit before `ingress.turn_finished`, so this
                                // await is deliberately on the fan-out path;
                                // `finish` bounds it to five seconds.
                                let anchor = queues.turn_reply_anchor(*turn_id);
                                if let Err(error) = outbox
                                    .enqueue_turn_finished_with_anchor(&event, anchor.as_deref())
                                    .await
                                {
                                    log.error(&format!(
                                        "channel.outbox_enqueue_failed session={} error={error}",
                                        event.session_id
                                    ));
                                }
                                reactions.finish_turn(&key, *turn_id);
                                ingress.turn_finished(&key, *turn_id);
                                wake.notify_waiters();
                            }
                            Err(broadcast::error::RecvError::Lagged(skipped)) => {
                                log.warn(&format!(
                                    "channel.event_lagged skipped={skipped}"
                                ));
                                continue;
                            }
                            Err(broadcast::error::RecvError::Closed) => return,
                        }
                    }
                }
            }
        });
        lock(&self.background).push(task);
    }

    /// Reload on every published generation.
    fn spawn_reload_loop(&self, service: Arc<Self>) {
        let mut generations = self.config.subscribe();
        let mut shutdown = self.shutdown.subscribe();
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = generations.changed() => {
                        if changed.is_err() {
                            return;
                        }
                        let snapshot = service.config.snapshot().0;
                        service.reload(&snapshot).await;
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        });
        lock(&self.background).push(task);
    }

    /// Prune the outbox and sweep reactions on an idle tick.
    fn spawn_idle_tick(&self) {
        let outbox = Arc::clone(&self.outbox);
        let reactions = Arc::clone(&self.reactions);
        let adapters = Arc::clone(&self.adapters);
        let index = Arc::clone(&self.index);
        let clock = Arc::clone(&self.runtime.clock);
        let log = Arc::clone(&self.log);
        let mut shutdown = self.shutdown.subscribe();
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(IDLE_TICK);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = interval.tick() => {
                        if let Err(error) = outbox.prune() {
                            log.warn(&format!("channel.outbox_prune_failed error={error}"));
                        }
                        let now = clock.now();
                        // Pruning is per channel, so several bots on one
                        // channel must not repeat the same two DELETEs.
                        let channels: BTreeSet<_> =
                            adapters.keys().into_iter().map(|key| key.channel_id).collect();
                        for channel in channels {
                            if let Err(error) = index.channel_inbound_prune(
                                &channel,
                                now,
                                INBOUND_ROW_CAP,
                            ) {
                                log.warn(&format!(
                                    "channel.inbound_prune_failed channel={} error={error}",
                                    channel
                                ));
                            }
                        }
                        reactions.sweep().await;
                    }
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() {
                            return;
                        }
                    }
                }
            }
        });
        lock(&self.background).push(task);
    }

    /// One configured slot's status row.
    fn slot_status(&self, slot: &BotSlotSnapshot, state: Option<&ChannelStateRow>) -> BotStatus {
        BotStatus {
            channel_id: slot.key.channel_id.clone(),
            bot_id: slot.key.bot_id.clone(),
            enabled: slot.settings.enabled,
            health: slot.health,
            phase: slot.phase,
            agent_id: Some(slot.settings.target.agent_id.clone()),
            workspace_id: Some(slot.settings.target.workspace_id.clone()),
            app_identity: slot.settings.target.app_identity.clone(),
            last_inbound_at: state.and_then(|state| state.last_inbound_at),
            last_outbound_at: state.and_then(|state| state.last_outbound_at),
            pending_outbox: self.pending_outbox(&slot.key),
            active_runs: self.active_runs(&slot.key),
            reconnect_attempts: slot.reconnect_attempts,
            degraded_reason: slot.degraded_reason.clone(),
        }
    }

    /// One state-only bot's status row: a removed or never-configured bot.
    fn state_status(&self, key: &BotKey, state: &ChannelStateRow) -> BotStatus {
        BotStatus {
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            enabled: false,
            health: ChannelHealth::Unknown,
            phase: ChannelPhase::Stopped,
            agent_id: state.agent_id.clone(),
            workspace_id: state.workspace_id.clone(),
            app_identity: state.app_identity.clone().unwrap_or_default(),
            last_inbound_at: state.last_inbound_at,
            last_outbound_at: state.last_outbound_at,
            pending_outbox: self.pending_outbox(key),
            active_runs: self.active_runs(key),
            reconnect_attempts: state.reconnect_attempts,
            degraded_reason: None,
        }
    }

    /// The number of parts of one bot that have not reached a terminal state.
    fn pending_outbox(&self, key: &BotKey) -> u64 {
        match self
            .index
            .channel_outbox_pending_count(&key.channel_id, &key.bot_id)
        {
            Ok(count) => count,
            Err(error) => {
                self.log.error(&channel_log(
                    "channel.outbox_count_failed",
                    key,
                    &format!("error={error}"),
                ));
                0
            }
        }
    }

    /// The number of conversations of one bot with a live turn.
    fn active_runs(&self, key: &BotKey) -> u32 {
        let conversations = match self
            .index
            .channel_conversations_for_bot(&key.channel_id, &key.bot_id)
        {
            Ok(conversations) => conversations,
            Err(error) => {
                self.log.error(&channel_log(
                    "channel.conversation_list_failed",
                    key,
                    &format!("error={error}"),
                ));
                return 0;
            }
        };
        let active = conversations
            .iter()
            .filter(|conversation| {
                self.runtime
                    .active
                    .active(conversation.session_id)
                    .is_some()
            })
            .count();
        u32::try_from(active).unwrap_or(u32::MAX)
    }
}

/// Write the listener state of one bot, preserving the durable columns the
/// runtime does not own (`cursor`, heartbeats) and the last known target.
fn record_state(
    index: &SqliteIndex,
    adapters: &AdapterRegistry,
    key: &BotKey,
    phase: ChannelPhase,
    health: ChannelHealth,
    degraded_reason: Option<String>,
    reconnect_attempts: u32,
) {
    let existing = index
        .channel_state(&key.channel_id, &key.bot_id)
        .ok()
        .flatten();
    let settings = adapters.settings(key);
    let row = ChannelStateRow {
        channel_id: key.channel_id.clone(),
        bot_id: key.bot_id.clone(),
        cursor: existing.as_ref().and_then(|state| state.cursor.clone()),
        health,
        phase: Some(phase),
        degraded_reason,
        last_inbound_at: existing.as_ref().and_then(|state| state.last_inbound_at),
        last_outbound_at: existing.as_ref().and_then(|state| state.last_outbound_at),
        reconnect_attempts,
        app_identity: settings
            .as_ref()
            .map(|settings| settings.target.app_identity.clone())
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|state| state.app_identity.clone())
            }),
        agent_id: settings
            .as_ref()
            .map(|settings| settings.target.agent_id.clone())
            .or_else(|| existing.as_ref().and_then(|state| state.agent_id.clone())),
        workspace_id: settings
            .as_ref()
            .map(|settings| settings.target.workspace_id.clone())
            .or_else(|| {
                existing
                    .as_ref()
                    .and_then(|state| state.workspace_id.clone())
            }),
    };
    // A state write failure only delays the status projection; the adapter
    // keeps running.
    let _ = index.channel_upsert_state(&row);
}

/// The `app_id` part of a stored `domain:app_id` identity.
fn app_id_of(identity: &str) -> &str {
    identity
        .split_once(':')
        .map_or(identity, |(_, app_id)| app_id)
}
