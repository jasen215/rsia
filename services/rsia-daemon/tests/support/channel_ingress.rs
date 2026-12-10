//! The channel ingress fixture (spec 110 §4.1).
//!
//! Every ingress test runs the real `IngressService` over the real turn runtime
//! and data root the method tests use, with a scripted provider and a fake
//! adapter, so an accepted message goes through the same acceptance path a
//! connected client would use. A turn never truly finishes in these tests, so
//! assertions poll for the observable effect instead of awaiting quiescence.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use rsia_channel::{
    BotTarget, ChannelAdapter, ChannelCapabilities, ChannelDomain, ChannelError, InboundEvent,
    InboundIngress, ListenerHealth, OutboundDraft, OutboundPart, PartFormat, SendFailure, SentPart,
    Timestamp,
};
use rsia_core::EventStore;
use rsia_core::config::BotCredential;
use rsia_core::domain::{SessionStatus, WorkspaceMode};
use rsia_core::tools::policy::ChannelApprovalDelivery;
use rsia_core::turn::Clock;
use rsia_daemon::channel::approval::ChannelApprovalService;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::ingress::{IngressDeps, IngressService};
use rsia_daemon::channel::members::MemberService;
use rsia_daemon::channel::outbox::OutboxService;
use rsia_daemon::channel::pairing::PairingService;
use rsia_daemon::channel::reactions::ReactionService;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::channel::shared_dir::PublishedRoots;
use rsia_daemon::turn::TurnStartHandler;
use rsia_extension::{Provider, SeamFuture};
use rsia_protocol::{
    AgentId, BindingId, BindingStatus, BotId as ProtoBotId, ChannelId as ProtoChannelId,
    ConversationKey, GroupToolProfile, MemoryInjection, PartId, PeerId as ProtoPeerId,
    SessionEvent, SessionId, TargetKind, ThreadId, TurnId, WorkspaceId,
};
use rsia_storage::channel::{ChannelBindingRow, ChannelConversationRow};
use rsia_storage::registry::{RegisterWorkspace, Registry};
use rsia_storage::{SqliteIndex, session_status};
use rsia_testkit::{ScriptedProvider, ScriptedTurn};
use rusqlite::OptionalExtension as _;
use tempfile::TempDir;

use super::method_fixture::Fixture;

/// The channel every fixture bot serves.
pub const CHANNEL: &str = "feishu";

/// The first fixture second, so a row timestamp is deterministic.
pub const START: i64 = 1_793_232_000_000;

/// How long a polling assertion waits.
///
/// The full `just ci` run executes several thousand tests in parallel; one
/// fixture's queue dispatch can exceed a second purely from scheduler load, so
/// the deadline leaves headroom while the assertions themselves stay exact.
const POLL_DEADLINE: Duration = Duration::from_secs(15);

/// The polling interval.
const POLL_INTERVAL: Duration = Duration::from_millis(5);

/// The adapter a channel fixture hands to the reaction and outbox services.
///
/// It records the acknowledgement receipts and the text of every send, but
/// delivers nothing; a test that starts the outbox worker asserts on the
/// recorded sends.
pub struct FakeAdapter {
    reactions: Mutex<Vec<String>>,
    sends: Mutex<Vec<String>>,
    updates: Mutex<Vec<(String, String)>>,
    next_id: AtomicU64,
    editable_approvals: AtomicBool,
    park_updates: AtomicBool,
    update_result: AtomicBool,
}

impl FakeAdapter {
    fn new() -> Self {
        Self {
            reactions: Mutex::new(Vec::new()),
            sends: Mutex::new(Vec::new()),
            updates: Mutex::new(Vec::new()),
            next_id: AtomicU64::new(0),
            editable_approvals: AtomicBool::new(false),
            park_updates: AtomicBool::new(false),
            update_result: AtomicBool::new(true),
        }
    }

    /// The platform message ids a receipt was attached to.
    pub fn reactions(&self) -> Vec<String> {
        self.reactions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// The text of every part this adapter was asked to send.
    pub fn sends(&self) -> Vec<String> {
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    /// Render and edit approvals as cards, recording every accepted edit.
    pub fn use_editable_approvals(&self) {
        self.editable_approvals.store(true, Ordering::SeqCst);
    }

    /// Make the platform reject every edit.
    pub fn fail_updates(&self) {
        self.update_result.store(false, Ordering::SeqCst);
    }

    /// Keep every edit future pending, so a caller can prove it does not wait.
    pub fn park_updates(&self) {
        self.park_updates.store(true, Ordering::SeqCst);
    }

    /// The `(platform message id, card JSON)` of every accepted edit.
    pub fn updates(&self) -> Vec<(String, String)> {
        self.updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

impl ChannelAdapter for FakeAdapter {
    fn id(&self) -> ProtoChannelId {
        ProtoChannelId::new(CHANNEL)
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: true,
            supports_message_edit: self.editable_approvals.load(Ordering::SeqCst),
        }
    }

    fn start(&self, _ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    fn render(&self, draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        Ok(vec![OutboundPart {
            part_no: 1,
            text: draft.text.clone(),
            plain_text: draft.text.clone(),
            format: PartFormat::Plain,
        }])
    }

    fn send(
        &self,
        _key: &ConversationKey,
        part: &OutboundPart,
        _reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        let text = part.text.clone();
        self.sends
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(text);
        Box::pin(async {
            Ok(SentPart {
                platform_message_id: None,
            })
        })
    }

    fn render_approval(&self, card: &rsia_channel::ApprovalCard) -> OutboundPart {
        if !self.editable_approvals.load(Ordering::SeqCst) {
            return card.plain_part();
        }
        OutboundPart {
            part_no: 1,
            text: rsia_channel::feishu::card::approval_card_json(card),
            plain_text: card.text.clone(),
            format: PartFormat::Card,
        }
    }

    fn update_message(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        if self.park_updates.load(Ordering::SeqCst) {
            return Box::pin(std::future::pending::<bool>());
        }
        let id = platform_message_id.to_string();
        let text = part.text.clone();
        Box::pin(async move {
            let ok = self.update_result.load(Ordering::SeqCst);
            if ok {
                self.updates
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((id, text));
            }
            ok
        })
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        _emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        let platform_message_id = platform_message_id.to_string();
        Box::pin(async move {
            self.reactions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(platform_message_id);
            let n = self.next_id.fetch_add(1, Ordering::SeqCst) + 1;
            Ok(Some(format!("re_{n}")))
        })
    }

    fn remove_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _reaction_id: &str,
    ) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn health(&self) -> ListenerHealth {
        ListenerHealth::Healthy
    }
}

/// The configured bots and their shared fake adapter.
#[derive(Default)]
pub struct TestLookup {
    adapters: Mutex<HashMap<BotKey, Arc<FakeAdapter>>>,
    settings: Mutex<HashMap<BotKey, Arc<BotSettings>>>,
}

impl TestLookup {
    /// Register one bot.
    pub fn insert(&self, adapter: Arc<FakeAdapter>, settings: BotSettings) {
        let key = settings.key.clone();
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.clone(), adapter);
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key, Arc::new(settings));
    }
}

impl AdapterLookup for TestLookup {
    fn adapter(&self, key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        self.adapters
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .map(|adapter| Arc::clone(adapter) as Arc<dyn ChannelAdapter>)
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .cloned()
    }

    fn keys(&self) -> Vec<BotKey> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .cloned()
            .collect()
    }
}

/// The real ingress over a real data root, with two configured bots.
pub struct IngressHarness {
    pub fixture: Fixture,
    pub adapter: Arc<FakeAdapter>,
    pub lookup: Arc<TestLookup>,
    pub service: Arc<IngressService>,
    pub outbox: Arc<OutboxService>,
    /// The approval tokens and pending notices the ingest answers.
    pub approval: Arc<ChannelApprovalService>,
    pa: BotTarget,
    work: BotTarget,
    _work_root: TempDir,
}

impl IngressHarness {
    /// Build the fixture with `turns` scripted provider answers.
    ///
    /// `pa` points at the method fixture's own agent and workspace; `work`
    /// points at a second agent and a second workspace, so the two bots prove
    /// they resolve their own targets.
    pub fn new(turns: Vec<ScriptedTurn>) -> Self {
        let fixture = Fixture::new(turns);
        Self::with_fixture(fixture, None)
    }

    /// Build the fixture with an injected clock the ingress and its services
    /// read. The turn runtime keeps the wall clock, so a test that needs to
    /// advance the ingress's notion of time does not disturb the provider.
    pub fn new_with_clock(turns: Vec<ScriptedTurn>, clock: Arc<dyn Clock>) -> Self {
        let fixture = Fixture::new(turns);
        Self::with_fixture(fixture, Some(clock))
    }

    /// Build the fixture over a provider that answers by request content.
    ///
    /// A delegation test needs the parent and the child to answer differently;
    /// a scripted queue cannot express that.
    pub fn with_provider(provider: Arc<dyn Provider>) -> Self {
        let fixture = Fixture::new_with_any_provider(provider);
        Self::with_fixture(fixture, None)
    }

    /// Build the fixture over `config` and one `test` provider with no scripted
    /// turns.
    pub fn with_config(config: &str) -> Self {
        let provider = Arc::new(ScriptedProvider::new(Vec::new())) as Arc<dyn Provider>;
        let fixture = Fixture::new_routed(config, BTreeMap::from([("test".to_string(), provider)]));
        Self::with_fixture(fixture, None)
    }

    fn with_fixture(fixture: Fixture, injected: Option<Arc<dyn Clock>>) -> Self {
        let registry = Arc::clone(&fixture.registry);

        let work_agent = AgentId::parse("agent-work").unwrap();
        let mut work_config = rsia_testkit::agent_config(work_agent.clone(), "Work");
        work_config.workspace_mode = WorkspaceMode::Fixed;
        rsia_testkit::seed_agent(registry.as_ref(), work_agent.clone(), work_config)
            .expect("the second agent");
        let work_root = tempfile::Builder::new()
            .prefix("rsia-channel-work-")
            .tempdir_in("/tmp")
            .expect("the second workspace root");
        let work_workspace = registry
            .register_workspace(RegisterWorkspace {
                path: work_root.path().to_path_buf(),
                to: None,
                id: None,
                name: None,
                mode: Some(rsia_protocol::RootMode::Rw),
                trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
            })
            .expect("the second workspace");

        let adapter = Arc::new(FakeAdapter::new());
        let lookup = Arc::new(TestLookup::default());
        let pa = target("pa", fixture.agent.clone(), fixture.workspace.clone());
        let work = target("work", work_agent, work_workspace.id);
        lookup.insert(Arc::clone(&adapter), settings_for(&pa));
        lookup.insert(Arc::clone(&adapter), settings_for(&work));

        let index = Arc::clone(&fixture.index);
        let clock = injected.unwrap_or_else(|| Arc::clone(&fixture.runtime.clock));
        let log = Arc::clone(&fixture.runtime.log);
        let drafts = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&log),
        ));
        let outbox = Arc::new(OutboxService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&drafts),
        ));
        let roots = Arc::new(PublishedRoots::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&registry) as Arc<dyn Registry>,
        ));
        let pairing = Arc::new(PairingService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&outbox),
            roots,
        ));
        let reactions = Arc::new(ReactionService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
        ));
        let members = Arc::new(MemberService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
        ));
        let approval = ChannelApprovalService::new(
            Arc::clone(&index),
            Arc::clone(&outbox),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
        );
        fixture
            .approval_sender
            .install_channel_delivery(Arc::clone(&approval) as Arc<dyn ChannelApprovalDelivery>);
        let service = IngressService::new(IngressDeps {
            index: Arc::clone(&index),
            registry: Arc::clone(&registry) as Arc<dyn Registry>,
            start: Arc::new(TurnStartHandler::new(Arc::clone(&fixture.runtime))),
            runtime: Arc::clone(&fixture.runtime),
            clock,
            log,
            adapters: Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            pairing,
            members,
            outbox: Arc::clone(&outbox),
            reactions,
            drafts,
            approval: Arc::clone(&approval),
        });

        Self {
            fixture,
            adapter,
            lookup,
            service,
            outbox,
            approval,
            pa,
            work,
            _work_root: work_root,
        }
    }

    /// The index the fixture uses.
    pub fn index(&self) -> &Arc<SqliteIndex> {
        &self.fixture.index
    }

    /// The target of `bot`.
    pub fn target(&self, bot: &str) -> &BotTarget {
        match bot {
            "pa" => &self.pa,
            "work" => &self.work,
            other => panic!("unknown fixture bot {other}"),
        }
    }

    /// The key of one peer of one bot.
    pub fn key(&self, bot: &str, peer: &str) -> ConversationKey {
        ConversationKey {
            channel_id: ProtoChannelId::new(CHANNEL),
            bot_id: ProtoBotId::new(bot),
            target_kind: TargetKind::Direct,
            target_id: ProtoPeerId::new(peer),
            thread_id: None,
        }
    }

    /// The key of one group, optionally inside one topic.
    pub fn group_key(&self, bot: &str, group: &str, thread: Option<&str>) -> ConversationKey {
        ConversationKey {
            channel_id: ProtoChannelId::new(CHANNEL),
            bot_id: ProtoBotId::new(bot),
            target_kind: TargetKind::Group,
            target_id: ProtoPeerId::new(group),
            thread_id: thread.map(ThreadId::new),
        }
    }

    /// One group text event from `sender`.
    pub fn group_text_event(
        &self,
        bot: &str,
        group: &str,
        sender: &str,
        text: &str,
        external_id: &str,
        thread: Option<&str>,
    ) -> InboundEvent {
        InboundEvent {
            channel_id: ProtoChannelId::new(CHANNEL),
            bot_id: ProtoBotId::new(bot),
            external_id: external_id.to_string(),
            platform_message_id: format!("om_{external_id}"),
            sender_id: ProtoPeerId::new(sender),
            sender_name: None,
            target_kind: Some(TargetKind::Group),
            target_id: ProtoPeerId::new(group),
            target_label: Some("Team".to_string()),
            thread_id: thread.map(ThreadId::new),
            parent_message_id: None,
            root_message_id: None,
            mentions_bot: true,
            bot_identity_known: true,
            sender_is_bot: false,
            text: Some(text.to_string()),
            received_at: Timestamp::from_millis(START),
        }
    }

    /// Insert one group binding and return its id.
    pub fn bind_group(&self, bot: &str, group: &str, status: BindingStatus) -> BindingId {
        let binding_id = BindingId::new();
        self.fixture
            .index
            .channel_insert_binding(&ChannelBindingRow {
                binding_id,
                channel_id: ProtoChannelId::new(CHANNEL),
                bot_id: ProtoBotId::new(bot),
                target_kind: TargetKind::Group,
                target_id: ProtoPeerId::new(group),
                label: Some("Team".to_string()),
                status,
                memory_injection: MemoryInjection::On,
                tool_profile: GroupToolProfile::ReadOnly,
                shared_root: Some("shared".to_string()),
                paired_at: Timestamp::from_millis(START),
                updated_at: Timestamp::from_millis(START),
            })
            .expect("insert a group binding");
        binding_id
    }

    /// Insert one active member of a binding.
    pub fn add_member(&self, binding_id: BindingId, peer: &str, display: Option<&str>) {
        self.fixture
            .index
            .channel_activate_member(
                binding_id,
                &ProtoPeerId::new(peer),
                display,
                Timestamp::from_millis(START),
            )
            .expect("insert a member");
    }

    /// How many group pending rows one bot holds.
    pub fn group_pending_count(&self, bot: &str) -> i64 {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM channel_pairing \
                     WHERE bot_id = ?1 AND target_kind = 'group' AND code_hash IS NULL",
                    [bot],
                    |row| row.get(0),
                )
            })
            .expect("count group pendings")
    }

    /// The `(requester_id, label, thread_id)` of the newest group pending.
    pub fn newest_group_pending(
        &self,
        bot: &str,
    ) -> Option<(String, Option<String>, Option<String>)> {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT requester_id, label, target_id FROM channel_pairing \
                     WHERE bot_id = ?1 AND target_kind = 'group' AND code_hash IS NULL \
                     ORDER BY created_at DESC LIMIT 1",
                    [bot],
                    |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
                )
                .optional()
            })
            .expect("read the group pending")
    }

    /// How many pending backlog rows one binding holds.
    pub fn pending_count(&self, binding_id: BindingId, thread: Option<&str>) -> i64 {
        let thread = thread.unwrap_or("");
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM channel_pending_messages \
                     WHERE binding_id = ?1 AND thread_id = ?2",
                    [binding_id.to_string(), thread.to_string()],
                    |row| row.get(0),
                )
            })
            .expect("count pending messages")
    }

    /// The pending backlog of one binding, oldest first.
    pub fn pending_bodies(&self, binding_id: BindingId, thread: Option<&str>) -> Vec<String> {
        let thread = thread.unwrap_or("").to_string();
        self.fixture
            .index
            .with_connection(|conn| {
                let mut statement = conn.prepare(
                    "SELECT body FROM channel_pending_messages \
                     WHERE binding_id = ?1 AND thread_id = ?2 ORDER BY received_at, rowid",
                )?;
                let rows = statement.query_map([binding_id.to_string(), thread], |row| {
                    row.get::<_, String>(0)
                })?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("read pending messages")
    }

    /// The member state of one peer, or `None`.
    pub fn member_state(&self, binding_id: BindingId, peer: &str) -> Option<String> {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT state FROM channel_members WHERE binding_id = ?1 AND peer_id = ?2",
                    [binding_id.to_string(), peer.to_string()],
                    |row| row.get(0),
                )
                .optional()
            })
            .expect("read the member state")
    }

    /// The number of frozen scope rows one session has.
    pub fn scope_count(&self, session: SessionId) -> i64 {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM channel_session_scopes WHERE session_id = ?1",
                    [session.to_string()],
                    |row| row.get(0),
                )
            })
            .expect("count session scopes")
    }

    /// One scope row's `(tool_profile, shared_root)`.
    pub fn scope_row(&self, session: SessionId) -> Option<(String, Option<String>)> {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT tool_profile, shared_root FROM channel_session_scopes \
                     WHERE session_id = ?1",
                    [session.to_string()],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .optional()
            })
            .expect("read the session scope")
    }

    /// The origin of one session row.
    pub fn session_origin(&self, session: SessionId) -> Option<String> {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT origin FROM sessions WHERE id = ?1",
                    [session.to_string()],
                    |row| row.get(0),
                )
                .optional()
            })
            .expect("read the session origin")
    }

    /// The conversation mapped to one full key.
    pub fn conversation_for(&self, key: &ConversationKey) -> Option<ChannelConversationRow> {
        self.fixture
            .index
            .channel_conversation(key)
            .expect("read the conversation")
    }

    /// The message bodies appended to one session.
    pub fn session_user_texts(&self, session: SessionId) -> Vec<String> {
        self.fixture
            .store
            .read_from(session, 0, 65536)
            .expect("read the session log")
            .into_iter()
            .filter_map(|event| match event.event {
                SessionEvent::Message(message) => message
                    .content
                    .into_iter()
                    .map(|block| match block {
                        rsia_protocol::ContentBlock::Text { text } => Some(text),
                        _ => None,
                    })
                    .collect::<Option<Vec<_>>>()
                    .map(|parts| parts.join("\n")),
                _ => None,
            })
            .collect()
    }

    /// One direct text event.
    pub fn text_event(&self, bot: &str, peer: &str, text: &str, external_id: &str) -> InboundEvent {
        self.event(bot, peer, Some(text), true, external_id)
    }

    /// One event with every field chosen by the caller.
    pub fn event(
        &self,
        bot: &str,
        peer: &str,
        text: Option<&str>,
        is_direct: bool,
        external_id: &str,
    ) -> InboundEvent {
        InboundEvent {
            channel_id: ProtoChannelId::new(CHANNEL),
            bot_id: ProtoBotId::new(bot),
            external_id: external_id.to_string(),
            platform_message_id: format!("om_{external_id}"),
            sender_id: ProtoPeerId::new(peer),
            sender_name: None,
            target_kind: Some(if is_direct {
                TargetKind::Direct
            } else {
                TargetKind::Group
            }),
            target_id: if is_direct {
                ProtoPeerId::new(peer)
            } else {
                ProtoPeerId::new(format!("oc_{peer}"))
            },
            target_label: None,
            thread_id: None,
            parent_message_id: None,
            root_message_id: None,
            mentions_bot: false,
            bot_identity_known: true,
            sender_is_bot: false,
            text: text.map(str::to_string),
            received_at: Timestamp::from_millis(START),
        }
    }

    /// Ingest one event through the trait object the adapter holds.
    pub async fn ingest(
        &self,
        event: InboundEvent,
    ) -> Result<rsia_channel::IngestOutcome, ChannelError> {
        let ingress: Arc<dyn InboundIngress> = Arc::clone(&self.service) as Arc<dyn InboundIngress>;
        ingress.ingest(event).await
    }

    /// Insert one binding in the given status.
    pub fn bind_status(&self, bot: &str, peer: &str, status: BindingStatus) {
        self.fixture
            .index
            .channel_insert_binding(&ChannelBindingRow {
                binding_id: BindingId::new(),
                channel_id: ProtoChannelId::new(CHANNEL),
                bot_id: ProtoBotId::new(bot),
                target_kind: TargetKind::Direct,
                target_id: ProtoPeerId::new(peer),
                label: None,
                status,
                memory_injection: MemoryInjection::On,
                tool_profile: GroupToolProfile::Inherit,
                shared_root: None,
                paired_at: Timestamp::from_millis(START),
                updated_at: Timestamp::from_millis(START),
            })
            .expect("insert a binding");
    }

    /// Insert one `Normal` binding.
    pub fn bind(&self, bot: &str, peer: &str) {
        self.bind_status(bot, peer, BindingStatus::Normal);
    }

    /// The conversation mapped to one peer.
    pub fn conversation(&self, bot: &str, peer: &str) -> Option<ChannelConversationRow> {
        self.fixture
            .index
            .channel_conversation(&ConversationKey {
                channel_id: ProtoChannelId::new(CHANNEL),
                bot_id: ProtoBotId::new(bot),
                target_kind: TargetKind::Direct,
                target_id: ProtoPeerId::new(peer),
                thread_id: None::<ThreadId>,
            })
            .expect("read the conversation")
    }

    /// Every outbox body, oldest first.
    pub fn outbox_bodies(&self) -> Vec<String> {
        self.query_strings("SELECT body FROM channel_outbox ORDER BY created_at, part_no")
    }

    /// Every outbox part id, in row order.
    pub fn outbox_part_ids(&self) -> Vec<String> {
        self.query_strings("SELECT part_id FROM channel_outbox ORDER BY created_at, part_no")
    }

    /// The part id of the newest stored prompt row.
    pub fn last_prompt_part(&self) -> PartId {
        let rows = self.query_strings(
            "SELECT part_id FROM channel_outbox WHERE body LIKE '%/approve %' \
             ORDER BY created_at DESC, rowid DESC LIMIT 1",
        );
        let raw = rows.first().expect("the prompt row exists");
        PartId::parse(raw).expect("a prompt part id")
    }

    /// Every outbox row's format, in row order.
    pub fn outbox_formats(&self) -> Vec<String> {
        self.query_strings("SELECT format FROM channel_outbox ORDER BY created_at, part_no")
    }

    /// The one inbound row's `(session_id, outcome)`.
    pub fn inbound_row(&self, external_id: &str) -> Option<(Option<String>, String)> {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT session_id, outcome FROM channel_inbound WHERE external_id = ?1",
                    [external_id],
                    |row| Ok((row.get::<_, Option<String>>(0)?, row.get::<_, String>(1)?)),
                )
                .optional()
            })
            .expect("read the inbound row")
    }

    /// How many inbound rows share one external id.
    pub fn inbound_count(&self, external_id: &str) -> i64 {
        self.fixture
            .index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT COUNT(*) FROM channel_inbound WHERE external_id = ?1",
                    [external_id],
                    |row| row.get(0),
                )
            })
            .expect("count the inbound rows")
    }

    /// The `turn.start` events of every session in the data root.
    pub fn turn_start_count(&self) -> usize {
        self.all_sessions()
            .into_iter()
            .map(|session| {
                self.fixture
                    .store
                    .read_from(session, 0, 4096)
                    .expect("read the session log")
                    .into_iter()
                    .filter(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
                    .count()
            })
            .sum()
    }

    /// Every session id in the data root.
    pub fn all_sessions(&self) -> Vec<SessionId> {
        self.query_strings("SELECT id FROM sessions")
            .into_iter()
            .map(|text| SessionId::parse(&text).expect("a stored session id"))
            .collect()
    }

    /// The session status, or `None` when the row is absent.
    pub fn session_status(&self, session: SessionId) -> Option<SessionStatus> {
        session_status(&self.fixture.index, session).expect("read the session status")
    }

    /// The session binding of one session, for target assertions.
    pub fn binding_of(&self, session: SessionId) -> rsia_core::domain::SessionBinding {
        self.fixture
            .registry
            .session_binding(session)
            .expect("read the session binding")
    }

    /// The payload of a session event kind.
    pub fn has_turn_start(&self, session: SessionId, turn_id: TurnId) -> bool {
        self.fixture
            .store
            .read_from(session, 0, 4096)
            .expect("read the session log")
            .into_iter()
            .any(|event| {
                matches!(&event.event, SessionEvent::TurnStart { turn_id: started, .. } if started == &turn_id)
            })
    }

    /// Poll until `check` holds, failing the test at the poll deadline.
    pub async fn wait_until<F>(&self, what: &str, mut check: F)
    where
        F: FnMut() -> bool,
    {
        self.wait_until_within(POLL_DEADLINE, what, &mut check)
            .await;
    }

    /// Poll until `check` holds, failing the test after `within`.
    pub async fn wait_until_within<F>(&self, within: Duration, what: &str, mut check: F)
    where
        F: FnMut() -> bool,
    {
        let deadline = Instant::now() + within;
        while Instant::now() < deadline {
            if check() {
                return;
            }
            tokio::time::sleep(POLL_INTERVAL).await;
        }
        panic!("{what} did not happen within {within:?}");
    }

    /// The daemon log text once `needle` appears, or the text at the deadline.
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

    /// The current daemon log text.
    pub fn log_text(&self) -> String {
        std::fs::read_to_string(self.log_dir().join("daemon.log")).unwrap_or_default()
    }

    /// The logs directory under the fixture data root.
    pub fn log_dir(&self) -> PathBuf {
        self.fixture.paths.logs.clone()
    }

    /// The queue key of one peer, for the ingress service's queue helpers.
    pub fn peer_key(&self, bot: &str, peer: &str) -> ConversationKey {
        self.key(bot, peer)
    }

    /// Start the production-shaped outbox worker for one bot.
    ///
    /// The worker parks on the outbox's own waker plus the safety tick and
    /// drains the bot; it is aborted by the caller at the end of the test.
    pub fn spawn_outbox_worker(&self, bot: &str) -> tokio::task::JoinHandle<()> {
        let outbox = Arc::clone(&self.outbox);
        let key = BotKey {
            channel_id: ProtoChannelId::new(CHANNEL),
            bot_id: ProtoBotId::new(bot),
        };
        tokio::spawn(async move {
            let wake = outbox.waker();
            loop {
                tokio::select! {
                    () = wake.notified() => {}
                    () = tokio::time::sleep(Duration::from_secs(1)) => {}
                }
                let _ = outbox.drain_bot(&key, 0).await;
            }
        })
    }

    /// Every outbox status, oldest first.
    pub fn outbox_statuses(&self) -> Vec<String> {
        self.query_strings("SELECT status FROM channel_outbox ORDER BY created_at, part_no")
    }

    fn query_strings(&self, sql: &str) -> Vec<String> {
        self.fixture
            .index
            .with_connection(|conn| {
                let mut statement = conn.prepare(sql)?;
                let rows = statement.query_map([], |row| row.get::<_, String>(0))?;
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("query the fixture index")
    }
}

/// The target one fixture bot points at.
fn target(bot: &str, agent_id: AgentId, workspace_id: WorkspaceId) -> BotTarget {
    BotTarget {
        channel_id: ProtoChannelId::new(CHANNEL),
        bot_id: ProtoBotId::new(bot),
        agent_id,
        workspace_id,
        preset_id: None,
        app_identity: format!("feishu:app-{bot}"),
    }
}

fn settings_for(target: &BotTarget) -> BotSettings {
    BotSettings {
        key: BotKey {
            channel_id: target.channel_id.clone(),
            bot_id: target.bot_id.clone(),
        },
        enabled: true,
        target: target.clone(),
        credential: BotCredential::Feishu {
            app_id: format!("app-{}", target.bot_id),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!("keychain:channel-feishu-{}", target.bot_id),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}
