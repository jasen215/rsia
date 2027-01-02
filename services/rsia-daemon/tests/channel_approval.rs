//! Channel approval delivery, tokens, and the pending cap (spec 45.3).

#![cfg(unix)]

// The shared fixtures are compiled whole; each test binary uses a subset.
mod support;

use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use rsia_channel::{
    ApprovalCard, ApprovalCardTone, BotTarget, ChannelAdapter, ChannelCapabilities, ChannelError,
    ChannelId, InboundIngress, ListenerHealth, OutboundDraft, OutboundPart, PartFormat,
    SendFailure, SentPart,
};
use rsia_core::config::BotCredential;
use rsia_core::tools::policy::{
    ApprovalDenyReason, ApprovalNotice, ApprovalOutcome, ApprovalRequest, ApprovalRequestMeta,
    ApprovalResolution, ApprovalRoute, ApprovalSender, ApprovalSuggestion, ChannelApprovalDelivery,
    PolicyClock, RouteError,
};

use rsia_core::tools::output::default_policy;
use rsia_core::turn::AbortCell;
use rsia_core::turn::Clock;
use rsia_daemon::approval::DaemonApprovalSender;
use rsia_daemon::channel::approval::{CANCELLED_BODY, ChannelApprovalService, EXPIRED_BODY};
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::outbox::OutboxService;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::{DAEMON_PROTOCOL_VERSION, DaemonLog};
use rsia_protocol::{
    AgentId, ApprovalAction, ApprovalDecidedBy, ApprovalDecidedPayload, ApprovalDecision,
    ApprovalDisplayView, ApprovalId, ApprovalKind, ApprovalRequestedPayload, ApprovalStatus,
    BindingId, BindingStatus, BotId, ChannelDomain, ContentBlock, ContextForm, ConversationKey,
    GroupToolProfile, MemberRole, MemberState, MemoryInjection, PartId, PeerId as ProtoPeerId,
    PermissionMatcherView, SessionEvent, SessionId, SessionMessage, TargetKind, Timestamp,
    ToolCallId, TurnId, WorkspaceId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{
    ChannelBindingRow, ChannelConversationRow, ChannelInboundRow, ChannelMemberRow, InboundOutcome,
};
use tempfile::TempDir;
use tokio::task::JoinHandle;

use rsia_core::EventStore;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::permissions::{EffectiveRoots, PathAccess};
use rsia_core::permissions::{PermissionMatcher, PermissionScope as CoreScope};
use rsia_core::tools::fs::{
    FS_READ_ID, FsRoots, FsToolConfig, FsToolProvider, ReadRecord, ReadRecordStore, ReadStoreError,
    SinkError, WriteLease, WriteLocks,
};
use rsia_core::tools::policy::ToolDispatch;
use rsia_daemon::channel::commands::{ControlCommand, EXPIRED_REPLY, OWNER_ONLY_REPLY};
use rsia_daemon::{Handler, RequestMeta};
use rsia_extension::tool::output::{RedactionMode, RedactionPolicy, SourceKind};
use rsia_extension::{CallCtx, CancelToken, Limits, SeamFuture, ToolCall, ToolResult};
use rsia_protocol::RootMode;
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;
use support::delegating::{DelegatingProvider, args};

const CHANNEL: &str = "feishu";
const START: i64 = 1_793_232_000_000;
const OWNER: &str = "ou_owner";
const GROUP: &str = "oc_group";

/// `(target_kind, target_id, thread_id, turn_id, body, reply_to)`.
type StoredOutboxRow = (
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    Option<String>,
);

fn channel() -> ChannelId {
    ChannelId::new(CHANNEL)
}

/// The `/approve` token one stored prompt carries.
fn token_of(row: &StoredOutboxRow) -> String {
    row.4
        .split("/approve ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the prompt names a token")
        .to_string()
}

fn bot_key(bot: &str) -> BotKey {
    BotKey {
        channel_id: channel(),
        bot_id: BotId::new(bot),
    }
}

fn direct_key(peer: &str) -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: ProtoPeerId::new(peer),
        thread_id: None,
    }
}

fn group_key() -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: ProtoPeerId::new(GROUP),
        thread_id: None,
    }
}

fn group_key_of(target: &str) -> ConversationKey {
    ConversationKey {
        target_id: ProtoPeerId::new(target),
        ..group_key()
    }
}

struct TestClock(AtomicI64);

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

#[derive(Default)]
struct StubLookup {
    settings: Mutex<Vec<BotSettings>>,
    adapter: Mutex<Option<Arc<dyn ChannelAdapter>>>,
}

impl StubLookup {
    fn set_adapter(&self, adapter: Arc<dyn ChannelAdapter>) {
        *self.adapter.lock().unwrap_or_else(PoisonError::into_inner) = Some(adapter);
    }
}

impl AdapterLookup for StubLookup {
    fn adapter(&self, _key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        self.adapter
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|settings| &settings.key == key)
            .cloned()
            .map(Arc::new)
    }

    fn keys(&self) -> Vec<BotKey> {
        vec![bot_key("pa")]
    }
}

/// An adapter that renders every approval as a card and records what it saw.
struct CardAdapter {
    cards: Mutex<Vec<ApprovalCard>>,
    updates: Mutex<Vec<(String, OutboundPart)>>,
    edit_result: AtomicBool,
}

impl Default for CardAdapter {
    fn default() -> Self {
        Self {
            cards: Mutex::new(Vec::new()),
            updates: Mutex::new(Vec::new()),
            edit_result: AtomicBool::new(true),
        }
    }
}

impl CardAdapter {
    fn cards(&self) -> Vec<ApprovalCard> {
        self.cards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn updates(&self) -> Vec<(String, OutboundPart)> {
        self.updates
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set_edit_result(&self, ok: bool) {
        self.edit_result.store(ok, Ordering::SeqCst);
    }
}

impl ChannelAdapter for CardAdapter {
    fn id(&self) -> ChannelId {
        channel()
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: true,
            supports_ack_reaction: false,
            supports_message_edit: true,
        }
    }

    fn start(&self, _ingress: Arc<dyn InboundIngress>) -> SeamFuture<'_, Result<(), ChannelError>> {
        Box::pin(async { Ok(()) })
    }

    fn stop(&self) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }

    fn render(&self, _draft: &OutboundDraft) -> Result<Vec<OutboundPart>, ChannelError> {
        Ok(Vec::new())
    }

    fn render_approval(&self, card: &ApprovalCard) -> OutboundPart {
        self.cards
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(card.clone());
        OutboundPart {
            part_no: 1,
            text: rsia_channel::feishu::card::approval_card_json(card),
            plain_text: card.text.clone(),
            format: PartFormat::Card,
        }
    }

    fn send(
        &self,
        _key: &ConversationKey,
        _part: &OutboundPart,
        _reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        Box::pin(async {
            Ok(SentPart {
                platform_message_id: Some("om_card".to_string()),
            })
        })
    }

    fn update_message(
        &self,
        _key: &ConversationKey,
        platform_message_id: &str,
        part: &OutboundPart,
    ) -> SeamFuture<'_, bool> {
        let id = platform_message_id.to_string();
        let part = part.clone();
        Box::pin(async move {
            let ok = self.edit_result.load(Ordering::SeqCst);
            if ok {
                self.updates
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((id, part));
            }
            ok
        })
    }

    fn add_reaction(
        &self,
        _key: &ConversationKey,
        _platform_message_id: &str,
        _emoji: &str,
    ) -> SeamFuture<'_, Result<Option<String>, ChannelError>> {
        Box::pin(async { Ok(None) })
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
        ListenerHealth::Unknown
    }
}

fn settings() -> BotSettings {
    BotSettings {
        key: bot_key("pa"),
        enabled: true,
        target: BotTarget {
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            preset_id: None,
            app_identity: "feishu:app".to_string(),
        },
        credential: BotCredential::Feishu {
            app_id: "app".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: "keychain:channel-feishu-pa".to_string(),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

struct Harness {
    _root: TempDir,
    index: Arc<SqliteIndex>,
    service: Arc<ChannelApprovalService>,
    log: Arc<DaemonLog>,
    lookup: Arc<StubLookup>,
    session: SessionId,
}

impl Harness {
    fn new() -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-approval-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock: Arc<dyn Clock> = Arc::new(TestClock(AtomicI64::new(START)));
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let lookup = Arc::new(StubLookup::default());
        lookup
            .settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(settings());
        let drafts = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&log),
        ));
        let outbox = Arc::new(OutboxService::new(
            Arc::clone(&index),
            Arc::clone(&clock),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            drafts,
        ));
        let service = ChannelApprovalService::new(
            Arc::clone(&index),
            outbox,
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
        );
        let session = SessionId::new();
        Self {
            _root: root,
            index,
            service,
            log,
            lookup,
            session,
        }
    }

    fn seed_direct(&self) {
        self.seed_conversation(&direct_key("ou_a"), TargetKind::Direct, BindingId::new());
    }

    fn seed_group(&self, binding_id: BindingId) {
        self.seed_conversation(&group_key(), TargetKind::Group, binding_id);
    }

    fn seed_conversation(&self, key: &ConversationKey, kind: TargetKind, binding_id: BindingId) {
        self.index
            .channel_upsert_conversation(&ChannelConversationRow {
                channel_id: key.channel_id.clone(),
                bot_id: key.bot_id.clone(),
                target_kind: kind,
                target_id: key.target_id.clone(),
                thread_id: None,
                binding_id,
                session_id: self.session,
                last_turn_id: None,
                updated_at: Timestamp::from_millis(START),
            })
            .expect("conversation row");
    }

    fn seed_binding(&self, kind: TargetKind, target: &str) -> BindingId {
        let binding_id = BindingId::new();
        self.index
            .channel_insert_binding(&ChannelBindingRow {
                binding_id,
                channel_id: channel(),
                bot_id: BotId::new("pa"),
                target_kind: kind,
                target_id: ProtoPeerId::new(target),
                label: None,
                status: BindingStatus::Normal,
                memory_injection: MemoryInjection::On,
                tool_profile: GroupToolProfile::Inherit,
                shared_root: None,
                paired_at: Timestamp::from_millis(START),
                updated_at: Timestamp::from_millis(START),
            })
            .expect("binding row");
        binding_id
    }

    fn seed_owner(&self, binding_id: BindingId) {
        self.index
            .channel_insert_member(&ChannelMemberRow {
                binding_id,
                peer_id: ProtoPeerId::new(OWNER),
                role: MemberRole::Owner,
                state: MemberState::Active,
                display: None,
                added_at: Timestamp::from_millis(START),
            })
            .expect("owner row");
    }

    fn seed_inbound(&self, anchor: &str) {
        self.index
            .channel_inbound_insert(&ChannelInboundRow {
                channel_id: channel(),
                bot_id: BotId::new("pa"),
                external_id: anchor.to_string(),
                sender_id: ProtoPeerId::new(GROUP),
                target_kind: TargetKind::Group,
                target_id: ProtoPeerId::new(GROUP),
                thread_id: None,
                platform_message_id: anchor.to_string(),
                session_id: Some(self.session),
                received_at: Timestamp::from_millis(START),
                outcome: InboundOutcome::Accepted,
            })
            .expect("inbound row");
    }

    fn rows(&self) -> Vec<StoredOutboxRow> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare(
                    "SELECT target_kind, target_id, thread_id, turn_id, body, reply_to \
                         FROM channel_outbox ORDER BY created_at, rowid",
                )
                .expect("outbox select");
            let rows = statement
                .query_map([], |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                })
                .expect("outbox rows");
            rows.collect::<Result<Vec<_>, _>>().expect("decode rows")
        })
    }

    /// Every stored outbox row's part id, in row order.
    fn outbox_parts(&self) -> Vec<PartId> {
        let raw: Vec<String> = self
            .index
            .with_connection(|conn| {
                let mut statement = conn
                    .prepare("SELECT part_id FROM channel_outbox ORDER BY created_at, rowid")
                    .expect("outbox select");
                let rows = statement
                    .query_map([], |row| row.get::<_, String>(0))
                    .expect("outbox rows");
                rows.collect::<Result<Vec<_>, _>>()
            })
            .expect("outbox part ids");
        raw.into_iter()
            .map(|text| PartId::parse(&text).expect("a stored part id"))
            .collect()
    }

    /// Mark one prompt row delivered under a fixed platform message id.
    fn mark_delivered(&self, part: PartId) {
        self.index
            .channel_outbox_delivered(part, "om_card", Timestamp::from_millis(START))
            .expect("the prompt is delivered");
    }

    /// `(format, plain_body, body)` for every stored outbox row, in row order.
    fn outbox_formats(&self) -> Vec<(String, Option<String>, String)> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare(
                    "SELECT format, plain_body, body FROM channel_outbox \
                     ORDER BY created_at, rowid",
                )
                .expect("outbox select");
            let rows = statement
                .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
                .expect("outbox rows");
            rows.collect::<Result<Vec<_>, _>>().expect("decode rows")
        })
    }
}

fn approval_id(marker: char) -> ApprovalId {
    let text = format!("01ARZ3NDEKTSV4RRFFQ69G5FA{marker}");
    ApprovalId::parse(&text).expect("fixture approval id")
}

fn payload(id: ApprovalId) -> ApprovalRequestedPayload {
    ApprovalRequestedPayload {
        approval_id: id,
        kind: ApprovalKind::Tool,
        turn_id: TurnId::new(),
        summary: "write /Users/x/secret".to_string(),
        deadline: Timestamp::from_millis(START + 300_000),
        tool_id: Some("fs.write".to_string()),
        tool_call_id: None,
        origin_session_id: None,
        task_id: None,
        suggestions: Vec::new(),
        can_remember: Some(true),
        can_remember_session: None,
        display: Some(ApprovalDisplayView {
            action: ApprovalAction::WriteFile,
            target: "/Users/x/secret".to_string(),
        }),
        execution: None,
        request_digest: None,
        snapshot_id: None,
        policy_epoch: None,
        surface: None,
    }
}

fn channel_route(key: &ConversationKey) -> ApprovalRoute {
    ApprovalRoute::channel(key)
}

#[test]
fn channel_approval_tokens_are_four_chars_and_grow_to_six_on_collision() {
    let harness = Harness::new();
    harness.seed_direct();

    let first = approval_id('V');
    let second = approval_id('W');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(first))
        .expect("first request");
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(second))
        .expect("second request");

    let first_token = harness
        .service
        .resolve_token(harness.session, "arz3")
        .expect("first token");
    let second_token = harness
        .service
        .resolve_token(harness.session, "arz3nd")
        .expect("second token grows to six");
    assert_eq!(first_token, first);
    assert_eq!(second_token, second);
}

#[test]
fn fifth_pending_request_is_refused() {
    let harness = Harness::new();
    harness.seed_direct();
    let route = channel_route(&direct_key("ou_a"));
    for (index, marker) in ['A', 'B', 'C', 'D'].into_iter().enumerate() {
        let id = approval_id(marker);
        harness
            .service
            .request(&route, &payload(id))
            .unwrap_or_else(|_| panic!("request {index} succeeds"));
    }
    let error = harness
        .service
        .request(&route, &payload(approval_id('E')))
        .expect_err("the fifth request is refused");
    assert_eq!(error, rsia_core::tools::policy::RouteError::SendFailed);

    harness.log.flush();
    let text =
        std::fs::read_to_string(harness._root.path().join("logs/daemon.log")).expect("daemon log");
    assert!(text.contains("channel.approval.cap"), "{text}");
}

#[test]
fn channel_approval_group_prefers_the_owner_dm() {
    let harness = Harness::new();
    let group_binding = harness.seed_binding(TargetKind::Group, GROUP);
    harness.seed_owner(group_binding);
    harness.seed_group(group_binding);
    let _owner_dm_binding = harness.seed_binding(TargetKind::Direct, OWNER);
    harness.seed_inbound("om_group");

    harness
        .service
        .request(&channel_route(&group_key()), &payload(approval_id('V')))
        .expect("group request");

    let rows = harness.rows();
    assert_eq!(rows.len(), 1);
    let (kind, target, _thread, turn, body, reply_to) = &rows[0];
    assert_eq!(kind, "direct");
    assert_eq!(target, OWNER);
    assert_eq!(turn, &None, "approval notices carry no turn id");
    assert!(body.contains("write_file /Users/x/secret"));
    assert!(!body.contains("Owner"));
    assert_eq!(reply_to, &None, "a DM prompt has no group anchor");
}

#[test]
fn four_parallel_tokens_are_unique() {
    let harness = Harness::new();
    harness.seed_direct();
    let route = channel_route(&direct_key("ou_a"));
    let mut handles = Vec::new();
    for marker in ['A', 'B', 'C', 'D'] {
        let service = Arc::clone(&harness.service);
        let route = route.clone();
        handles.push(std::thread::spawn(move || {
            service
                .request(&route, &payload(approval_id(marker)))
                .expect("concurrent request");
        }));
    }
    for handle in handles {
        handle.join().expect("the worker did not panic");
    }

    let harness = harness;
    let mut tokens = std::collections::BTreeSet::new();
    for row in harness.rows() {
        let body = row.4;
        let token = body
            .split("/approve ")
            .nth(1)
            .and_then(|rest| rest.split_whitespace().next())
            .expect("every prompt names a token");
        tokens.insert(token.to_string());
    }
    assert_eq!(tokens.len(), 4, "each approval gets its own token");
}

#[test]
fn channel_approval_group_without_an_owner_dm_shows_action_but_hides_target_and_summary() {
    let harness = Harness::new();
    let group_binding = harness.seed_binding(TargetKind::Group, GROUP);
    harness.seed_owner(group_binding);
    harness.seed_group(group_binding);

    harness
        .service
        .request(&channel_route(&group_key()), &payload(approval_id('V')))
        .expect("group request");

    let rows = harness.rows();
    assert_eq!(rows[0].0, "group");
    assert_eq!(rows[0].1, GROUP);
    let body = &rows[0].4;
    assert!(body.contains("Owner"));
    assert!(body.contains("write_file"));
    assert!(!body.contains("/Users/"));
    assert!(!body.contains("secret"));
}

#[test]
fn channel_approval_two_sessions_on_one_owner_dm_get_distinct_tokens() {
    let harness = Harness::new();
    let _owner_dm = harness.seed_binding(TargetKind::Direct, OWNER);

    let first = harness.seed_binding(TargetKind::Group, GROUP);
    harness.seed_owner(first);
    harness.seed_group(first);

    let second = harness.seed_binding(TargetKind::Group, "oc_group2");
    harness.seed_owner(second);
    let second_session = SessionId::new();
    harness
        .index
        .channel_upsert_conversation(&ChannelConversationRow {
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: ProtoPeerId::new("oc_group2"),
            thread_id: None,
            binding_id: second,
            session_id: second_session,
            last_turn_id: None,
            updated_at: Timestamp::from_millis(START),
        })
        .expect("the second conversation");

    // The same approval id names both requests, and both prompts go to the same
    // Owner DM. The token grows until it is unique across that destination, so
    // the Owner can answer either prompt.
    let shared = approval_id('C');
    harness
        .service
        .request(&channel_route(&group_key()), &payload(shared))
        .expect("the first request is delivered");
    harness
        .service
        .request(&channel_route(&group_key_of("oc_group2")), &payload(shared))
        .expect("the second request is delivered");
    let rows = harness.rows();
    assert_eq!(rows.len(), 2);
    let first_token = token_of(&rows[0]);
    let second_token = token_of(&rows[1]);
    assert_ne!(
        first_token, second_token,
        "two sessions sharing one Owner DM get distinct tokens"
    );
    assert_eq!(
        harness
            .service
            .resolve_token_in_conversation(&direct_key(OWNER), &first_token),
        Some((harness.session, shared)),
        "the first token resolves to the first group session"
    );
    assert_eq!(
        harness
            .service
            .resolve_token_in_conversation(&direct_key(OWNER), &second_token),
        Some((second_session, shared)),
        "the second token resolves to the second group session"
    );

    // A later approval in the first session is also distinct.
    let unique = approval_id('D');
    harness
        .service
        .request(&channel_route(&group_key()), &payload(unique))
        .expect("the unique request is delivered");
    let unique_token = token_of(harness.rows().last().expect("the newest prompt"));
    assert_ne!(
        unique_token, first_token,
        "the mint never reuses a live token"
    );
    assert_eq!(
        harness
            .service
            .resolve_token_in_conversation(&direct_key(OWNER), &unique_token),
        Some((harness.session, unique)),
        "an unambiguous token resolves to its owning session"
    );
}

#[test]
fn channel_approval_sender_delivers_a_channel_route_through_the_service() {
    let harness = Harness::new();
    harness.seed_direct();
    let connections = Arc::new(rsia_daemon::connection::ConnectionSenders::new());
    let router = Arc::new(rsia_core::tools::policy::ApprovalRouter::new());
    let log = Arc::new(DaemonLog::open(&harness._root.path().join("logs")).expect("log"));
    let sender = DaemonApprovalSender::new(connections, router, DAEMON_PROTOCOL_VERSION, log)
        .with_channel_delivery(Arc::clone(&harness.service) as Arc<dyn ChannelApprovalDelivery>);

    let id = approval_id('V');
    sender
        .send_requested(
            rsia_core::tools::policy::ApprovalNotice {
                session_id: harness.session,
                seq: 1,
                created_at: Timestamp::from_millis(START),
            },
            &channel_route(&direct_key("ou_a")),
            &payload(id),
        )
        .expect("channel delivery");

    let rows = harness.rows();
    assert_eq!(rows.len(), 1);
    assert!(rows[0].4.contains("/approve "));

    sender.send_decided(
        rsia_core::tools::policy::ApprovalNotice {
            session_id: harness.session,
            seq: 1,
            created_at: Timestamp::from_millis(START),
        },
        &channel_route(&direct_key("ou_a")),
        &ApprovalDecidedPayload {
            approval_id: id,
            decision: ApprovalDecision::Deny,
            decided_by: ApprovalDecidedBy::System,
            terminal_reason: None,
        },
    );
    let rows = harness.rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].4, EXPIRED_BODY);
}

#[test]
fn a_taken_decision_forgets_the_token_and_closes_the_prompt() {
    let harness = Harness::new();
    harness.seed_direct();
    let id = approval_id('V');
    let route = channel_route(&direct_key("ou_a"));
    harness
        .service
        .request(&route, &payload(id))
        .expect("request");

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    assert!(
        harness
            .service
            .resolve_token(harness.session, "arz3")
            .is_none()
    );
    let rows = harness.rows();
    assert_eq!(rows.last().expect("decision row").4, "Allowed");
}

async fn wait_for_len(mut len: impl FnMut() -> usize, count: usize) {
    for _ in 0..200 {
        if len() >= count {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("expected {count} card updates, saw {}", len());
}

async fn wait_for_updates(adapter: &CardAdapter, count: usize) {
    wait_for_len(|| adapter.updates().len(), count).await;
}

#[tokio::test]
async fn an_allowed_decision_edits_the_delivered_card() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");
    let part = harness.outbox_parts()[0];
    harness.mark_delivered(part);

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    wait_for_updates(&adapter, 1).await;

    let updates = adapter.updates();
    assert_eq!(updates[0].0, "om_card");
    let value: serde_json::Value = serde_json::from_str(&updates[0].1.text).expect("card json");
    assert_eq!(value["header"]["template"], "green");
    let elements = value["body"]["elements"].as_array().expect("elements");
    assert_eq!(elements.len(), 1);
    assert!(
        elements[0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("Allowed")
    );
    assert_eq!(harness.rows().len(), 1, "no result text is appended");
}

#[tokio::test]
async fn a_denied_decision_edits_the_card_red() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Denied, "Denied");
    wait_for_updates(&adapter, 1).await;

    let value: serde_json::Value =
        serde_json::from_str(&adapter.updates()[0].1.text).expect("card json");
    assert_eq!(value["header"]["template"], "red");
    assert!(
        value["body"]["elements"][0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("Denied")
    );
}

#[tokio::test]
async fn a_rejected_edit_appends_the_fallback_text() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    adapter.set_edit_result(false);
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");

    for _ in 0..200 {
        if harness.rows().len() == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let rows = harness.rows();
    assert_eq!(rows.len(), 2, "the fallback text is appended");
    assert_eq!(rows[1].4, "Allowed");
    harness.log.flush();
    let log =
        std::fs::read_to_string(harness._root.path().join("logs/daemon.log")).expect("daemon log");
    assert!(log.contains("channel.approval.card_update_failed"), "{log}");
    assert!(log.contains("reason=rejected"), "{log}");
}

#[tokio::test]
async fn an_undelivered_prompt_falls_back_to_text() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    let rows = harness.rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].4, "Allowed");
    assert!(adapter.updates().is_empty());
    harness.log.flush();
    let log =
        std::fs::read_to_string(harness._root.path().join("logs/daemon.log")).expect("daemon log");
    assert!(log.contains("reason=not_delivered"), "{log}");
}

#[tokio::test]
async fn a_plain_row_never_edits() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");
    harness
        .index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE channel_outbox SET format = 'plain' WHERE format = 'card'",
                [],
            )
        })
        .expect("the row changes to plain");

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    assert_eq!(harness.rows().len(), 2);
    assert!(adapter.updates().is_empty());
}

#[tokio::test]
async fn a_taken_record_cannot_be_taken_twice() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    let record = harness
        .service
        .take_decision(harness.session, id)
        .expect("the first take wins");
    assert!(harness.service.take_decision(harness.session, id).is_none());
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    wait_for_updates(&adapter, 1).await;
    assert_eq!(adapter.updates().len(), 1);
}

#[tokio::test]
async fn decided_by_user_closes_the_card_as_expired() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    let route = channel_route(&direct_key("ou_a"));
    harness
        .service
        .request(&route, &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    harness.service.decided(
        &route,
        &ApprovalDecidedPayload {
            approval_id: id,
            decision: ApprovalDecision::Allow,
            decided_by: ApprovalDecidedBy::User,
            terminal_reason: None,
        },
    );
    wait_for_updates(&adapter, 1).await;
    let value: serde_json::Value =
        serde_json::from_str(&adapter.updates()[0].1.text).expect("card json");
    assert_eq!(value["header"]["template"], "grey");
    assert!(
        value["body"]["elements"][0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("Already handled elsewhere")
    );
}

#[tokio::test]
async fn a_system_deny_closes_the_card_grey_as_expired() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    let route = channel_route(&direct_key("ou_a"));
    harness
        .service
        .request(&route, &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    harness.service.decided(
        &route,
        &ApprovalDecidedPayload {
            approval_id: id,
            decision: ApprovalDecision::Deny,
            decided_by: ApprovalDecidedBy::System,
            terminal_reason: None,
        },
    );
    wait_for_updates(&adapter, 1).await;
    let value: serde_json::Value =
        serde_json::from_str(&adapter.updates()[0].1.text).expect("card json");
    assert_eq!(value["header"]["template"], "grey");
    assert!(
        value["body"]["elements"][0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("expired")
    );
}

#[tokio::test]
async fn cancel_session_edits_every_delivered_card() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let route = channel_route(&direct_key("ou_a"));
    for marker in ['A', 'B'] {
        harness
            .service
            .request(&route, &payload(approval_id(marker)))
            .expect("the request is delivered");
    }
    for part in harness.outbox_parts() {
        harness.mark_delivered(part);
    }

    harness.service.cancel_session(
        harness.session,
        "The turn was stopped; the approval is void",
    );
    wait_for_updates(&adapter, 2).await;
    assert_eq!(harness.rows().len(), 2, "cards are edited, not text");
    for (_, part) in adapter.updates() {
        let value: serde_json::Value = serde_json::from_str(&part.text).expect("card json");
        assert_eq!(value["header"]["template"], "grey");
        assert!(
            value["body"]["elements"][0]["content"]
                .as_str()
                .expect("markdown content")
                .contains("The turn was stopped")
        );
    }
}

#[tokio::test]
async fn a_resolved_card_uses_the_redacted_body() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let secret = "sk-abcdefghijklmnop1234";
    let mut request = payload(approval_id('V'));
    request.display = Some(ApprovalDisplayView {
        action: ApprovalAction::WriteFile,
        target: format!("/tmp/{secret}"),
    });
    harness
        .service
        .request(&channel_route(&direct_key("ou_a")), &request)
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    let record = harness
        .service
        .take_decision(harness.session, request.approval_id)
        .expect("the record is still pending");
    harness
        .service
        .finish(record, ApprovalCardTone::Allowed, "Allowed");
    wait_for_updates(&adapter, 1).await;
    assert!(!adapter.updates()[0].1.text.contains(secret));
    harness.log.flush();
    let log =
        std::fs::read_to_string(harness._root.path().join("logs/daemon.log")).expect("daemon log");
    assert!(!log.contains(secret), "{log}");
}

#[test]
fn decided_without_a_runtime_falls_back_to_text() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    let id = approval_id('V');
    let route = channel_route(&direct_key("ou_a"));
    harness
        .service
        .request(&route, &payload(id))
        .expect("the request is delivered");
    harness.mark_delivered(harness.outbox_parts()[0]);

    harness.service.decided(
        &route,
        &ApprovalDecidedPayload {
            approval_id: id,
            decision: ApprovalDecision::Allow,
            decided_by: ApprovalDecidedBy::System,
            terminal_reason: None,
        },
    );
    let rows = harness.rows();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[1].4, "Allowed");
    assert!(adapter.updates().is_empty());
    harness.log.flush();
    let log =
        std::fs::read_to_string(harness._root.path().join("logs/daemon.log")).expect("daemon log");
    assert!(log.contains("reason=no_runtime"), "{log}");
}

#[test]
fn channel_approval_cancel_invalidates_every_pending_of_the_session() {
    let harness = Harness::new();
    harness.seed_direct();
    let route = channel_route(&direct_key("ou_a"));
    harness
        .service
        .request(&route, &payload(approval_id('A')))
        .expect("first");
    harness
        .service
        .request(&route, &payload(approval_id('B')))
        .expect("second");

    harness.service.cancel_session(
        harness.session,
        "The turn was stopped; the approval is void",
    );
    assert!(
        harness
            .service
            .resolve_token(harness.session, "arz3")
            .is_none()
    );
    let rows = harness.rows();
    assert_eq!(
        rows.last().expect("cancel row").4,
        "The turn was stopped; the approval is void"
    );
    assert_eq!(rows.len(), 3, "one prompt per approval plus one cancel");
}

// The 45.3 acceptance set drives the real ingress, broker, and channel
// delivery over the shared fixture, so every assertion is about the outbox and
// the approval outcome a peer would observe.

/// A policy clock that never reaches its deadline.
struct FrozenClock;

impl PolicyClock for FrozenClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(START)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(std::future::pending::<()>())
    }
}

/// A policy clock whose deadline is already due.
struct ImmediateClock;

impl PolicyClock for ImmediateClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(START)
    }

    fn sleep_until(&self, _deadline: Timestamp) -> SeamFuture<'_, ()> {
        Box::pin(async {})
    }
}

/// A delivery seam whose every request fails, as a degraded channel does.
struct FailingSender;

impl ApprovalSender for FailingSender {
    fn send_requested(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalRequestedPayload,
    ) -> Result<(), RouteError> {
        Err(RouteError::SendFailed)
    }

    fn send_decided(
        &self,
        _notice: ApprovalNotice,
        _route: &ApprovalRoute,
        _payload: &ApprovalDecidedPayload,
    ) {
    }
}

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn hang_turn() -> ScriptedTurn {
    ScriptedTurn::TextThenHang {
        chunks: vec!["thinking".to_string()],
    }
}

fn accepted(outcome: Result<rsia_channel::IngestOutcome, rsia_channel::ChannelError>) -> SessionId {
    match outcome.expect("the event is decided") {
        rsia_channel::IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the event was not accepted: {other:?}"),
    }
}

fn direct_route(peer: &str) -> ApprovalRoute {
    ApprovalRoute::channel(&direct_key(peer))
}

fn approval_request(
    harness: &IngressHarness,
    session: SessionId,
    route: ApprovalRoute,
    meta: ApprovalRequestMeta,
) -> ApprovalRequest {
    let binding = harness.binding_of(session);
    ApprovalRequest {
        approval_id: rsia_protocol::ApprovalId::new(),
        approval: None,
        history: rsia_core::tools::policy::ApprovalHistoryFacts::new(session),
        session_id: session,
        root_session: session,
        agent_id: binding.agent_id,
        turn_id: TurnId::new(),
        kind: rsia_protocol::ApprovalKind::Tool,
        tool_id: Some(rsia_extension::ToolId::new("shell.exec").expect("a static tool id")),
        tool_call_id: Some(ToolCallId::new()),
        summary: "run ls".to_string(),
        approval_timeout_ms: 60_000,
        turn_deadline: None,
        notice: ApprovalNotice {
            session_id: session,
            seq: 1,
            created_at: Timestamp::from_millis(START),
        },
        route,
        meta,
        display: None,
        cwd: std::path::PathBuf::from("/work"),
        session_key: None,
        execution: None,
    }
}

/// Register one channel-routed approval and spawn its wait.
async fn begin<C: PolicyClock + 'static>(
    harness: &IngressHarness,
    session: SessionId,
    route: ApprovalRoute,
    meta: ApprovalRequestMeta,
    clock: C,
) -> (ApprovalId, JoinHandle<ApprovalResolution>) {
    let request = approval_request(harness, session, route, meta);
    let broker = Arc::clone(harness.fixture.runtime.approvals.broker());
    let abort = Arc::new(AbortCell::new());
    let handle = tokio::spawn(async move { broker.request(request, &clock, abort.as_ref()).await });
    let approval_id = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(view) = harness
                .fixture
                .runtime
                .approvals
                .broker()
                .pending_views(session)
                .first()
            {
                return view.approval_id;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the approval registers");
    (approval_id, handle)
}

/// The token the newest prompt names.
fn last_prompt_token(harness: &IngressHarness) -> String {
    harness
        .outbox_bodies()
        .iter()
        .rev()
        .find_map(|body| {
            body.split("/approve ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next())
                .map(|token| {
                    token
                        .chars()
                        .take_while(char::is_ascii_alphanumeric)
                        .collect()
                })
        })
        .expect("a prompt names a token")
}

async fn answer(harness: &IngressHarness, text: &str, external_id: &str) {
    let outcome = harness
        .ingest(harness.text_event("pa", "alice", text, external_id))
        .await
        .expect("the command is decided");
    assert!(
        matches!(outcome, rsia_channel::IngestOutcome::Command { .. }),
        "an approval answer is a command, not a turn: {outcome:?}"
    );
}

fn seed_group(harness: &IngressHarness, session: SessionId) -> BindingId {
    let binding_id = BindingId::new();
    harness
        .index()
        .channel_insert_binding(&ChannelBindingRow {
            binding_id,
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: ProtoPeerId::new(GROUP),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(START),
            updated_at: Timestamp::from_millis(START),
        })
        .expect("group binding");
    harness
        .index()
        .channel_upsert_conversation(&ChannelConversationRow {
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: ProtoPeerId::new(GROUP),
            thread_id: None,
            binding_id,
            session_id: session,
            last_turn_id: None,
            updated_at: Timestamp::from_millis(START),
        })
        .expect("group conversation");
    binding_id
}

fn seed_member(harness: &IngressHarness, binding_id: BindingId, peer: &str, role: MemberRole) {
    harness
        .index()
        .channel_insert_member(&ChannelMemberRow {
            binding_id,
            peer_id: ProtoPeerId::new(peer),
            role,
            state: MemberState::Active,
            display: None,
            added_at: Timestamp::from_millis(START),
        })
        .expect("member row");
}

#[tokio::test]
async fn channel_approval_allows_and_runs() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-allow"))
            .await,
    );
    begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/approve {token}"), "evt-allow-1").await;

    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Allowed")
    );
    assert_eq!(
        harness
            .fixture
            .runtime
            .approvals
            .broker()
            .pending_count(session),
        0,
        "the answer released the pending approval"
    );
}

#[tokio::test]
async fn a_channel_turn_freezes_the_300_second_timeout() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-timeout-freeze"))
            .await,
    );

    assert_eq!(
        harness.fixture.runtime.context.approval_timeout_ms(session),
        300_000,
        "a channel turn freezes the bot's 300-second default"
    );
    assert_eq!(
        harness
            .fixture
            .runtime
            .context
            .approval_timeout_ms(harness.fixture.session),
        60_000,
        "a client-origin turn keeps the 60-second default"
    );
}

#[tokio::test]
async fn channel_approval_denies_and_continues() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-deny"))
            .await,
    );
    let (_, handle) = begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/deny {token}"), "evt-deny-1").await;

    let resolution = handle.await.expect("the waiter did not panic");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(resolution.user_reason(), None);
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Denied")
    );
}

#[tokio::test]
async fn a_channel_deny_with_a_reason_reaches_the_resolution() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-deny-reason"))
            .await,
    );
    let (_, handle) = begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    answer(
        &harness,
        &format!("/deny {token} do not delete this directory"),
        "evt-deny-reason-1",
    )
    .await;

    let resolution = handle.await.expect("the waiter did not panic");
    assert_eq!(
        resolution.outcome(),
        &ApprovalOutcome::Denied(ApprovalDenyReason::Denied)
    );
    assert_eq!(
        resolution.user_reason(),
        Some("do not delete this directory")
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Denied")
    );

    for event in harness.fixture.events() {
        let text = serde_json::to_string(&event.event).expect("serializable event");
        assert!(
            !text.contains("do not delete this directory"),
            "free text leaked into an event: {text}"
        );
        if let SessionEvent::Approval { status, reason, .. } = event.event
            && status == ApprovalStatus::Denied
        {
            assert_eq!(reason.as_deref(), Some("denied"));
        }
    }
}

#[tokio::test]
async fn channel_approval_times_out() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-timeout"))
            .await,
    );
    let request = approval_request(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
    );
    let outcome = harness
        .fixture
        .runtime
        .approvals
        .broker()
        .request(request, &ImmediateClock, &AbortCell::new())
        .await
        .into_parts()
        .0;

    assert_eq!(
        outcome,
        ApprovalOutcome::Denied(ApprovalDenyReason::Timeout)
    );
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body.contains("/approve ")),
        "the prompt was delivered before the deadline"
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(EXPIRED_BODY),
        "the system denial reaches the conversation as expired"
    );
}

#[tokio::test]
async fn degraded_channel_fails_closed() {
    let hub = rsia_daemon::ApprovalHub::new(
        Arc::new(rsia_core::tools::policy::ApprovalRouter::new()),
        Arc::new(FailingSender) as Arc<dyn ApprovalSender>,
    );
    let session = SessionId::new();
    let request = ApprovalRequest {
        approval_id: rsia_protocol::ApprovalId::new(),
        approval: None,
        history: rsia_core::tools::policy::ApprovalHistoryFacts::new(session),
        session_id: session,
        root_session: session,
        agent_id: AgentId::parse("agent-a").unwrap(),
        turn_id: TurnId::new(),
        kind: rsia_protocol::ApprovalKind::Tool,
        tool_id: Some(rsia_extension::ToolId::new("shell.exec").expect("a static tool id")),
        tool_call_id: Some(ToolCallId::new()),
        summary: "run ls".to_string(),
        approval_timeout_ms: 60_000,
        turn_deadline: None,
        notice: ApprovalNotice {
            session_id: session,
            seq: 1,
            created_at: Timestamp::from_millis(START),
        },
        route: direct_route("alice"),
        meta: ApprovalRequestMeta::default(),
        display: None,
        cwd: std::path::PathBuf::from("/work"),
        session_key: None,
        execution: None,
    };
    let outcome = hub
        .broker()
        .request(request, &FrozenClock, &AbortCell::new())
        .await
        .into_parts()
        .0;
    assert_eq!(
        outcome,
        ApprovalOutcome::Denied(ApprovalDenyReason::RouteFailed)
    );
}

#[tokio::test]
async fn client_and_channel_first_answer_wins() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-first"))
            .await,
    );
    let (approval_id, handle) = begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    let conn = harness.fixture.conn_for(session);
    harness
        .fixture
        .client_capabilities_handler()
        .handle(
            serde_json::json!({ "accepts": ["approval"] }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the connection accepts approvals");
    harness
        .fixture
        .approval_respond_handler()
        .handle(
            serde_json::json!({ "approval_id": approval_id, "decision": "allow" }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect("the client answer is accepted");

    let outcome = handle
        .await
        .expect("the waiter did not panic")
        .into_parts()
        .0;
    assert!(matches!(outcome, ApprovalOutcome::Allowed { .. }));
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body == "Already handled elsewhere"),
        "the channel learns the client answered"
    );

    answer(&harness, &format!("/approve {token}"), "evt-first-2").await;
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(EXPIRED_REPLY)
    );
}

#[tokio::test]
async fn group_member_approve_is_ignored() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-group"))
            .await,
    );
    let binding_id = seed_group(&harness, session);
    seed_member(&harness, binding_id, OWNER, MemberRole::Owner);
    seed_member(&harness, binding_id, "bob", MemberRole::Member);
    let (_, handle) = begin(
        &harness,
        session,
        ApprovalRoute::channel(&group_key()),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);
    let member = ProtoPeerId::new("bob");

    for _ in 0..2 {
        let addressed = harness
            .service
            .execute_command_in(
                ControlCommand::Approve {
                    token: token.clone(),
                },
                &group_key(),
                &member,
                None,
            )
            .await
            .expect("the member command is decided");
        assert_eq!(addressed, Some(session));
    }
    let hints = harness
        .outbox_bodies()
        .iter()
        .filter(|body| *body == OWNER_ONLY_REPLY)
        .count();
    assert_eq!(hints, 1, "the hint is rate-limited to once per minute");
    assert!(
        harness.approval.resolve_token(session, &token).is_some(),
        "the approval stays pending"
    );
    assert_eq!(
        harness
            .fixture
            .runtime
            .approvals
            .broker()
            .pending_count(session),
        1
    );

    let owner = ProtoPeerId::new(OWNER);
    harness
        .service
        .execute_command_in(
            ControlCommand::Approve { token },
            &group_key(),
            &owner,
            None,
        )
        .await
        .expect("the owner command is decided");
    let outcome = handle
        .await
        .expect("the waiter did not panic")
        .into_parts()
        .0;
    assert!(matches!(outcome, ApprovalOutcome::Allowed { .. }));
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Allowed")
    );
}

#[tokio::test]
async fn always_writes_a_project_rule() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-always"))
            .await,
    );
    let meta = ApprovalRequestMeta {
        rememberable: true,
        rule_resolvable: true,
        session_rememberable: true,
        suggestions: vec![ApprovalSuggestion {
            scope: CoreScope::Project,
            matcher: PermissionMatcher::CommandPrefix {
                argv: vec!["ls".to_string()],
            },
            summary: "always allow ls (this project)".to_string(),
        }],
    };
    let (_, handle) = begin(&harness, session, direct_route("alice"), meta, FrozenClock).await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/always {token}"), "evt-always-1").await;

    let outcome = handle
        .await
        .expect("the waiter did not panic")
        .into_parts()
        .0;
    match outcome {
        ApprovalOutcome::Allowed { grant } => {
            assert!(grant.remember, "always answers with remember=true");
        }
        other => panic!("expected an allow, got {other:?}"),
    }
    let (_, rules) = harness.fixture.runtime.permissions.list(
        Some(harness.fixture.workspace.clone()),
        Some(rsia_protocol::PermissionScope::Project),
        &[],
    );
    assert!(
        rules.iter().any(|rule| matches!(
            &rule.matcher,
            PermissionMatcherView::CommandPrefix { argv } if argv == &["ls"]
        )),
        "the project rule was stored: {rules:?}"
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Allowed")
    );
    harness.fixture.runtime.log.flush();
    let log = std::fs::read_to_string(harness.fixture.runtime.log.path()).expect("daemon log");
    assert!(
        log.contains("approval.audit event=decided")
            && log.contains("decision=allow scope=project")
            && log.contains("channel=feishu")
            && log.contains("peer_hash="),
        "the channel answer is audited with attribution: {log}"
    );
    let approvals: Vec<_> = harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("the session log")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                suggestions,
                ..
            } => Some((approval_id, status, suggestions)),
            _ => None,
        })
        .collect();
    assert_eq!(approvals.len(), 1, "{approvals:?}");
    assert_eq!(approvals[0].1, ApprovalStatus::Approved);
    assert_eq!(
        approvals[0].2,
        vec![PermissionMatcherView::CommandPrefix {
            argv: vec!["ls".to_owned()]
        }]
    );
    assert!(
        log.contains(&format!("approval={}", approvals[0].0)),
        "{log}"
    );
    assert!(log.contains("key=-"), "{log}");
    assert!(
        harness
            .fixture
            .runtime
            .approvals
            .broker()
            .pending_meta(
                rsia_core::tools::policy::Responder {
                    session_id: session,
                    agent_id: harness.fixture.agent.clone(),
                },
                approvals[0].0,
            )
            .is_none(),
        "the answer drains the pending record"
    );
}

#[tokio::test]
async fn a_channel_approve_carries_suggestions_and_a_deny_carries_none() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-channel-suggest"))
            .await,
    );
    let meta = ApprovalRequestMeta {
        rememberable: true,
        rule_resolvable: true,
        session_rememberable: true,
        suggestions: vec![ApprovalSuggestion {
            scope: CoreScope::Project,
            matcher: PermissionMatcher::CommandPrefix {
                argv: vec!["ls".to_string()],
            },
            summary: "always allow ls (this project)".to_string(),
        }],
    };
    let (approval_id, handle) = begin(
        &harness,
        session,
        direct_route("alice"),
        meta.clone(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);
    answer(
        &harness,
        &format!("/approve {token}"),
        "evt-channel-suggest-1",
    )
    .await;
    let outcome = handle.await.expect("the waiter did not panic");
    assert!(matches!(outcome.outcome(), ApprovalOutcome::Allowed { .. }));
    let events: Vec<_> = harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("the session log")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                suggestions,
                ..
            } => Some((approval_id, status, suggestions)),
            _ => None,
        })
        .collect();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].0, approval_id);
    assert_eq!(events[0].1, ApprovalStatus::Approved);
    assert_eq!(
        events[0].2,
        vec![PermissionMatcherView::CommandPrefix {
            argv: vec!["ls".to_owned()]
        }]
    );
    assert!(
        harness
            .fixture
            .runtime
            .approvals
            .broker()
            .pending_meta(
                rsia_core::tools::policy::Responder {
                    session_id: session,
                    agent_id: harness.fixture.agent.clone(),
                },
                approval_id,
            )
            .is_none(),
        "no second pending_meta lookup is needed after the answer"
    );

    let second = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello again", "evt-channel-deny"))
            .await,
    );
    let (deny_id, handle) = begin(&harness, second, direct_route("alice"), meta, FrozenClock).await;
    let token = last_prompt_token(&harness);
    answer(&harness, &format!("/deny {token}"), "evt-channel-deny-1").await;
    let outcome = handle.await.expect("the waiter did not panic");
    assert!(matches!(outcome.outcome(), ApprovalOutcome::Denied(_)));
    let events: Vec<_> = harness
        .fixture
        .store
        .read_from(second, 0, 4096)
        .expect("the session log")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Approval {
                approval_id,
                status,
                suggestions,
                ..
            } => Some((approval_id, status, suggestions)),
            _ => None,
        })
        .collect();
    let denied = events.last().expect("the deny event");
    assert_eq!(denied.0, deny_id);
    assert_eq!(denied.1, ApprovalStatus::Denied);
    assert!(denied.2.is_empty(), "{events:?}");
}

#[tokio::test]
async fn approval_text_never_enters_the_session() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-history"))
            .await,
    );
    begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/approve {token}"), "evt-history-1").await;

    harness
        .wait_until("the turn ends", || {
            harness
                .fixture
                .store
                .read_from(session, 0, 4096)
                .expect("read the session log")
                .iter()
                .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        })
        .await;
    for event in harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("read the session log")
    {
        if let SessionEvent::Message(message) = event.event {
            assert_approval_text_absent(&message, &token);
        }
    }
}

fn assert_approval_text_absent(message: &SessionMessage, token: &str) {
    for block in &message.content {
        if let ContentBlock::Text { text } = block {
            assert!(
                !text.contains("Your approval is required")
                    && !text.contains("Owner approval required"),
                "approval text entered: {text}"
            );
            assert!(!text.contains("Allowed"), "decision text entered: {text}");
            // Kernel snapshots carry arbitrary runtime values, not user input.
            // A short token can occur in a path without an approval being logged.
            if message.source.form != Some(ContextForm::Snapshot) {
                assert!(!text.contains(token), "a token entered: {text}");
            }
        }
    }
}

#[test]
fn runtime_context_is_not_an_approval_answer() {
    assert_approval_text_absent(&runtime_snapshot_with("cdec"), "cdec");
}

#[test]
#[should_panic(expected = "a token entered")]
fn an_approval_answer_in_history_is_detected() {
    let mut message = runtime_snapshot_with("/approve cdec");
    message.source.form = None;

    assert_approval_text_absent(&message, "cdec");
}

#[test]
#[should_panic(expected = "approval text entered")]
fn approval_prompt_text_in_a_snapshot_is_detected() {
    assert_approval_text_absent(&runtime_snapshot_with("Your approval is required"), "cdec");
}

fn runtime_snapshot_with(value: &str) -> SessionMessage {
    let text = format!(
        "Current runtime context. This snapshot replaces all previous snapshots of the same kind.\n\n# Runtime context\n\n- current date: 2026-12-17 (UTC)\n- cwd: /private/tmp/rsia-start-project-{value}\n- platform: macos/aarch64"
    );
    SessionMessage::new(
        rsia_protocol::MessageId::new(),
        rsia_protocol::MessageRole::User,
        vec![ContentBlock::Text { text }],
        rsia_protocol::MessageSource {
            producer: "kernel:snapshot".to_string(),
            form: Some(ContextForm::Snapshot),
        },
        None,
        false,
        Timestamp::from_millis(START),
    )
    .expect("a valid runtime snapshot")
}

#[tokio::test]
async fn cancelled_turn_invalidates_the_token() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-cancel"))
            .await,
    );
    begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);

    harness
        .service
        .execute_command(ControlCommand::Stop, &harness.key("pa", "alice"), None)
        .await
        .expect("stop runs");
    assert!(
        harness.approval.resolve_token(session, &token).is_none(),
        "the cancelled turn dropped the token"
    );

    answer(&harness, &format!("/approve {token}"), "evt-cancel-2").await;
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(EXPIRED_REPLY)
    );
}

/// A read-record store that remembers nothing.
struct EmptyStore;

impl ReadRecordStore for EmptyStore {
    fn get(
        &self,
        _session: SessionId,
        _canonical_path: &str,
    ) -> Result<Option<ReadRecord>, ReadStoreError> {
        Ok(None)
    }

    fn upsert(&self, _record: &ReadRecord) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete(&self, _session: SessionId, _canonical_path: &str) -> Result<(), ReadStoreError> {
        Ok(())
    }

    fn delete_others(
        &self,
        _workspace: WorkspaceId,
        _canonical_path: &str,
        _keep: SessionId,
    ) -> Result<Vec<SessionId>, ReadStoreError> {
        Ok(Vec::new())
    }
}

/// A write lease that is always available.
struct FreeLease;

impl WriteLease for FreeLease {
    fn acquire(
        &self,
        _workspace: WorkspaceId,
        _checkout_root: Option<&str>,
        _session: SessionId,
    ) -> Result<(), rsia_core::tools::fs::LeaseError> {
        Ok(())
    }
}

/// A file-change sink that records nothing.
struct NoopSink;

impl rsia_core::tools::fs::FileChangeSink for NoopSink {
    fn file_changed(&self, _session: SessionId, _canonical_path: &str) -> Result<(), SinkError> {
        Ok(())
    }
}

/// Mirrors `BuiltinDispatch`'s `fs.*` arm over the gate's effective roots.
struct FsDispatch {
    fs: Arc<FsToolProvider>,
}

impl ToolDispatch for FsDispatch {
    fn invoke<'a>(
        &'a self,
        call: ToolCall,
        ctx: &'a CallCtx<'_>,
        roots: &'a EffectiveRoots,
    ) -> SeamFuture<'a, Result<ToolResult, rsia_extension::ToolError>> {
        if call.tool_id.as_str().starts_with("fs.") {
            return self.fs.invoke_with_roots(call, ctx, roots);
        }
        Box::pin(async { Err(rsia_extension::ToolError::ToolNotFound) })
    }
}

fn redaction() -> RedactionPolicy {
    default_policy(SourceKind::FileRead, RedactionMode::Mask)
}

async fn read_external(
    dispatch: &FsDispatch,
    path: &std::path::Path,
    roots: &EffectiveRoots,
) -> ToolResult {
    let limits = Limits::new(30_000, 64 * 1024);
    let cancel = CancelToken::new();
    let ctx = CallCtx::new(None, None, &limits, &cancel);
    let call = ToolCall::new(
        ToolCallId::new(),
        rsia_extension::ToolId::new(FS_READ_ID).expect("a static tool id"),
        serde_json::json!({ "path": path.to_string_lossy() }),
    );
    dispatch
        .invoke(call, &ctx, roots)
        .await
        .expect("the fs provider answers with a result")
}

/// A channel `/approve` on an external path suggestion must mount that root for
/// the call; without the grant the same read is refused by the provider.
#[tokio::test]
async fn channel_approval_mounts_an_external_root_for_the_call() {
    let temp = tempfile::tempdir().expect("a temporary directory");
    let workspace = temp.path().join("ws");
    let external = temp.path().join("ext");
    std::fs::create_dir_all(&workspace).expect("the workspace root");
    std::fs::create_dir_all(&external).expect("the external root");
    std::fs::write(external.join("a.txt"), b"hello external").expect("the external file");
    let workspace = std::fs::canonicalize(&workspace).expect("a canonical workspace root");
    let external = std::fs::canonicalize(&external).expect("a canonical external root");

    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-external"))
            .await,
    );
    let meta = ApprovalRequestMeta {
        rememberable: true,
        rule_resolvable: true,
        session_rememberable: true,
        suggestions: vec![ApprovalSuggestion {
            scope: CoreScope::Project,
            matcher: PermissionMatcher::Path {
                path: external.clone(),
                access: PathAccess::Read,
            },
            summary: "always allow read (this project)".to_string(),
        }],
    };
    let (_, handle) = begin(&harness, session, direct_route("alice"), meta, FrozenClock).await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/approve {token}"), "evt-external-1").await;

    let outcome = handle
        .await
        .expect("the waiter did not panic")
        .into_parts()
        .0;
    let grant = match outcome {
        ApprovalOutcome::Allowed { grant } => grant,
        other => panic!("expected an allow, got {other:?}"),
    };
    assert!(
        grant.one_shot.iter().any(|root| root.path == external),
        "the channel answer carries the suggested mount: {:?}",
        grant.one_shot
    );

    let workspace_root = WorkspaceRoot {
        path: workspace.clone(),
        mode: RootMode::Rw,
        primary: true,
    };
    let config = FsToolConfig {
        roots: FsRoots::new(vec![workspace_root.clone()]),
        cwd: workspace,
        session_id: SessionId::new(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        store: Arc::new(EmptyStore),
        clock: Arc::new(FrozenClock),
        redaction: redaction(),
        lease: Arc::new(FreeLease),
        notifier: Arc::new(NoopSink),
        write_locks: Arc::new(WriteLocks::new()),
        missing_baseline_is_stale: false,
        full_disk_read: false,
        external_read_audit: Arc::new(rsia_core::tools::fs::NoopExternalReadSink),
    };
    let dispatch = FsDispatch {
        fs: Arc::new(FsToolProvider::new(config)),
    };
    let with_grant = EffectiveRoots {
        workspace: vec![workspace_root.clone()],
        external: Vec::new(),
        one_shot: grant.one_shot,
    };
    let result = read_external(&dispatch, &external.join("a.txt"), &with_grant).await;
    assert!(
        !result.is_error,
        "the one-shot root let the call run: {}",
        result.output
    );
    assert!(result.output.contains("hello external"));

    let without_grant = EffectiveRoots {
        workspace: vec![workspace_root],
        external: Vec::new(),
        one_shot: Vec::new(),
    };
    assert!(
        read_external(&dispatch, &external.join("a.txt"), &without_grant)
            .await
            .is_error,
        "without the grant the external path stays refused"
    );
}

// The adapter seam speaks a conversation key now that the outbox and the
// ingress share one vocabulary.
#[allow(dead_code)]
fn adapter_peer_key() -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: ProtoPeerId::new("ou_a"),
        thread_id: None,
    }
}

// 45.3 rule 1 on the Direct path: a DM turn freezes `ApprovalRoute::Channel`, so
// the peer that paired the bot can approve its own tool call from the DM.

/// Whether `session` has journaled its terminal `TurnEnd`.
///
/// This fixture runs the ingress without the channel event loop, so a finished
/// turn produces no outbox row; the journal is the observation point.
fn turn_ended(harness: &IngressHarness, session: SessionId) -> bool {
    harness
        .fixture
        .store
        .read_from(session, 0, 65536)
        .expect("read the session log")
        .iter()
        .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
}

#[tokio::test]
async fn a_direct_turn_approval_reaches_the_peer_and_runs_the_tool() {
    let target = "direct-approval.txt";
    let call = ToolCall::new(
        ToolCallId::new(),
        rsia_extension::ToolId::new("fs_write").expect("a static tool id"),
        serde_json::json!({ "path": target, "content": "approved\n", "force_write": true }),
    );
    let harness = IngressHarness::new(vec![ScriptedTurn::ToolCalls(vec![call]), text_turn()]);
    harness.fixture.set_preset_approval("never");
    std::fs::write(harness.fixture.write_target(target), "before\n")
        .expect("the force_write target");
    harness.bind("pa", "alice");

    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "write it", "evt-dm-approval"))
            .await,
    );
    harness
        .wait_until("the DM receives the approval prompt", || {
            harness
                .outbox_bodies()
                .iter()
                .any(|body| body.contains("/approve "))
        })
        .await;
    let token = last_prompt_token(&harness);

    answer(&harness, &format!("/approve {token}"), "evt-dm-approve").await;

    harness
        .wait_until("the approved tool runs", || {
            std::fs::read_to_string(harness.fixture.write_target(target))
                .is_ok_and(|text| text == "approved\n")
        })
        .await;
    harness
        .wait_until("the turn continues to completion", || {
            turn_ended(&harness, session)
        })
        .await;
    assert_eq!(
        harness
            .fixture
            .runtime
            .approvals
            .broker()
            .pending_count(session),
        0,
        "the answer released the pending approval"
    );
}

// Spec rule 13 / AC-38: a delegated child in an `inherit` group inherits the
// parent's channel conversation, so its approval reaches the Owner instead of
// failing closed for want of an approver.

#[tokio::test]
async fn a_delegated_child_approval_reaches_the_group_owner() {
    let plan = vec![(ToolCallId::new(), args("write:a.txt"))];
    let provider = DelegatingProvider::new(plan);
    let harness =
        IngressHarness::with_provider(Arc::clone(&provider) as Arc<dyn rsia_extension::Provider>);
    harness.fixture.set_preset_approval("always");

    let binding_id = BindingId::new();
    harness
        .index()
        .channel_insert_binding(&ChannelBindingRow {
            binding_id,
            channel_id: channel(),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: ProtoPeerId::new(GROUP),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(START),
            updated_at: Timestamp::from_millis(START),
        })
        .expect("the group binding");
    harness
        .index()
        .channel_activate_member(
            binding_id,
            &ProtoPeerId::new("alice"),
            Some("Alice"),
            Timestamp::from_millis(START),
        )
        .expect("the owner member");
    harness
        .index()
        .channel_transfer_owner(binding_id, &ProtoPeerId::new("alice"))
        .expect("transfer the owner");

    let parent_session = accepted(
        harness
            .ingest(harness.group_text_event(
                "pa",
                GROUP,
                "alice",
                "delegate the write",
                "evt-child-approval",
                None,
            ))
            .await,
    );
    harness
        .wait_until("the child's approval prompt reaches the group", || {
            harness
                .outbox_bodies()
                .iter()
                .any(|body| body.contains("/approve "))
        })
        .await;
    let token = last_prompt_token(&harness);

    let answered = harness
        .ingest(harness.group_text_event(
            "pa",
            GROUP,
            "alice",
            &format!("/approve {token}"),
            "evt-child-approve",
            None,
        ))
        .await
        .expect("the owner's answer is decided");
    assert!(
        matches!(answered, rsia_channel::IngestOutcome::Command { .. }),
        "the answer is a command: {answered:?}"
    );

    harness
        .wait_until("the child's write runs", || {
            std::fs::read_to_string(harness.fixture.write_target("a.txt"))
                .is_ok_and(|text| text == "written by a child\n")
        })
        .await;
    harness
        .wait_until("the parent turn completes", || {
            turn_ended(&harness, parent_session)
        })
        .await;
}

#[test]
fn a_dm_request_uses_the_approval_card_path() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    harness.seed_direct();
    harness
        .service
        .request(
            &channel_route(&direct_key("ou_a")),
            &payload(approval_id('V')),
        )
        .expect("the request is delivered");

    let rows = harness.outbox_formats();
    assert_eq!(rows[0].0, "card");
    assert_eq!(
        rows[0].1.as_deref().map(|p| p.contains("/approve ")),
        Some(true)
    );
    let cards = adapter.cards();
    assert_eq!(cards.len(), 1);
    assert_eq!(cards[0].choices.len(), 3);
}

#[test]
fn a_group_without_an_owner_dm_stays_plain_text() {
    let harness = Harness::new();
    let adapter = Arc::new(CardAdapter::default());
    harness
        .lookup
        .set_adapter(Arc::clone(&adapter) as Arc<dyn ChannelAdapter>);
    let binding = harness.seed_binding(TargetKind::Group, GROUP);
    harness.seed_owner(binding);
    harness.seed_group(binding);
    harness
        .service
        .request(&channel_route(&group_key()), &payload(approval_id('V')))
        .expect("the request is delivered");

    assert_eq!(harness.outbox_formats()[0].0, "plain");
    assert!(
        adapter.cards().is_empty(),
        "the group path never renders a card"
    );
}

#[tokio::test]
async fn a_card_action_answer_dedupes_and_runs_once() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-card-turn"))
            .await,
    );
    begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);
    let before = harness.outbox_bodies().len();

    let first = harness
        .ingest(harness.text_event("pa", "alice", &format!("/approve {token}"), "card:evt-1"))
        .await
        .expect("the click is decided");
    assert!(matches!(first, rsia_channel::IngestOutcome::Command { .. }));
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Allowed")
    );
    let after = harness.outbox_bodies().len();
    assert_eq!(after, before + 1);
    let log = harness.wait_for_log("external_id=card:evt-1").await;
    assert!(
        log.contains("external_id=card:evt-1"),
        "the daemon log names the callback event"
    );

    let duplicate = harness
        .ingest(harness.text_event("pa", "alice", &format!("/approve {token}"), "card:evt-1"))
        .await
        .expect("a redelivery is absorbed");
    assert_eq!(duplicate, rsia_channel::IngestOutcome::Duplicate);
    assert_eq!(harness.outbox_bodies().len(), after, "no second receipt");

    let second = harness
        .ingest(harness.text_event("pa", "alice", &format!("/approve {token}"), "card:evt-2"))
        .await
        .expect("the second click is decided");
    assert!(matches!(
        second,
        rsia_channel::IngestOutcome::Command { .. }
    ));
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(EXPIRED_REPLY)
    );
}

#[tokio::test]
async fn another_peer_cannot_answer_with_a_card_event() {
    let harness = IngressHarness::new(vec![text_turn()]);
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", "evt-cross-turn"))
            .await,
    );
    begin(
        &harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(&harness);
    // Mallory is a bound peer, so the event passes the binding gate, but his
    // DM never received Alice's token. The event reaches the command path and
    // then the token lookup refuses it, so the approval stays pending.
    harness.bind("pa", "mallory");

    let outcome = harness
        .ingest(harness.text_event("pa", "mallory", &format!("/approve {token}"), "card:evt-m"))
        .await
        .expect("the event is decided");
    assert!(
        matches!(outcome, rsia_channel::IngestOutcome::Command { .. }),
        "the click is a command that the token lookup refuses: {outcome:?}"
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some(EXPIRED_REPLY)
    );
    assert!(
        harness.outbox_bodies().iter().all(|body| body != "Allowed"),
        "the approval stays pending"
    );
}

async fn wait_for_ingress_updates(harness: &IngressHarness, count: usize) {
    wait_for_len(|| harness.adapter.updates().len(), count).await;
}

/// Start one direct approval and mark its prompt delivered.
async fn delivered_approval(harness: &IngressHarness, event: &str) -> (SessionId, String) {
    harness.bind("pa", "alice");
    let session = accepted(
        harness
            .ingest(harness.text_event("pa", "alice", "hello", event))
            .await,
    );
    begin(
        harness,
        session,
        direct_route("alice"),
        ApprovalRequestMeta::default(),
        FrozenClock,
    )
    .await;
    let token = last_prompt_token(harness);
    harness
        .index()
        .channel_outbox_delivered(
            harness.last_prompt_part(),
            "om_card",
            Timestamp::from_millis(START),
        )
        .expect("the prompt is delivered");
    (session, token)
}

#[tokio::test]
async fn a_click_edits_the_card_and_never_queues_allowed() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.adapter.use_editable_approvals();
    let (_, token) = delivered_approval(&harness, "evt-click-edit").await;
    assert_eq!(
        harness.outbox_formats().last().map(String::as_str),
        Some("card")
    );

    answer(&harness, &format!("/approve {token}"), "evt-click-edit-1").await;
    wait_for_ingress_updates(&harness, 1).await;

    let updates = harness.adapter.updates();
    assert_eq!(updates[0].0, "om_card");
    let value: serde_json::Value = serde_json::from_str(&updates[0].1).expect("card json");
    assert_eq!(value["header"]["template"], "green");
    let elements = value["body"]["elements"].as_array().expect("elements");
    assert_eq!(elements.len(), 1);
    assert!(
        elements[0]["content"]
            .as_str()
            .expect("markdown content")
            .contains("Allowed")
    );
    assert!(
        harness.outbox_bodies().iter().all(|body| body != "Allowed"),
        "the card is the result"
    );
}

#[tokio::test]
async fn a_rejected_edit_shows_the_same_text_as_today() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.adapter.use_editable_approvals();
    harness.adapter.fail_updates();
    let (_, token) = delivered_approval(&harness, "evt-click-fallback").await;

    answer(
        &harness,
        &format!("/approve {token}"),
        "evt-click-fallback-1",
    )
    .await;
    let log = harness.wait_for_log("reason=rejected").await;
    assert!(log.contains("channel.approval.card_update_failed"), "{log}");
    assert!(
        harness.outbox_bodies().iter().any(|body| body == "Allowed"),
        "the fallback text is queued"
    );
}

#[tokio::test]
async fn a_second_click_does_not_edit_or_queue() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.adapter.use_editable_approvals();
    let (_, token) = delivered_approval(&harness, "evt-click-twice").await;

    answer(&harness, &format!("/approve {token}"), "evt-click-twice-1").await;
    wait_for_ingress_updates(&harness, 1).await;
    let second = harness
        .ingest(harness.text_event(
            "pa",
            "alice",
            &format!("/approve {token}"),
            "evt-click-twice-2",
        ))
        .await
        .expect("the second click is decided");
    assert!(matches!(
        second,
        rsia_channel::IngestOutcome::Command { .. }
    ));
    assert_eq!(harness.adapter.updates().len(), 1, "one edit only");
    assert!(
        harness.outbox_bodies().iter().all(|body| body != "Allowed"),
        "no second result text"
    );
}

#[tokio::test]
async fn stop_edits_each_delivered_card_grey() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.adapter.use_editable_approvals();
    let (_session, _) = delivered_approval(&harness, "evt-stop-edit").await;

    harness
        .service
        .execute_command(ControlCommand::Stop, &harness.key("pa", "alice"), None)
        .await
        .expect("stop runs");
    wait_for_ingress_updates(&harness, 1).await;
    assert_eq!(harness.adapter.updates().len(), 1);
    for (_, text) in harness.adapter.updates() {
        let value: serde_json::Value = serde_json::from_str(&text).expect("card json");
        assert_eq!(value["header"]["template"], "grey");
        assert!(
            value["body"]["elements"][0]["content"]
                .as_str()
                .expect("markdown content")
                .contains(CANCELLED_BODY)
        );
    }
}

#[tokio::test]
async fn the_answer_returns_before_the_edit_finishes() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    harness.adapter.use_editable_approvals();
    harness.adapter.park_updates();
    let (_, token) = delivered_approval(&harness, "evt-click-park").await;

    tokio::time::timeout(
        Duration::from_secs(2),
        answer(&harness, &format!("/approve {token}"), "evt-click-park-1"),
    )
    .await
    .expect("the answer does not wait for the parked edit");
    assert!(harness.adapter.updates().is_empty());
}
