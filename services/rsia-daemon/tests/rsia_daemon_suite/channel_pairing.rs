#![allow(dead_code, unused_imports)]
//! Pairing issuance, approval, lockout, and pending cap (spec 110 §4.3).
//!
//! Every test drives the real `PairingService` over an in-memory index with an
//! injectable clock, a real daemon log, and a real `OutboxService`, so the
//! reply the peer receives is read back from the outbox as production writes
//! it.

#![cfg(unix)]

use rsia_protocol::RootMode;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use rsia_channel::{BotTarget, ChannelAdapter, ChannelDomain};
use rsia_core::config::BotCredential;
use rsia_core::domain::WorkspaceRoot;
use rsia_core::turn::Clock;
use rsia_daemon::DaemonLog;
use rsia_daemon::channel::draft::DraftRegistry;
use rsia_daemon::channel::outbox::OutboxService;
use rsia_daemon::channel::pairing::{ApproveRequest, IssuedCode, PairingService};
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings};
use rsia_daemon::channel::shared_dir::validate_shared_dir;
use rsia_daemon::channel::shared_dir::{WorkspaceRoots, WorkspaceRootsProvider};
use rsia_protocol::{
    AgentId, BindingStatus, BotId, ChannelId, ConversationKey, DomainError, ErrorCode,
    GroupToolProfile, MemberRole, MemberState, MemoryInjection, PairingId, PeerId, TargetKind,
    Timestamp, WorkspaceId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{
    ChannelBindingRow, ChannelMemberRow, ChannelPairingRow, ChannelSessionScopeRow,
};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

const CHANNEL: &str = "feishu";
const START: i64 = 1_793_232_000_000;
const CODE_TTL_MS: i64 = 10 * 60 * 1000;
const GROUP_TTL_MS: i64 = 7 * 24 * 60 * 60 * 1000;

/// The 32-character alphabet the code is drawn from.
const ALPHABET: &str = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

fn channel() -> ChannelId {
    ChannelId::new(CHANNEL)
}

fn bot(bot: &str) -> BotId {
    BotId::new(bot)
}

fn peer(peer: &str) -> PeerId {
    PeerId::new(peer)
}

/// A clock the test advances explicitly, so expiry and lockout are exact.
struct TestClock(AtomicI64);

impl TestClock {
    fn new(millis: i64) -> Self {
        Self(AtomicI64::new(millis))
    }

    fn advance(&self, millis: i64) {
        self.0.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for TestClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.0.load(Ordering::SeqCst))
    }
}

/// The adapter lookup the services receive. Pairing itself starts no adapter,
/// so only the configured settings matter here.
#[derive(Default)]
struct TestLookup {
    settings: Mutex<Vec<Arc<BotSettings>>>,
}

/// The workspace roots the service receives.
#[derive(Default)]
struct TestRoots {
    roots: Mutex<Option<WorkspaceRoots>>,
}

impl TestRoots {
    fn set(&self, roots: WorkspaceRoots) {
        *self.roots.lock().unwrap_or_else(PoisonError::into_inner) = Some(roots);
    }
}

impl WorkspaceRootsProvider for TestRoots {
    fn workspace_roots(&self, _bot: &BotId) -> Result<WorkspaceRoots, DomainError> {
        self.roots
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
            .ok_or_else(|| {
                DomainError::new(
                    ErrorCode::Validation_,
                    "the bot workspace cannot be resolved",
                )
            })
    }
}

impl TestLookup {
    fn insert(&self, settings: BotSettings) {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(Arc::new(settings));
    }
}

impl AdapterLookup for TestLookup {
    fn adapter(&self, _key: &BotKey) -> Option<Arc<dyn ChannelAdapter>> {
        None
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .find(|settings| settings.key == *key)
            .cloned()
    }

    fn keys(&self) -> Vec<BotKey> {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|settings| settings.key.clone())
            .collect()
    }
}

fn settings(name: &str) -> BotSettings {
    BotSettings {
        key: BotKey {
            channel_id: channel(),
            bot_id: bot(name),
        },
        enabled: true,
        target: BotTarget {
            channel_id: channel(),
            bot_id: bot(name),
            agent_id: AgentId::parse("agent-a").unwrap(),
            workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
            preset_id: None,
            app_identity: format!("feishu:app-{name}"),
        },
        credential: BotCredential::Feishu {
            app_id: format!("app-{name}"),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!("keychain:channel-feishu-{name}"),
            ack_emoji: "OneSecond".to_string(),
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
    }
}

fn telegram_settings(name: &str) -> BotSettings {
    let mut settings = settings(name);
    let channel = ChannelId::new("telegram");
    settings.key.channel_id = channel.clone();
    settings.target.channel_id = channel;
    settings.target.app_identity = format!("telegram:token-{name}");
    settings.credential = BotCredential::Telegram {
        bot_token_ref: format!("keychain:channel-telegram-{name}"),
        api_base: "https://api.telegram.org".to_string(),
        proxy: None,
    };
    settings
}

fn sha256_hex(code: &str) -> String {
    let digest = Sha256::digest(code.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in digest {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

struct Harness {
    _root: TempDir,
    index: Arc<SqliteIndex>,
    clock: Arc<TestClock>,
    log: Arc<DaemonLog>,
    roots: Arc<TestRoots>,
    service: PairingService,
}

impl Harness {
    fn new(bots: &[&str]) -> Self {
        Self::with_telegram(bots, &[])
    }

    fn with_telegram(bots: &[&str], telegram: &[&str]) -> Self {
        let root = tempfile::Builder::new()
            .prefix("rsia-pairing-")
            .tempdir_in("/tmp")
            .expect("temporary data root");
        let logs = root.path().join("logs");
        std::fs::create_dir_all(&logs).expect("logs dir");
        let index = Arc::new(SqliteIndex::open_in_memory().expect("index"));
        let clock = Arc::new(TestClock::new(START));
        let log = Arc::new(DaemonLog::open(&logs).expect("daemon log"));
        let lookup = Arc::new(TestLookup::default());
        for name in bots {
            lookup.insert(settings(name));
        }
        for name in telegram {
            lookup.insert(telegram_settings(name));
        }
        let drafts = Arc::new(DraftRegistry::new(
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&log),
        ));
        let outbox = Arc::new(OutboxService::new(
            Arc::clone(&index),
            clock.clone(),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            drafts,
        ));
        let roots = Arc::new(TestRoots::default());
        let service = PairingService::new(
            Arc::clone(&index),
            clock.clone(),
            Arc::clone(&log),
            Arc::clone(&lookup) as Arc<dyn AdapterLookup>,
            Arc::clone(&outbox),
            Arc::clone(&roots) as Arc<dyn WorkspaceRootsProvider>,
        );
        Self {
            _root: root,
            index,
            clock,
            log,
            roots,
            service,
        }
    }

    fn issue(&self, bot_name: &str, peer_name: &str) -> IssuedCode {
        self.issue_in(&channel(), bot_name, peer_name)
    }

    fn issue_in(&self, channel: &ChannelId, bot_name: &str, peer_name: &str) -> IssuedCode {
        self.service
            .issue_code(&ConversationKey {
                channel_id: channel.clone(),
                bot_id: bot(bot_name),
                target_kind: TargetKind::Direct,
                target_id: peer(peer_name),
                thread_id: None,
            })
            .expect("issue a pairing code")
    }

    fn approve(
        &self,
        code: &str,
        bot_name: Option<&str>,
    ) -> Result<ChannelBindingRow, DomainError> {
        let request = ApproveRequest {
            code: Some(code.to_string()),
            bot_id: bot_name.map(bot),
            ..ApproveRequest::default()
        };
        self.service.approve(&request)
    }

    fn advance(&self, millis: i64) {
        self.clock.advance(millis);
    }

    fn pending(&self, bot_name: Option<&str>) -> Vec<ChannelPairingRow> {
        let bot = bot_name.map(bot);
        self.service
            .pending(Some(&channel()), bot.as_ref())
            .expect("pending pairings")
    }

    fn bindings(&self) -> Vec<ChannelBindingRow> {
        self.index
            .channel_list_bindings(None, None, None, 100)
            .expect("bindings")
    }

    fn binding(&self, bot_name: &str, peer_name: &str) -> Option<ChannelBindingRow> {
        self.index
            .channel_binding(
                &channel(),
                &bot(bot_name),
                TargetKind::Direct,
                &peer(peer_name),
            )
            .expect("binding lookup")
    }

    fn group_key(&self, bot_name: &str, target: &str) -> ConversationKey {
        ConversationKey {
            channel_id: channel(),
            bot_id: bot(bot_name),
            target_kind: TargetKind::Group,
            target_id: peer(target),
            thread_id: None,
        }
    }

    fn issue_group(
        &self,
        bot_name: &str,
        target: &str,
        requester: &str,
        label: Option<&str>,
    ) -> PairingId {
        self.service
            .issue_group_pending(
                &self.group_key(bot_name, target),
                &peer(requester),
                Some("Alice"),
                label,
            )
            .expect("issue a group pending")
    }

    fn approve_request(
        &self,
        pending_id: PairingId,
        owner: Option<&str>,
        memory_injection: MemoryInjection,
        tool_profile: GroupToolProfile,
        shared_dir: Option<&str>,
    ) -> Result<ChannelBindingRow, DomainError> {
        self.service.approve(&ApproveRequest {
            pending_id: Some(pending_id),
            owner: owner.map(peer),
            memory_injection,
            tool_profile,
            shared_dir: shared_dir.map(str::to_string),
            ..ApproveRequest::default()
        })
    }

    fn insert_direct(&self, bot_name: &str, peer_name: &str) -> rsia_protocol::BindingId {
        let now = self.clock.now();
        let binding = ChannelBindingRow {
            binding_id: rsia_protocol::BindingId::new(),
            channel_id: channel(),
            bot_id: bot(bot_name),
            target_kind: TargetKind::Direct,
            target_id: peer(peer_name),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: now,
            updated_at: now,
        };
        self.index
            .channel_insert_binding(&binding)
            .expect("insert a direct binding");
        binding.binding_id
    }

    fn group_binding(&self, bot_name: &str, target: &str) -> Option<ChannelBindingRow> {
        self.index
            .channel_binding(&channel(), &bot(bot_name), TargetKind::Group, &peer(target))
            .expect("group binding lookup")
    }

    fn member(
        &self,
        binding_id: rsia_protocol::BindingId,
        peer_name: &str,
    ) -> Option<ChannelMemberRow> {
        self.index
            .channel_member(binding_id, &peer(peer_name))
            .expect("member lookup")
    }

    fn use_workspace(&self, primary: &std::path::Path) {
        self.roots.set(WorkspaceRoots {
            primary_root: primary.to_path_buf(),
            roots: vec![WorkspaceRoot {
                path: primary.to_path_buf(),
                mode: RootMode::Rw,
                primary: true,
            }],
        });
    }

    fn outbox_bodies(&self) -> Vec<String> {
        self.index.with_connection(|conn| {
            let mut statement = conn
                .prepare("SELECT body FROM channel_outbox ORDER BY created_at, part_no")
                .expect("prepare the outbox query");
            let rows = statement
                .query_map([], |row| row.get::<_, String>(0))
                .expect("query the outbox");
            rows.map(|row| row.expect("outbox row")).collect::<Vec<_>>()
        })
    }

    fn insert_pairing(&self, bot_name: &str, code_hash: &str, peer_name: &str) {
        self.index
            .channel_insert_pairing(&ChannelPairingRow {
                pending_id: PairingId::new(),
                channel_id: channel(),
                bot_id: bot(bot_name),
                target_kind: TargetKind::Direct,
                target_id: peer(peer_name),
                code_hash: Some(code_hash.to_string()),
                requester_id: peer(peer_name),
                requester_label: None,
                label: None,
                created_at: self.clock.now(),
                expires_at: self
                    .clock
                    .now()
                    .checked_add_millis(CODE_TTL_MS)
                    .expect("expiry"),
            })
            .expect("insert a pairing row");
    }

    fn log_text(&self) -> String {
        self.log.flush();
        std::fs::read_to_string(self.log.path()).unwrap_or_default()
    }
}

fn is_code_char(c: char) -> bool {
    ALPHABET.contains(c)
}

/// A code is four alphabet characters, a hyphen, then four more.
fn assert_well_formed(display: &str) {
    let (left, right) = display.split_once('-').expect("a hyphen in the display");
    assert_eq!(left.len(), 4, "{display}");
    assert_eq!(right.len(), 4, "{display}");
    for c in left.chars().chain(right.chars()) {
        assert!(is_code_char(c), "{display} contains {c:?}");
        assert!(!"0O1I".contains(c), "{display} contains {c:?}");
    }
}

#[test]
fn code_is_eight_chars_from_the_32_character_alphabet() {
    let harness = Harness::new(&["pa"]);
    for _ in 0..1000 {
        let issued = harness.issue("pa", "peer");
        assert_well_formed(&issued.display);
    }
}

#[test]
fn code_is_valid_only_for_its_bot() {
    let harness = Harness::new(&["pa", "work"]);
    let issued = harness.issue("pa", "peer");

    let error = harness
        .approve(&issued.display, Some("work"))
        .expect_err("a code does not cross bots");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert!(harness.binding("work", "peer").is_none());
    assert!(harness.binding("pa", "peer").is_none());
}

#[test]
fn approve_creates_a_binding_without_a_target_and_replies() {
    let harness = Harness::new(&["pa"]);
    let issued = harness.issue("pa", "peer");
    assert_eq!(
        issued.expires_at,
        Timestamp::from_millis(START + CODE_TTL_MS)
    );

    let binding = harness
        .approve(&issued.display, None)
        .expect("approve the code");
    assert_eq!(binding.channel_id, channel());
    assert_eq!(binding.bot_id, bot("pa"));
    assert_eq!(binding.target_id, peer("peer"));
    assert_eq!(binding.status, BindingStatus::Normal);
    assert_eq!(binding.paired_at, Timestamp::from_millis(START));
    assert_eq!(binding.updated_at, binding.paired_at);

    assert!(harness.pending(Some("pa")).is_empty());
    let bodies = harness.outbox_bodies();
    assert_eq!(
        bodies,
        vec!["Pairing complete, connected as pa".to_string()]
    );

    let log = harness.log_text();
    assert!(log.contains("channel.pairing.approved"), "{log}");
}

#[test]
fn a_telegram_pairing_code_is_approved_without_naming_the_channel() {
    let harness = Harness::with_telegram(&[], &["tg"]);
    let telegram = ChannelId::new("telegram");
    let issued = harness.issue_in(&telegram, "tg", "peer");

    let binding = harness
        .approve(&issued.display, None)
        .expect("approve a Telegram code by its display form");
    assert_eq!(binding.channel_id, telegram);
    assert_eq!(binding.bot_id, bot("tg"));
    assert_eq!(binding.target_id, peer("peer"));

    let bindings = harness.bindings();
    assert_eq!(bindings.len(), 1);
    assert_eq!(bindings[0].channel_id, telegram);
}

#[test]
fn a_feishu_code_still_approves_when_telegram_is_configured() {
    let harness = Harness::with_telegram(&["pa"], &["tg"]);
    let issued = harness.issue("pa", "peer");

    let binding = harness
        .approve(&issued.display, None)
        .expect("approve a Feishu code with both platforms configured");
    assert_eq!(binding.channel_id, channel());
    assert_eq!(binding.bot_id, bot("pa"));
    assert_eq!(harness.bindings().len(), 1);
}

#[test]
fn expired_used_and_wrong_codes_are_rejected() {
    let harness = Harness::new(&["pa"]);

    let expired = harness.issue("pa", "peer");
    harness.advance(CODE_TTL_MS + 1);
    let error = harness
        .approve(&expired.display, None)
        .expect_err("an expired code is rejected");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("code"))
    );

    let used = harness.issue("pa", "peer");
    harness
        .approve(&used.display, None)
        .expect("the first approval succeeds");
    let error = harness
        .approve(&used.display, None)
        .expect_err("a used code is rejected");
    assert_eq!(error.code, ErrorCode::Validation_);

    let error = harness
        .approve("ZZZZ-ZZZZ", None)
        .expect_err("a random code is rejected");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(harness.bindings().len(), 1);
}

#[test]
fn five_consecutive_failures_lock_for_one_hour() {
    let harness = Harness::new(&["pa"]);
    for _ in 0..4 {
        let error = harness
            .approve("ZZZZ-ZZZZ", None)
            .expect_err("a wrong code is rejected");
        assert_eq!(error.code, ErrorCode::Validation_);
    }
    let error = harness
        .approve("ZZZZ-ZZZZ", None)
        .expect_err("the fifth failure is still a wrong-code error");
    assert_eq!(error.code, ErrorCode::Validation_);
    let error = harness
        .approve("ZZZZ-ZZZZ", None)
        .expect_err("the next attempt is refused by the armed lock");
    assert_eq!(error.code, ErrorCode::TooManyRequests);

    harness.advance(59 * 60 * 1000);
    let error = harness
        .approve("ZZZZ-ZZZZ", None)
        .expect_err("still locked one minute before the hour");
    assert_eq!(error.code, ErrorCode::TooManyRequests);

    harness.advance(60 * 1000);
    let issued = harness.issue("pa", "peer");
    harness
        .approve(&issued.display, None)
        .expect("accepted again after the lock expires");

    let log = harness.log_text();
    assert!(log.contains("channel.pairing.locked"), "{log}");
}

#[test]
fn pending_is_capped_at_three_and_evicts_the_oldest() {
    let harness = Harness::new(&["pa"]);
    for index in 1..=4 {
        harness.issue("pa", &format!("peer-{index}"));
        harness.advance(1);
    }

    let pending = harness.pending(Some("pa"));
    assert_eq!(pending.len(), 3);
    let peers: Vec<&str> = pending
        .iter()
        .map(|row| row.requester_id.as_str())
        .collect();
    assert_eq!(peers, vec!["peer-2", "peer-3", "peer-4"]);
}

#[test]
fn same_code_in_two_bots_returns_conflict() {
    let harness = Harness::new(&["pa", "work"]);
    let hash = sha256_hex("ZZZZZZZZ");
    harness.insert_pairing("pa", &hash, "peer-a");
    harness.insert_pairing("work", &hash, "peer-b");

    let error = harness
        .approve("ZZZZ-ZZZZ", None)
        .expect_err("an ambiguous code needs a bot");
    assert_eq!(error.code, ErrorCode::Conflict_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("bot_id"))
    );

    let binding = harness
        .approve("zzzz zzzz", Some("work"))
        .expect("the bot disambiguates");
    assert_eq!(binding.bot_id, bot("work"));
    assert_eq!(binding.target_id, peer("peer-b"));
}

#[test]
fn deny_removes_pending_and_unbind_marks_deleted() {
    let harness = Harness::new(&["pa"]);
    let denied = harness.issue("pa", "peer");
    harness
        .service
        .deny(&denied.display, None)
        .expect("deny removes the code");
    assert!(harness.pending(Some("pa")).is_empty());
    harness
        .service
        .deny(&denied.display, None)
        .expect("deny is idempotent");

    let issued = harness.issue("pa", "peer");
    let binding = harness
        .approve(&issued.display, None)
        .expect("approve the code");
    harness
        .service
        .unbind(binding.binding_id)
        .expect("unbind the peer");

    let stored = harness
        .binding("pa", "peer")
        .expect("the row is kept for the audit trail");
    assert_eq!(stored.status, BindingStatus::Deleted);

    let missing = harness
        .service
        .unbind(rsia_protocol::BindingId::new())
        .expect_err("an unknown binding is not found");
    assert_eq!(missing.code, ErrorCode::NotFound_);
}

// --- group pairing -------------------------------------------------------

#[test]
fn a_group_pending_has_no_code_and_lives_seven_days() {
    let harness = Harness::new(&["pa"]);
    harness.insert_direct("pa", "owner-peer");
    let pending_id = harness.issue_group("pa", "oc_group", "alice", Some("Team"));

    let rows = harness.pending(Some("pa"));
    assert_eq!(rows.len(), 1);
    let row = &rows[0];
    assert_eq!(row.pending_id, pending_id);
    assert_eq!(row.target_kind, TargetKind::Group);
    assert_eq!(row.target_id, peer("oc_group"));
    assert_eq!(row.code_hash, None, "a group join carries no code");
    assert_eq!(row.requester_id, peer("alice"));
    assert_eq!(row.requester_label.as_deref(), Some("Alice"));
    assert_eq!(row.label.as_deref(), Some("Team"));
    assert_eq!(row.created_at, Timestamp::from_millis(START));
    assert_eq!(
        row.expires_at,
        Timestamp::from_millis(START + GROUP_TTL_MS),
        "a group pending lives seven days, not ten minutes"
    );

    // Ten minutes does nothing to a group pending.
    harness.advance(CODE_TTL_MS);
    let binding = harness
        .approve_request(
            pending_id,
            None,
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect("a group pending is still approvable after ten minutes");
    assert_eq!(binding.target_kind, TargetKind::Group);
    assert_eq!(binding.target_id, peer("oc_group"));
    assert_eq!(binding.label.as_deref(), Some("Team"));
    assert!(harness.pending(Some("pa")).is_empty(), "the row is deleted");

    let expired = harness.issue_group("pa", "oc_later", "alice", None);
    harness.advance(GROUP_TTL_MS + 1);
    let error = harness
        .approve_request(
            expired,
            None,
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect_err("an expired group pending is refused");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert!(harness.group_binding("pa", "oc_later").is_none());
}

#[test]
fn a_second_mention_refreshes_the_same_group_pending() {
    let harness = Harness::new(&["pa"]);
    harness.insert_direct("pa", "owner-peer");
    let first = harness.issue_group("pa", "oc_group", "alice", Some("Team"));
    harness.advance(60_000);
    let second = harness
        .service
        .issue_group_pending(
            &harness.group_key("pa", "oc_group"),
            &peer("bob"),
            Some("Bob"),
            Some("New Group Name"),
        )
        .expect("issue a refreshed group pending");

    assert_eq!(first, second, "one row per group");
    let rows = harness.pending(Some("pa"));
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].requester_id, peer("bob"), "the latest sender wins");
    assert_eq!(rows[0].requester_label.as_deref(), Some("Bob"));
    assert_eq!(rows[0].label.as_deref(), Some("New Group Name"));
    assert_eq!(rows[0].created_at, Timestamp::from_millis(START + 60_000));
    assert_eq!(
        rows[0].expires_at,
        Timestamp::from_millis(START + 60_000 + GROUP_TTL_MS)
    );
}

#[test]
fn concurrent_mentions_leave_exactly_one_group_pending() {
    let harness = Harness::new(&["pa"]);
    let key = harness.group_key("pa", "oc_group");
    let mut ids = std::thread::scope(|scope| {
        let service = &harness.service;
        let key = &key;
        let workers = (0..8)
            .map(|index| {
                scope.spawn(move || {
                    let sender = format!("peer-{index}");
                    service
                        .issue_group_pending(key, &peer(&sender), None, Some("Team"))
                        .expect("issue a concurrent group pending")
                })
            })
            .collect::<Vec<_>>();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("worker"))
            .collect::<Vec<_>>()
    });
    ids.dedup();
    assert_eq!(
        ids.len(),
        1,
        "every mention resolves to the same row: {ids:?}"
    );
    assert_eq!(harness.pending(Some("pa")).len(), 1);
}

#[test]
fn group_pendings_are_capped_at_fifty() {
    let harness = Harness::new(&["pa"]);
    for index in 0..51 {
        harness.issue_group("pa", &format!("oc_group_{index}"), "alice", None);
        harness.advance(1);
    }
    let rows = harness.pending(Some("pa"));
    assert_eq!(rows.len(), 50);
    assert_eq!(
        rows[0].target_id,
        peer("oc_group_1"),
        "the oldest is evicted"
    );
    assert_eq!(rows[49].target_id, peer("oc_group_50"));
}

#[test]
fn dm_issuance_does_not_evict_group_pendings() {
    let harness = Harness::new(&["pa"]);
    for index in 0..3 {
        harness.issue_group("pa", &format!("oc_group_{index}"), "alice", None);
    }
    for index in 0..5 {
        harness.issue("pa", &format!("direct-{index}"));
    }
    let rows = harness.pending(Some("pa"));
    assert_eq!(
        rows.iter()
            .filter(|row| row.target_kind == TargetKind::Group)
            .count(),
        3,
        "code pruning never touches code-less rows"
    );
    assert_eq!(
        rows.iter().filter(|row| row.code_hash.is_some()).count(),
        3,
        "the DM cap still holds"
    );
}

#[test]
fn owner_defaults_to_the_only_direct_binding() {
    let harness = Harness::new(&["pa"]);
    harness.insert_direct("pa", "owner-peer");
    let pending_id = harness.issue_group("pa", "oc_group", "alice", Some("Team"));

    let binding = harness
        .approve_request(
            pending_id,
            None,
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect("approve without an owner");
    let owner = harness
        .member(binding.binding_id, "owner-peer")
        .expect("the direct peer becomes the owner");
    assert_eq!(owner.role, MemberRole::Owner);
    assert_eq!(owner.state, MemberState::Active);

    assert_eq!(
        harness.outbox_bodies(),
        vec!["Connected. Mention me or reply to my message to chat".to_string()]
    );
}

#[test]
fn two_direct_bindings_require_an_explicit_owner() {
    let harness = Harness::new(&["pa"]);
    harness.insert_direct("pa", "peer-a");
    harness.insert_direct("pa", "peer-b");
    let pending_id = harness.issue_group("pa", "oc_group", "alice", None);

    let error = harness
        .approve_request(
            pending_id,
            None,
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect_err("two direct bindings need an explicit owner");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("owner_peer_id"))
    );
    assert!(harness.group_binding("pa", "oc_group").is_none());

    let binding = harness
        .approve_request(
            pending_id,
            Some("peer-b"),
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect("an explicit direct peer is accepted");
    assert_eq!(
        harness
            .member(binding.binding_id, "peer-b")
            .expect("owner row")
            .role,
        MemberRole::Owner
    );
}

#[test]
fn an_owner_outside_the_allowed_set_is_validation() {
    let harness = Harness::new(&["pa"]);
    let pending_id = harness.issue_group("pa", "oc_group", "alice", None);

    let no_direct = harness
        .approve_request(
            pending_id,
            None,
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect_err("no direct binding supplies a default owner");
    assert_eq!(no_direct.code, ErrorCode::Validation_);

    let stranger = harness
        .approve_request(
            pending_id,
            Some("stranger"),
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect_err("an unrelated peer is refused");
    assert_eq!(stranger.code, ErrorCode::Validation_);
    assert!(harness.group_binding("pa", "oc_group").is_none());
    assert_eq!(harness.pending(Some("pa")).len(), 1, "nothing was consumed");

    // The requester is allowed even without a direct binding.
    let binding = harness
        .approve_request(
            pending_id,
            Some("alice"),
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect("the requester may own the group");
    let owner = harness
        .member(binding.binding_id, "alice")
        .expect("owner row");
    assert_eq!(owner.role, MemberRole::Owner);
    assert_eq!(owner.display.as_deref(), Some("Alice"));
}

#[test]
fn a_group_binding_is_created_with_its_profile_and_owner_member() {
    let harness = Harness::new(&["pa"]);
    harness.insert_direct("pa", "owner-peer");
    let workspace = tempfile::Builder::new()
        .prefix("rsia-pairing-workspace-")
        .tempdir_in("/tmp")
        .expect("workspace root");
    std::fs::create_dir(workspace.path().join("shared")).expect("shared dir");
    harness.use_workspace(workspace.path());

    let pending_id = harness.issue_group("pa", "oc_group", "alice", Some("Team"));
    let binding = harness
        .approve_request(
            pending_id,
            None,
            MemoryInjection::Off,
            GroupToolProfile::ReadOnly,
            Some("shared"),
        )
        .expect("approve a read-only group with a shared directory");

    assert_eq!(binding.memory_injection, MemoryInjection::Off);
    assert_eq!(binding.tool_profile, GroupToolProfile::ReadOnly);
    assert_eq!(binding.shared_root.as_deref(), Some("shared"));
    assert!(
        !binding
            .shared_root
            .as_deref()
            .unwrap_or("")
            .starts_with('/'),
        "the stored form is relative"
    );

    let members = harness
        .index
        .channel_members(binding.binding_id, Timestamp::from_millis(i64::MIN))
        .expect("members");
    assert_eq!(members.len(), 1);
    assert_eq!(members[0].role, MemberRole::Owner);
    assert_eq!(members[0].state, MemberState::Active);

    let invalid_profile = harness
        .service
        .set_tools(
            binding.binding_id,
            GroupToolProfile::Inherit,
            Some("shared"),
        )
        .expect_err("a shared dir requires read_only");
    assert_eq!(invalid_profile.code, ErrorCode::Validation_);
}

#[test]
fn a_direct_binding_with_group_fields_is_validation() {
    let harness = Harness::new(&["pa"]);
    let issued = harness.issue("pa", "peer");

    let error = harness
        .service
        .approve(&ApproveRequest {
            code: Some(issued.display.clone()),
            memory_injection: MemoryInjection::Off,
            ..ApproveRequest::default()
        })
        .expect_err("a direct approval has no memory switch");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("memory_injection"))
    );
    assert!(harness.bindings().is_empty());
    assert_eq!(harness.pending(Some("pa")).len(), 1);
}

#[test]
fn binding_intent_updates_only_the_binding_row() {
    let harness = Harness::new(&["pa"]);
    let workspace = tempfile::Builder::new()
        .prefix("rsia-pairing-workspace-")
        .tempdir_in("/tmp")
        .expect("workspace root");
    std::fs::create_dir(workspace.path().join("shared")).expect("shared dir");
    harness.use_workspace(workspace.path());

    // A Direct binding only accepts the default intent.
    let direct = harness.insert_direct("pa", "owner-peer");
    let unchanged = harness
        .service
        .set_memory(direct, MemoryInjection::On)
        .expect("memory on is the direct default");
    assert_eq!(unchanged.memory_injection, MemoryInjection::On);
    let unchanged = harness
        .service
        .set_tools(direct, GroupToolProfile::Inherit, None)
        .expect("inherit is the direct default");
    assert_eq!(unchanged.tool_profile, GroupToolProfile::Inherit);
    assert_eq!(unchanged.shared_root, None);

    let error = harness
        .service
        .set_memory(direct, MemoryInjection::Off)
        .expect_err("a direct binding cannot disable memory");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("memory_injection"))
    );
    let error = harness
        .service
        .set_tools(direct, GroupToolProfile::None, None)
        .expect_err("a direct binding has no tool profile");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("tool_profile"))
    );
    let error = harness
        .service
        .set_tools(direct, GroupToolProfile::Inherit, Some("shared"))
        .expect_err("a direct binding has no shared directory");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("shared_dir"))
    );

    // A Group binding accepts the group intent, and neither setter touches a
    // frozen Session scope.
    let now = harness.clock.now();
    let group = ChannelBindingRow {
        binding_id: rsia_protocol::BindingId::new(),
        channel_id: channel(),
        bot_id: bot("pa"),
        target_kind: TargetKind::Group,
        target_id: peer("oc_group"),
        label: None,
        status: BindingStatus::Normal,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        paired_at: now,
        updated_at: now,
    };
    harness
        .index
        .channel_insert_binding(&group)
        .expect("insert a group binding");
    let scope = ChannelSessionScopeRow {
        session_id: rsia_protocol::SessionId::new(),
        binding_id: group.binding_id,
        key: harness.group_key("pa", "oc_group"),
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        frozen_at: now,
    };
    harness
        .index
        .channel_insert_session_scope(&scope)
        .expect("freeze a scope");
    let scopes = || {
        harness
            .index
            .channel_session_scopes_for_binding(group.binding_id)
            .expect("scopes")
    };
    let before = scopes();

    let updated = harness
        .service
        .set_memory(group.binding_id, MemoryInjection::Off)
        .expect("a group may disable memory");
    assert_eq!(updated.memory_injection, MemoryInjection::Off);
    let updated = harness
        .service
        .set_tools(group.binding_id, GroupToolProfile::ReadOnly, Some("shared"))
        .expect("a group may adopt the read-only profile");
    assert_eq!(updated.tool_profile, GroupToolProfile::ReadOnly);
    assert_eq!(updated.shared_root.as_deref(), Some("shared"));

    assert_eq!(scopes(), before, "frozen scopes never change");
    assert_eq!(before.len(), 1);

    let missing = harness
        .service
        .set_memory(rsia_protocol::BindingId::new(), MemoryInjection::On)
        .expect_err("an unknown binding is not found");
    assert_eq!(missing.code, ErrorCode::NotFound_);
}

#[test]
fn a_deleted_group_binding_does_not_supply_a_candidate_owner() {
    let harness = Harness::new(&["pa"]);
    let now = harness.clock.now();
    let group = ChannelBindingRow {
        binding_id: rsia_protocol::BindingId::new(),
        channel_id: channel(),
        bot_id: bot("pa"),
        target_kind: TargetKind::Group,
        target_id: peer("oc_group"),
        label: None,
        status: BindingStatus::Deleted,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        paired_at: now,
        updated_at: now,
    };
    harness
        .index
        .channel_insert_binding(&group)
        .expect("insert a deleted group binding");
    harness
        .index
        .channel_insert_member(&ChannelMemberRow {
            binding_id: group.binding_id,
            peer_id: peer("candidate"),
            role: MemberRole::Member,
            state: MemberState::Candidate,
            display: None,
            added_at: now,
        })
        .expect("insert a candidate member");

    let pending_id = harness.issue_group("pa", "oc_group", "alice", None);
    let error = harness
        .approve_request(
            pending_id,
            Some("candidate"),
            MemoryInjection::On,
            GroupToolProfile::Inherit,
            None,
        )
        .expect_err("a deleted binding supplies no candidate owner");
    assert_eq!(error.code, ErrorCode::Validation_);
}

#[test]
fn shared_dir_must_be_a_strict_subdirectory() {
    let workspace = tempfile::Builder::new()
        .prefix("rsia-pairing-shared-")
        .tempdir_in("/tmp")
        .expect("workspace root");
    std::fs::create_dir(workspace.path().join("shared")).expect("shared dir");
    let roots = vec![WorkspaceRoot {
        path: workspace.path().to_path_buf(),
        mode: RootMode::Rw,
        primary: true,
    }];
    let primary = workspace.path();

    let canonical = validate_shared_dir(primary, &roots, "shared").expect("a valid subdirectory");
    assert!(canonical.is_absolute());
    assert!(canonical.ends_with("shared"));

    for bad in ["", "/etc", "../shared", "missing", "."] {
        let error =
            validate_shared_dir(primary, &roots, bad).expect_err(&format!("{bad:?} is refused"));
        assert_eq!(error.code, ErrorCode::Validation_, "{bad:?}");
    }
}

#[test]
fn a_secondary_root_path_is_not_expressible() {
    let primary = tempfile::Builder::new()
        .prefix("rsia-pairing-primary-")
        .tempdir_in("/tmp")
        .expect("primary root");
    let secondary = tempfile::Builder::new()
        .prefix("rsia-pairing-secondary-")
        .tempdir_in("/tmp")
        .expect("secondary root");
    std::fs::create_dir(secondary.path().join("shared")).expect("secondary shared dir");
    let roots = vec![
        WorkspaceRoot {
            path: primary.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: true,
        },
        WorkspaceRoot {
            path: secondary.path().to_path_buf(),
            mode: RootMode::Rw,
            primary: false,
        },
    ];

    // Reaching the secondary root from the primary root needs `..`, which is
    // rejected: `shared_dir` has only a primary-root-relative encoding.
    let secondary_name = secondary
        .path()
        .file_name()
        .expect("a directory name")
        .to_string_lossy();
    let climb = format!("../{secondary_name}/shared");
    let error = validate_shared_dir(primary.path(), &roots, &climb)
        .expect_err("a secondary-root path is not expressible");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        error.details.as_ref().and_then(|d| d.get("field")),
        Some(&serde_json::json!("shared_dir"))
    );
}

#[test]
fn deny_removes_a_telegram_code_on_both_lookup_paths() {
    let harness = Harness::with_telegram(&[], &["tg"]);
    let channel = ChannelId::new("telegram");

    let anonymous = harness.issue_in(&channel, "tg", "peer-a");
    harness
        .service
        .deny(&anonymous.display, None)
        .expect("deny without a bot");
    assert!(
        harness
            .service
            .pending(Some(&channel), None)
            .expect("pending")
            .is_empty()
    );

    let named = harness.issue_in(&channel, "tg", "peer-b");
    harness
        .service
        .deny(&named.display, Some(&bot("tg")))
        .expect("deny with a bot");
    assert!(
        harness
            .service
            .pending(Some(&channel), None)
            .expect("pending")
            .is_empty()
    );
}
