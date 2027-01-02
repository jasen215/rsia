#![allow(dead_code, unused_imports)]
//! Channel turn entry, bot settings, and adapter lookup (spec 110).
//!
//! A channel inbound event reaches the kernel through
//! [`TurnStartHandler::start_channel_turn`], which shares the `turn.start`
//! acceptance body but takes the turn id the channel binding already minted
//! and uses no client connection and no idempotency record. The fixture builds
//! the real data root and runtime, so these tests exercise the same writes a
//! connected client would cause.

#![cfg(unix)]

use crate::support;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use rsia_channel::ConversationKey;
use rsia_core::EventStore;
use rsia_core::config::BotCredential;
use rsia_core::config::channel::ResolvedBot;
use rsia_daemon::channel::settings::{AdapterLookup, BotKey, BotSettings, peer_hash};
use rsia_daemon::turn::{
    ChannelTurnInput, DeltaNotice, MessageCompletedNotice, SessionWarningNotice, ToolCallNotice,
    ToolResultNotice, TurnNotifier,
};
use rsia_protocol::{
    AgentId, BotId, ChannelDomain, ChannelId, ContentBlock, Disposition, MessageId, MessageRole,
    MessageSource, PeerId, PresetId, SessionEvent, SessionMessage, TargetKind, Timestamp, TurnId,
    WorkspaceId,
};
use rsia_storage::IdempotencyStore;
use rsia_testkit::ScriptedTurn;
use support::method_fixture::Fixture;

/// The producer a Feishu bot's messages carry.
const PRODUCER: &str = "channel:feishu/pa";

fn channel_message(text: &str) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text {
            text: text.to_string(),
        }],
        MessageSource {
            producer: PRODUCER.to_string(),
            form: None,
        },
        None,
        false,
        Timestamp::from_millis(1_793_232_000_000),
    )
    .expect("a channel user message is valid")
}

fn channel_input(
    session: rsia_protocol::SessionId,
    message: SessionMessage,
    turn_id: TurnId,
) -> ChannelTurnInput {
    ChannelTurnInput {
        session_id: session,
        turn_id,
        key: ConversationKey {
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("alice"),
            thread_id: None,
        },
        message,
        backlog: Vec::new(),
        sender_id: Some(PeerId::new("alice")),
        notifier: None,
    }
}

/// Wait until the spawned turn writes its terminal event.
async fn wait_for_turn_end(fixture: &Fixture) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if fixture
            .events()
            .iter()
            .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("the channel turn did not finish within 10s");
}

/// Records only the delta frames, so a test can inspect what the turn
/// reported without a connection.
#[derive(Default)]
struct RecordingNotifier {
    deltas: Mutex<Vec<(u64, String)>>,
}

impl RecordingNotifier {
    fn deltas(&self) -> Vec<(u64, String)> {
        self.deltas
            .lock()
            .expect("the recording notifier is not poisoned")
            .clone()
    }
}

impl TurnNotifier for RecordingNotifier {
    fn delta(&self, notice: &DeltaNotice) {
        self.deltas
            .lock()
            .expect("the recording notifier is not poisoned")
            .push((notice.offset, notice.text.clone()));
    }

    fn message_completed(&self, _notice: &MessageCompletedNotice) {}

    fn session_warning(&self, _notice: &SessionWarningNotice) {}

    fn tool_call(&self, _notice: &ToolCallNotice) {}

    fn tool_result(&self, _notice: &ToolResultNotice) {}
}

#[tokio::test]
async fn a_channel_turn_reports_deltas_to_the_attached_notifier() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let notifier = Arc::new(RecordingNotifier::default());
    let mut input = channel_input(fixture.session, channel_message("hello"), TurnId::new());
    input.notifier = Some(notifier.clone() as Arc<dyn TurnNotifier>);
    fixture
        .handler()
        .start_channel_turn(input)
        .await
        .expect("starts");
    wait_for_turn_end(&fixture).await;

    assert!(
        notifier.deltas().iter().any(|(_, text)| text == "hi"),
        "the attached notifier saw the assistant text"
    );
}

#[tokio::test]
async fn start_channel_turn_appends_a_user_message_and_turn_start_with_the_given_id() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let message = channel_message("hello");
    let message_id = message.id;
    let turn_id = TurnId::new();

    let receipt = handler
        .start_channel_turn(channel_input(fixture.session, message, turn_id))
        .await
        .expect("a channel turn starts");

    assert_eq!(receipt.turn_id, turn_id);
    assert_eq!(receipt.disposition, Disposition::Started);

    let events = fixture.store.read_from(fixture.session, 0, 16).unwrap();
    assert!(
        events.iter().any(|event| matches!(
            &event.event,
            SessionEvent::Message(stored) if stored.id == message_id
        )),
        "the channel message was appended"
    );
    assert!(
        events.iter().any(|event| matches!(
            &event.event,
            SessionEvent::TurnStart { turn_id: started, .. } if started == &turn_id
        )),
        "turn.start carries the given turn id"
    );

    wait_for_turn_end(&fixture).await;
}

#[tokio::test]
async fn the_message_source_producer_names_the_bot() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let message = channel_message("hello");
    assert_eq!(message.source.producer, "channel:feishu/pa");

    handler
        .start_channel_turn(channel_input(fixture.session, message, TurnId::new()))
        .await
        .expect("a channel turn starts");

    let stored = fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Message(stored) if stored.role == MessageRole::User => Some(stored),
            _ => None,
        })
        .expect("the user message was appended");
    assert_eq!(stored.source.producer, PRODUCER);

    wait_for_turn_end(&fixture).await;
}

#[tokio::test]
async fn start_channel_turn_uses_no_connection_and_no_idempotency_record() {
    let mut fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    let key = rsia_protocol::IdempotencyKey::parse("channel-event-1").expect("a valid key");

    handler
        .start_channel_turn(channel_input(
            fixture.session,
            channel_message("hello"),
            TurnId::new(),
        ))
        .await
        .expect("a channel turn starts");

    // The kernel path bypasses the idempotency table entirely.
    let stored = fixture
        .runtime
        .idempotency
        .get(fixture.agent.clone(), &key)
        .expect("the idempotency store reads");
    assert!(stored.is_none(), "no idempotency record was written");
    let rows: i64 = fixture
        .index
        .with_connection(|conn| {
            conn.query_row("SELECT COUNT(*) FROM idempotency_keys", [], |row| {
                row.get(0)
            })
        })
        .expect("count idempotency rows");
    assert_eq!(rows, 0, "the idempotency table stays empty");

    // The turn's notices address the kernel's sentinel connection, not the
    // fixture's registered client connection.
    assert!(
        fixture.inbound.try_recv().is_err(),
        "no client connection received the turn's notices"
    );

    wait_for_turn_end(&fixture).await;
}

#[tokio::test]
async fn current_model_reads_the_latest_turn_context() {
    let fixture = Fixture::new(vec![ScriptedTurn::Text {
        chunks: vec!["hi".into()],
        delay: None,
    }]);
    let handler = fixture.handler();
    handler
        .start_channel_turn(channel_input(
            fixture.session,
            channel_message("hello"),
            TurnId::new(),
        ))
        .await
        .expect("a channel turn starts");
    wait_for_turn_end(&fixture).await;

    assert_eq!(
        fixture
            .runtime
            .context
            .current_model(fixture.session)
            .expect("the latest context reads"),
        Some("test-model".to_string())
    );
}

#[tokio::test]
async fn current_model_is_none_before_the_first_turn() {
    let fixture = Fixture::new(Vec::new());

    assert_eq!(
        fixture
            .runtime
            .context
            .current_model(fixture.session)
            .expect("an empty session reads"),
        None
    );
}

fn resolved_bot() -> ResolvedBot {
    ResolvedBot {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        enabled: true,
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        preset_id: Some(PresetId::new()),
        credential: BotCredential::Feishu {
            app_id: "cli_a1b2c3".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!(
                "keychain:{}",
                rsia_core::config::channel_account("feishu", "pa")
            ),
            ack_emoji: "OnIt".to_string(),
        },
        part_interval_ms: 500,
        streaming: false,
        heartbeat: true,
        approval_timeout_secs: 300,
        approval_buttons: true,
        app_identity: "feishu:cli_a1b2c3".to_string(),
    }
}

#[test]
fn bot_settings_map_the_resolved_bot_and_keep_the_secret_reference_outside_the_target() {
    let bot = resolved_bot();
    let settings = BotSettings::from_resolved(&bot);

    assert_eq!(
        settings.key,
        BotKey {
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::new("pa"),
        }
    );
    assert!(settings.enabled);
    assert_eq!(settings.target.channel_id, ChannelId::new("feishu"));
    assert_eq!(settings.target.bot_id, BotId::new("pa"));
    assert_eq!(settings.target.agent_id, bot.agent_id);
    assert_eq!(settings.target.workspace_id, bot.workspace_id);
    assert_eq!(settings.target.preset_id, bot.preset_id);
    assert_eq!(settings.target.app_identity, "feishu:cli_a1b2c3");
    assert_eq!(
        settings.credential,
        BotCredential::Feishu {
            app_id: "cli_a1b2c3".to_string(),
            domain: ChannelDomain::Feishu,
            app_secret_ref: format!(
                "keychain:{}",
                rsia_core::config::channel_account("feishu", "pa")
            ),
            ack_emoji: "OnIt".to_string(),
        }
    );
    assert_eq!(settings.ack_emoji(), Some("OnIt"));
    assert_eq!(settings.part_interval_ms, 500);
}

#[test]
fn a_telegram_credential_exposes_no_ack_emoji() {
    let mut bot = resolved_bot();
    bot.channel_id = ChannelId::new("telegram");
    bot.credential = BotCredential::Telegram {
        bot_token_ref: format!(
            "keychain:{}",
            rsia_core::config::channel_account("telegram", "pa")
        ),
        api_base: "https://api.telegram.org".into(),
        proxy: None,
    };
    let settings = BotSettings::from_resolved(&bot);
    assert_eq!(settings.key.channel_id, ChannelId::new("telegram"));
    assert_eq!(settings.ack_emoji(), None);
}

#[test]
fn peer_hash_is_the_first_eight_lowercase_hex_characters_of_sha256() {
    let hash = peer_hash(&PeerId::new("ou_peer"));

    assert_eq!(hash, "7af27be9");
    assert_eq!(hash.len(), 8);
    assert_ne!(hash, peer_hash(&PeerId::new("ou_other")));
}

/// The lookup is a trait other modules implement; this test pins its shape so
/// a signature change breaks here first.
struct StaticLookup {
    settings: Arc<BotSettings>,
}

impl AdapterLookup for StaticLookup {
    fn adapter(&self, _key: &BotKey) -> Option<Arc<dyn rsia_channel::ChannelAdapter>> {
        None
    }

    fn settings(&self, key: &BotKey) -> Option<Arc<BotSettings>> {
        (key == &self.settings.key).then(|| Arc::clone(&self.settings))
    }

    fn keys(&self) -> Vec<BotKey> {
        vec![self.settings.key.clone()]
    }
}

#[test]
fn adapter_lookup_returns_settings_by_key() {
    let settings = Arc::new(BotSettings::from_resolved(&resolved_bot()));
    let lookup = StaticLookup {
        settings: Arc::clone(&settings),
    };
    let key = settings.key.clone();

    assert_eq!(
        lookup.settings(&key).map(|found| found.key.clone()),
        Some(key.clone())
    );
    assert_eq!(lookup.keys(), vec![key.clone()]);
    assert!(lookup.adapter(&key).is_none());
}
