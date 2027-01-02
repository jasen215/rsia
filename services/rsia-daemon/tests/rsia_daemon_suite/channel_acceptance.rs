//! Channel acceptance groups 1-6 (spec 110 §7).
//!
//! Every test drives the real `ChannelService` over the shared method fixture,
//! a fake adapter, and a scripted provider, so the assertions are the observable
//! AC behaviours: sessions, targets, outbox rows, adapter sends, and log text.

#![cfg(unix)]
// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
#![allow(dead_code)]

use crate::support;

use std::time::{Duration, Instant};

use rsia_channel::{
    ChannelError, IngestOutcome, RejectReason, SendErrorKind, SendFailure, channel_producer,
};
use rsia_core::EventStore;
use rsia_core::config::BotCredential;
use rsia_daemon::ConfigServiceError;
use rsia_daemon::channel::pairing::ApproveRequest;
use rsia_daemon::channel::queues::QueuedTurn;
use rsia_daemon::channel::settings::{BotKey, BotSettings};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    AgentId, BindingId, BindingStatus, BotId, ChannelId, ChannelPhase, ContentBlock,
    ConversationKey, ErrorCode, GroupToolProfile, MemoryInjection, MessageId, MessageRole,
    MessageSource, PairingId, PartId, PeerId, SessionEvent, SessionId, SessionMessage, TargetKind,
    Timestamp, ToolCallId, TurnId,
};
use rsia_storage::channel::{
    ATTEMPTING_RECOVERY_PREFIX, ChannelBindingRow, ChannelConversationRow, ChannelOutboxRow,
    ChannelPairingRow, ChannelReactionRow, OutboundFormat, OutboundLane, OutboundStatus,
};
use rsia_testkit::ScriptedTurn;
use rusqlite::OptionalExtension;
use serde_json::json;
use sha2::{Digest, Sha256};
use support::channel_fixture::{ChannelFixture, bot, event, telegram_bot};

/// The fixed secret a peer injects into a user message.
const INJECTED_TOKEN: &str = "sk-test-1234567890abcdef";

/// A secret-shaped token the scripted assistant emits, so AC-17 proves the
/// outbox redacts a reply instead of relying on a plain-text reply.
const REPLY_TOKEN: &str = "sk-abcdefghijklmnop1234";

/// One scripted assistant turn; the fixture only needs the turn to finish.
fn text_turn(text: &str) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec![text.to_string()],
        delay: None,
    }
}

/// Multi-chunk output for delivery timing cases that need an in-flight reply.
fn delivery_turn(text: &str) -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec![text.to_string(), "done".to_string()],
        delay: Some(Duration::from_millis(20)),
    }
}

/// The bot key the fixture built for `name`.
fn key_of(fixture: &ChannelFixture, name: &str) -> BotKey {
    fixture
        .adapters
        .keys()
        .find(|key| key.bot_id == BotId::new(name))
        .cloned()
        .expect("the fixture builds one adapter per bot")
}

/// Bind one peer to one bot and return the binding id.
fn bind(fixture: &ChannelFixture, key: &BotKey, peer: &str) -> BindingId {
    let now = Timestamp::from_millis(1_793_232_000_000);
    let binding_id = BindingId::new();
    fixture
        .base
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id,
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: now,
            updated_at: now,
        })
        .expect("insert the binding");
    binding_id
}

/// One stored binding row.
fn binding_row(fixture: &ChannelFixture, key: &BotKey, peer: &str) -> Option<ChannelBindingRow> {
    fixture
        .base
        .index
        .channel_binding(
            &key.channel_id,
            &key.bot_id,
            TargetKind::Direct,
            &PeerId::new(peer),
        )
        .expect("read the binding")
}

/// Insert one conversation row and return its Session.
fn insert_conversation(
    fixture: &ChannelFixture,
    key: &BotKey,
    peer: &str,
    binding: BindingId,
) -> SessionId {
    let session = SessionId::new();
    fixture
        .base
        .index
        .channel_upsert_conversation(&ChannelConversationRow {
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            thread_id: None,
            binding_id: binding,
            session_id: session,
            last_turn_id: None,
            updated_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .expect("insert the conversation");
    session
}

/// Every pending pairing row of one bot.
fn pairings(fixture: &ChannelFixture, key: &BotKey) -> Vec<ChannelPairingRow> {
    fixture
        .base
        .index
        .channel_pairings(Some(&key.channel_id), Some(&key.bot_id))
        .expect("read the pairings")
}

/// The settings the fixture built for `name`.
fn settings_of(fixture: &ChannelFixture, name: &str) -> BotSettings {
    fixture
        .bots()
        .into_iter()
        .find(|settings| settings.key.bot_id == BotId::new(name))
        .expect("the fixture builds one settings entry per bot")
}

/// The `ConfigInvalid` code and `details.field` of a failed apply.
fn invalid_field(error: &ConfigServiceError) -> (ErrorCode, String) {
    let object = error.to_error_object();
    assert_eq!(object.code_enum(), ErrorCode::ConfigInvalid, "{error}");
    let field = object
        .data
        .as_ref()
        .and_then(|data| data.get("details"))
        .and_then(|details| details.get("field"))
        .and_then(|field| field.as_str())
        .unwrap_or_default()
        .to_string();
    (object.code_enum(), field)
}

/// The Session one peer talks to on one bot.
fn session_for(fixture: &ChannelFixture, key: &BotKey, peer: &str) -> Option<String> {
    fixture.base.index.with_connection(|conn| {
        conn.query_row(
            "SELECT session_id FROM channel_conversations \
             WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = 'direct' \
               AND target_id = ?3 AND thread_id = ''",
            rusqlite::params![key.channel_id.as_str(), key.bot_id.as_str(), peer],
            |row| row.get::<_, String>(0),
        )
        .ok()
    })
}

/// The agent and workspace one Session was created on.
fn session_target(fixture: &ChannelFixture, session: &str) -> (String, String) {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT agent_id, workspace_id FROM sessions WHERE id = ?1",
                [session],
                |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)),
            )
        })
        .expect("the session row")
}

/// The configured target of one bot, from `channel.status`.
fn bot_target(fixture: &ChannelFixture, name: &str) -> (String, String) {
    let status = fixture.service.status();
    let row = status
        .iter()
        .find(|row| row.bot_id == BotId::new(name))
        .expect("the bot has a status row");
    (
        row.agent_id
            .clone()
            .expect("the bot target has an agent")
            .to_string(),
        row.workspace_id
            .clone()
            .expect("the bot target has a workspace")
            .to_string(),
    )
}

/// One bot's `channel.status` row.
fn status_of(fixture: &ChannelFixture, name: &str) -> Option<rsia_protocol::BotStatus> {
    fixture
        .service
        .status()
        .into_iter()
        .find(|row| row.bot_id == BotId::new(name))
}

/// The number of `TurnStart` events across every Session in the data root.
fn turn_start_count(fixture: &ChannelFixture) -> usize {
    let sessions: Vec<String> = fixture.base.index.with_connection(|conn| {
        let mut statement = conn
            .prepare("SELECT id FROM sessions")
            .expect("list sessions");
        let rows = statement
            .query_map([], |row| row.get::<_, String>(0))
            .expect("query sessions");
        rows.collect::<Result<Vec<_>, _>>()
            .expect("collect sessions")
    });
    sessions
        .into_iter()
        .map(|text| {
            let session = rsia_protocol::SessionId::parse(&text)
                .unwrap_or_else(|error| panic!("the session id {text} does not parse: {error}"));
            let events = fixture
                .base
                .store
                .read_from(session, 0, 4096)
                .unwrap_or_else(|error| panic!("read the event log of session {text}: {error}"));
            events
                .iter()
                .filter(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
                .count()
        })
        .sum()
}

/// The `channel_inbound` rows recorded for one event id.
fn inbound_count(fixture: &ChannelFixture, external_id: &str) -> i64 {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT count(*) FROM channel_inbound WHERE external_id = ?1",
                [external_id],
                |row| row.get::<_, i64>(0),
            )
        })
        .expect("count channel_inbound")
}

/// The live bindings one peer holds on one bot.
fn binding_count(fixture: &ChannelFixture, key: &BotKey, peer: &str) -> i64 {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT count(*) FROM channel_bindings \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = 'direct' \
                   AND target_id = ?3 AND status = 'normal'",
                rusqlite::params![key.channel_id.as_str(), key.bot_id.as_str(), peer],
                |row| row.get::<_, i64>(0),
            )
        })
        .expect("count channel_bindings")
}

/// Every `(bot_id, body, status)` outbox row.
fn outbox_rows(fixture: &ChannelFixture) -> Vec<(String, String, String)> {
    fixture.base.index.with_connection(|conn| {
        let mut statement = conn
            .prepare("SELECT bot_id, body, status FROM channel_outbox ORDER BY bot_id, part_no")
            .expect("prepare the outbox query");
        let rows = statement
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })
            .expect("query the outbox");
        rows.collect::<Result<Vec<_>, _>>()
            .expect("collect the outbox")
    })
}

/// The bodies of every outbox row addressed to one peer.
fn outbox_bodies_for_peer(fixture: &ChannelFixture, peer: &str) -> Vec<String> {
    fixture.base.index.with_connection(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT body FROM channel_outbox WHERE target_id = ?1 \
                 ORDER BY created_at, part_no",
            )
            .expect("prepare the outbox query");
        let rows = statement
            .query_map([peer], |row| row.get::<_, String>(0))
            .expect("query the outbox");
        rows.collect::<Result<Vec<_>, _>>()
            .expect("collect the outbox")
    })
}

/// The `ABCD-EFGH` code the pairing reply quotes.
fn pairing_code(body: &str) -> String {
    let start = body.find('`').expect("the pairing reply quotes the code") + 1;
    let rest = &body[start..];
    let end = rest.find('`').expect("the pairing reply closes the quote");
    rest[..end].to_string()
}

/// A Direct approval named by one display code.
fn approve_of(code: &str, bot_id: Option<&BotId>) -> ApproveRequest {
    ApproveRequest {
        code: Some(code.to_string()),
        bot_id: bot_id.cloned(),
        ..ApproveRequest::default()
    }
}

/// The stored hash of one normalized pairing code.
fn code_hash(normalized: &str) -> String {
    let digest = Sha256::digest(normalized.as_bytes());
    let mut hash = String::with_capacity(64);
    for byte in digest {
        hash.push_str(&format!("{byte:02x}"));
    }
    hash
}

/// Insert one pending pairing row with controlled timestamps.
fn insert_pairing(
    fixture: &ChannelFixture,
    key: &BotKey,
    peer: &str,
    normalized: &str,
    created_at: i64,
    expires_at: i64,
) {
    fixture
        .base
        .index
        .channel_insert_pairing(&ChannelPairingRow {
            pending_id: PairingId::new(),
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new(peer),
            code_hash: Some(code_hash(normalized)),
            requester_id: PeerId::new(peer),
            requester_label: None,
            label: None,
            created_at: Timestamp::from_millis(created_at),
            expires_at: Timestamp::from_millis(expires_at),
        })
        .expect("insert the pairing row");
}

/// Read the daemon log after flushing the writer.
fn log_text(fixture: &ChannelFixture) -> String {
    fixture.base.runtime.log.flush();
    std::fs::read_to_string(fixture.base.paths.logs.join("daemon.log"))
        .expect("the daemon log is readable")
}

/// One outbox row with the test's defaults: plain, pending, interactive.
fn base_row(
    key: &BotKey,
    peer: &str,
    turn: Option<TurnId>,
    part_no: u32,
    body: &str,
    now: Timestamp,
) -> ChannelOutboxRow {
    ChannelOutboxRow {
        part_id: PartId::new(),
        channel_id: key.channel_id.clone(),
        bot_id: key.bot_id.clone(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new(peer),
        thread_id: None,
        turn_id: turn,
        part_no,
        body: body.to_string(),
        plain_body: None,
        format: OutboundFormat::Plain,
        status: OutboundStatus::Pending,
        lane: OutboundLane::Interactive,
        attempts: 0,
        next_attempt_at: None,
        platform_message_id: None,
        reply_to: None,
        created_at: now,
        updated_at: now,
    }
}

/// Insert every row in one transaction.
fn insert_outbox(fixture: &ChannelFixture, rows: &[ChannelOutboxRow]) {
    fixture
        .base
        .index
        .channel_outbox_insert_all(rows)
        .expect("insert the outbox rows");
}

/// The number of `channel_outbox` rows one bot still has pending.
fn pending_count(fixture: &ChannelFixture, key: &BotKey) -> u64 {
    fixture
        .base
        .index
        .channel_outbox_pending_count(&key.channel_id, &key.bot_id)
        .expect("count the pending rows")
}

/// `(status, next_attempt_at, format, body, plain_body)` of one row.
fn row_state(
    fixture: &ChannelFixture,
    part_id: PartId,
) -> (String, Option<i64>, String, String, String) {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT status, next_attempt_at, format, body, COALESCE(plain_body, '') \
                 FROM channel_outbox WHERE part_id = ?1",
                [part_id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<i64>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                    ))
                },
            )
        })
        .expect("the outbox row")
}

/// The first outbox part of one turn.
fn first_part(fixture: &ChannelFixture, turn: TurnId) -> PartId {
    fixture.base.index.with_connection(|conn| {
        conn.query_row(
            "SELECT part_id FROM channel_outbox WHERE turn_id = ?1 AND part_no = 1",
            [turn.to_string()],
            |row| row.get::<_, String>(0),
        )
        .map(|id| PartId::parse(&id).expect("stored part id"))
        .expect("first outbox part")
    })
}

/// The stored reply anchor of one outbox row.
fn row_reply_to(fixture: &ChannelFixture, part_id: PartId) -> Option<String> {
    fixture.base.index.with_connection(|conn| {
        conn.query_row(
            "SELECT reply_to FROM channel_outbox WHERE part_id = ?1",
            [part_id.to_string()],
            |row| row.get(0),
        )
        .expect("read the reply anchor")
    })
}

/// Every `part_no = 0` recovery prefix of one turn.
fn prefix_rows(fixture: &ChannelFixture, turn: TurnId) -> Vec<(u32, String)> {
    fixture
        .base
        .index
        .with_connection(|conn| {
            let mut statement = conn.prepare(
                "SELECT part_no, body FROM channel_outbox \
                     WHERE turn_id = ?1 AND part_no = 0 ORDER BY rowid",
            )?;
            let rows = statement.query_map([turn.to_string()], |row| {
                Ok((row.get::<_, u32>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        })
        .expect("the prefix rows")
}

/// The number of rows in one of the durable channel tables.
fn table_count(fixture: &ChannelFixture, table: &str) -> i64 {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(&format!("SELECT count(*) FROM {table}"), [], |row| {
                row.get(0)
            })
        })
        .expect("count the table")
}

/// The session and turn an accepted event produced.
fn accepted(outcome: Result<IngestOutcome, ChannelError>) -> (SessionId, TurnId) {
    match outcome.expect("the event is decided") {
        IngestOutcome::Accepted {
            session_id,
            turn_id,
        } => (session_id, turn_id),
        other => panic!("the event was not accepted: {other:?}"),
    }
}

/// The session a command addressed, when it names one.
fn command_session(outcome: Result<IngestOutcome, ChannelError>) -> Option<SessionId> {
    match outcome.expect("the command is decided") {
        IngestOutcome::Command { session_id } => session_id,
        other => panic!("the event was not a command: {other:?}"),
    }
}

/// Wait until `turn` has one outbox row marked `delivered`.
async fn wait_outbox_delivered(fixture: &ChannelFixture, turn: TurnId) {
    let turn_text = turn.to_string();
    wait_within(
        fixture,
        Duration::from_secs(5),
        "the outbox row is delivered",
        || {
            fixture
                .base
                .index
                .with_connection(|conn| {
                    conn.query_row(
                        "SELECT status, platform_message_id FROM channel_outbox \
                         WHERE turn_id = ?1",
                        [&turn_text],
                        |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
                    )
                    .optional()
                    .expect("outbox row")
                })
                .is_some_and(|(status, id)| status == "delivered" && id.is_some())
        },
    )
    .await;
}

/// Poll `check` until it holds, failing after `limit`.
async fn wait_within<F>(fixture: &ChannelFixture, limit: Duration, what: &str, mut check: F)
where
    F: FnMut() -> bool,
{
    let deadline = Instant::now() + limit;
    while Instant::now() < deadline {
        if check() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    fixture.base.runtime.log.flush();
    panic!("{what} did not happen within {limit:?}");
}

/// AC-10, AC-11, AC-18, AC-19, AC-20, AC-26, AC-31: one bot's backlog never
/// blocks another, the interactive lane wins, restart adds one duplicate
/// prefix, a rate limit yields, parts stay ordered and serial, retention caps
/// the table, and a refused card falls back to plain text.
#[tokio::test]
async fn acceptance_outbox_priority_and_failure() {
    // AC-10: 20 background parts back up `work`, while `pa` still sends its one
    // interactive part within a second; the workers are allocated per bot.
    let fixture = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let pa = key_of(&fixture, "pa");
    let work = key_of(&fixture, "work");
    fixture.adapters[&work].set_send_delay(Duration::from_millis(200));
    let now = fixture.base.runtime.clock.now();
    let backlog: Vec<ChannelOutboxRow> = (0..20)
        .map(|i| {
            let mut row = base_row(&work, "work-peer", None, 1, &format!("background {i}"), now);
            row.lane = OutboundLane::Background;
            row
        })
        .collect();
    insert_outbox(&fixture, &backlog);
    insert_outbox(
        &fixture,
        &[base_row(&pa, "pa-peer", None, 1, "pa reply", now)],
    );
    fixture.service.start().await;
    // The send workers park only after the supervisors have started the
    // adapters; notifying before that would miss the waiters and the test
    // would be measuring the one-second safety tick instead of the workers.
    fixture
        .wait_until("both adapters listen", || {
            fixture.adapters[&pa].starts() > 0 && fixture.adapters[&work].starts() > 0
        })
        .await;
    tokio::time::sleep(Duration::from_millis(20)).await;
    let started = Instant::now();
    fixture.service.outbox().waker().notify_waiters();
    wait_within(
        &fixture,
        Duration::from_secs(1),
        "pa sends behind work's backlog",
        || !fixture.adapters[&pa].sends().is_empty(),
    )
    .await;
    let sent_at = fixture.adapters[&pa].send_instants();
    assert!(
        sent_at[0].duration_since(started) < Duration::from_secs(1),
        "pa's part left within a second of the backlog: {:?}",
        sent_at[0].duration_since(started)
    );
    assert!(
        pending_count(&fixture, &work) > 0,
        "work still holds its backlog"
    );
    fixture.service.shutdown().await;

    // AC-11: the interactive lane wins even when it is the newest row, and the
    // background lane keeps one reserved slot without taking both.
    let lanes = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let lane_key = key_of(&lanes, "pa");
    let lane_now = lanes.base.runtime.clock.now();
    let mut background: Vec<ChannelOutboxRow> = (0..10)
        .map(|i| {
            let mut row = base_row(
                &lane_key,
                "peer",
                None,
                1,
                &format!("background {i}"),
                lane_now,
            );
            row.lane = OutboundLane::Background;
            row
        })
        .collect();
    // The interactive row is newer, so only the lane rule can make it win.
    let mut interactive = base_row(&lane_key, "peer", None, 1, "interactive", lane_now);
    interactive.created_at = Timestamp::from_millis(lane_now.as_millis() + 10);
    background.push(interactive);
    insert_outbox(&lanes, &background);
    let claim = |in_flight: u32| {
        lanes
            .base
            .index
            .channel_outbox_claim(
                &lane_key.channel_id,
                &lane_key.bot_id,
                lane_now,
                in_flight,
                1,
            )
            .expect("claim a due row")
    };
    let claimed = claim(0).expect("the interactive row is due");
    assert_eq!(claimed.body, "interactive", "interactive is claimed first");
    lanes
        .base
        .index
        .channel_outbox_delivered(claimed.part_id, "", lane_now)
        .expect("mark the interactive row delivered");
    let claimed = claim(0).expect("the reserved background slot is usable");
    assert_eq!(claimed.lane, OutboundLane::Background);
    assert_eq!(claimed.body, "background 0", "the oldest background row");
    assert!(
        claim(1).is_none(),
        "one background in flight fills the half of the two slots"
    );

    // AC-18: a restart re-sends only the in-flight parts, once, behind one
    // fixed duplicate prefix; a delivered part is never re-sent.
    let restart = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let restart_key = key_of(&restart, "pa");
    let restart_now = restart.base.runtime.clock.now();
    let turn = TurnId::new();
    let mut delivered = base_row(
        &restart_key,
        "alice",
        Some(turn),
        1,
        "part one",
        restart_now,
    );
    delivered.status = OutboundStatus::Delivered;
    let mut in_flight = base_row(
        &restart_key,
        "alice",
        Some(turn),
        2,
        "part two",
        restart_now,
    );
    in_flight.status = OutboundStatus::Attempting;
    in_flight.attempts = 1;
    let mut in_flight_three = base_row(
        &restart_key,
        "alice",
        Some(turn),
        3,
        "part three",
        restart_now,
    );
    in_flight_three.status = OutboundStatus::Attempting;
    in_flight_three.attempts = 1;
    insert_outbox(
        &restart,
        &[
            delivered.clone(),
            in_flight.clone(),
            in_flight_three.clone(),
        ],
    );
    restart
        .outbox
        .recover()
        .expect("recover the in-flight parts");
    let prefixes = prefix_rows(&restart, turn);
    assert_eq!(prefixes.len(), 1, "exactly one duplicate prefix");
    assert_eq!(prefixes[0].0, 0, "the prefix is part_no 0");
    assert_eq!(prefixes[0].1, ATTEMPTING_RECOVERY_PREFIX);
    assert_eq!(row_state(&restart, delivered.part_id).0, "delivered");
    assert_eq!(row_state(&restart, in_flight.part_id).0, "pending");
    assert_eq!(row_state(&restart, in_flight_three.part_id).0, "pending");
    let _ = restart.outbox.drain_bot(&restart_key, 0).await;
    let sends = restart.adapters[&restart_key].sends();
    assert_eq!(
        sends,
        vec![
            ATTEMPTING_RECOVERY_PREFIX.to_string(),
            "part two".to_string(),
            "part three".to_string()
        ],
        "the prefix leads and the delivered part is absent"
    );

    // AC-19: a rate limit above 60s parks `work`'s row instead of sleeping in
    // the worker, so `pa` is still served immediately.
    let yield_fixture = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let pa = key_of(&yield_fixture, "pa");
    let work = key_of(&yield_fixture, "work");
    let yield_now = yield_fixture.base.runtime.clock.now();
    yield_fixture.adapters[&work].fail_next_send(SendFailure::Retryable {
        kind: SendErrorKind::RateLimited,
        retry_after: Some(Duration::from_secs(120)),
    });
    let mut work_row = base_row(&work, "work-peer", None, 1, "rate limited", yield_now);
    let work_id = work_row.part_id;
    // Insert and drain one at a time so the work row is the only claimable row.
    work_row.status = OutboundStatus::Pending;
    insert_outbox(&yield_fixture, &[work_row]);
    let _ = yield_fixture.outbox.drain_bot(&work, 0).await;
    let (status, next, _, _, _) = row_state(&yield_fixture, work_id);
    assert_eq!(status, "pending", "a retryable failure is not terminal");
    assert!(
        next.expect("a parked row has a next attempt") >= yield_now.as_millis() + 60_000,
        "the retry is parked beyond the yield threshold"
    );
    insert_outbox(
        &yield_fixture,
        &[base_row(&pa, "pa-peer", None, 1, "pa reply", yield_now)],
    );
    let started = Instant::now();
    let _ = yield_fixture.outbox.drain_bot(&pa, 0).await;
    let sent_at = yield_fixture.adapters[&pa].send_instants();
    assert_eq!(sent_at.len(), 1, "pa sent its part");
    assert!(
        sent_at[0].duration_since(started) < Duration::from_secs(1),
        "the other bot is served while work is parked"
    );

    // AC-20: three parts of one turn leave in part order, one at a time.
    let ordered = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let ordered_key = key_of(&ordered, "pa");
    let ordered_now = ordered.base.runtime.clock.now();
    let turn = TurnId::new();
    let parts: Vec<ChannelOutboxRow> = (1..=3)
        .map(|part_no| {
            base_row(
                &ordered_key,
                "alice",
                Some(turn),
                part_no,
                &format!("part {part_no}"),
                ordered_now,
            )
        })
        .collect();
    insert_outbox(&ordered, &parts);
    let _ = ordered.outbox.drain_bot(&ordered_key, 0).await;
    let adapter = &ordered.adapters[&ordered_key];
    assert_eq!(
        adapter.sends(),
        vec![
            "part 1".to_string(),
            "part 2".to_string(),
            "part 3".to_string()
        ],
        "parts arrive in part_no order"
    );
    assert_eq!(adapter.max_in_flight(), 1, "one send at a time per bot");

    // AC-26: the cap deletes the oldest terminal rows, and a delivered row
    // past the seven-day window is pruned even under the cap.
    let retention = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let retention_key = key_of(&retention, "pa");
    let retention_now = retention.base.runtime.clock.now();
    let base = retention_now.as_millis();
    let mut rows: Vec<ChannelOutboxRow> = (0..2001)
        .map(|i| {
            let mut row = base_row(
                &retention_key,
                "peer",
                None,
                1,
                &format!("row {i}"),
                retention_now,
            );
            row.status = OutboundStatus::Delivered;
            row.created_at = Timestamp::from_millis(base + i);
            row.updated_at = Timestamp::from_millis(base + i);
            row
        })
        .collect();
    let oldest_recent = rows[0].part_id;
    let newest = rows[2000].part_id;
    let mut expired = base_row(&retention_key, "peer", None, 1, "expired", retention_now);
    expired.status = OutboundStatus::Delivered;
    expired.created_at = Timestamp::from_millis(base - 8 * 24 * 60 * 60 * 1000);
    expired.updated_at = expired.created_at;
    let expired_id = expired.part_id;
    rows.push(expired);
    insert_outbox(&retention, &rows);
    retention.outbox.prune().expect("prune the outbox");
    assert_eq!(
        table_count(&retention, "channel_outbox"),
        2000,
        "the cap holds"
    );
    assert!(
        row_exists(&retention, expired_id).is_none(),
        "a delivered row older than seven days is deleted"
    );
    assert!(
        row_exists(&retention, oldest_recent).is_none(),
        "the oldest terminal row over the cap is deleted"
    );
    assert!(
        row_exists(&retention, newest).is_some(),
        "the newest terminal row survives"
    );

    // AC-31: the first card part is refused by the platform, that part is
    // re-sent as its plain fallback, and the other parts are unaffected.
    let cards = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let card_key = key_of(&cards, "pa");
    let card_now = cards.base.runtime.clock.now();
    let turn = TurnId::new();
    let card_rows: Vec<ChannelOutboxRow> = (1..=3)
        .map(|part_no| {
            let mut row = base_row(
                &card_key,
                "alice",
                Some(turn),
                part_no,
                &format!("card {part_no}"),
                card_now,
            );
            row.format = OutboundFormat::Card;
            row.plain_body = Some(format!("plain {part_no}"));
            row
        })
        .collect();
    let first = card_rows[0].part_id;
    cards.adapters[&card_key].fail_next_send(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    });
    insert_outbox(&cards, &card_rows);
    let _ = cards.outbox.drain_bot(&card_key, 0).await;
    let adapter = &cards.adapters[&card_key];
    assert_eq!(
        adapter.sends(),
        vec![
            "card 1".to_string(),
            "plain 1".to_string(),
            "card 2".to_string(),
            "card 3".to_string()
        ],
        "the refused card is retried once as plain text"
    );
    let (status, _, format, body, _) = row_state(&cards, first);
    assert_eq!(status, "delivered");
    assert_eq!(format, "plain", "the fallback row is plain");
    assert_eq!(body, "plain 1", "the builtin fallback uses plain_body");
}

/// AC-23: `/stop` cancels, `/new` switches with the old session kept, and
/// `/status` only reads.
#[tokio::test]
async fn acceptance_control_and_approval() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![ScriptedTurn::TextThenHang {
            chunks: vec!["thinking".to_string()],
        }],
    );
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    let peer = ConversationKey {
        channel_id: pa.channel_id.clone(),
        bot_id: pa.bot_id.clone(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("alice"),
        thread_id: None,
    };
    let (old_session, _) = accepted(
        fixture
            .ingest(
                &pa,
                event(
                    &fixture,
                    &pa,
                    "alice",
                    Some("long task"),
                    true,
                    "evt-control",
                ),
            )
            .await,
    );
    fixture
        .wait_until("the turn is running", || {
            fixture.service.queues().running(&peer).is_some()
        })
        .await;

    // AC-23: `/stop` cancels the in-flight turn and says so.
    let addressed = command_session(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("/stop"), true, "evt-stop"),
            )
            .await,
    );
    assert_eq!(addressed, Some(old_session), "/stop names the session");
    fixture
        .wait_until("the cancelled turn ends", || {
            fixture.base.runtime.active.active(old_session).is_none()
        })
        .await;
    fixture.drain(&pa).await;
    assert!(
        outbox_bodies_for_peer(&fixture, "alice")
            .iter()
            .any(|body| body == "Stopped"),
        "/stop replies Stopped"
    );

    // AC-23: `/status` reads the short id, model, activity, and pending count
    // without changing any durable conversation row.
    let tables = [
        "sessions",
        "channel_conversations",
        "channel_bindings",
        "channel_pairing",
    ];
    let before: Vec<i64> = tables
        .iter()
        .map(|table| table_count(&fixture, table))
        .collect();
    command_session(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("/status"), true, "evt-status"),
            )
            .await,
    );
    let after: Vec<i64> = tables
        .iter()
        .map(|table| table_count(&fixture, table))
        .collect();
    assert_eq!(before, after, "/status changes no durable row");
    assert_eq!(
        session_for(&fixture, &pa, "alice"),
        Some(old_session.to_string()),
        "/status does not switch the conversation"
    );
    let status = outbox_bodies_for_peer(&fixture, "alice")
        .last()
        .cloned()
        .expect("the status reply");
    let short: String = old_session.to_string().chars().take(8).collect();
    assert!(status.contains(&short), "the short session id: {status}");
    assert!(status.contains("test-model"), "the model: {status}");
    assert!(status.contains("idle"), "the activity: {status}");
    assert!(status.contains("Pending"), "the pending count: {status}");

    // AC-23: `/new` switches the conversation and leaves the old session
    // readable.
    let new_session = command_session(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("/new"), true, "evt-new"),
            )
            .await,
    )
    .expect("/new creates a session");
    assert_ne!(new_session, old_session);
    assert_eq!(
        session_for(&fixture, &pa, "alice"),
        Some(new_session.to_string()),
        "the conversation points at the new session"
    );
    assert!(
        !fixture
            .base
            .store
            .read_from(old_session, 0, 4096)
            .expect("the old session stays readable")
            .is_empty(),
        "the old session keeps its events"
    );
}

/// AC-24: the channel peer receives the fixed approval prompt and the daemon
/// logs `no_approver_channel` when a tool call is denied for lack of an
/// approver.
///
/// The prompt is enqueued at the denial site, not when the turn ends: the
/// runtime treats the denial as a tool result and continues the model loop, so
/// `TurnEnd` need not carry `ErrorCode::ApprovalDenied`.
#[tokio::test]
async fn acceptance_approval_denied_sends_the_fixed_prompt() {
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_write").expect("a non-empty tool id"),
        json!({ "path": "denied.txt", "content": "denied\n", "force_write": true }),
    );
    let fixture = ChannelFixture::new(vec![bot("pa")], vec![ScriptedTurn::ToolCalls(vec![call])]);
    fixture.base.set_preset_approval("never");
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    let (session, _) = accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("write"), true, "evt-denied"),
            )
            .await,
    );
    // Every channel turn now freezes `ApprovalRoute::Channel`, so the peer is
    // the approver. The fixed prompt remains the fallback for a route that
    // cannot resolve, which is what an identity clear or a hard rebind leaves
    // behind: the conversation row is gone, the frozen scope row is not.
    fixture
        .base
        .index
        .with_connection(|conn| conn.execute("DELETE FROM channel_conversations", []))
        .expect("the conversation row is removable");
    fixture
        .wait_until("the turn ends", || fixture.turn_finished())
        .await;
    // The denial is journaled as a failed tool result that names the missing
    // approver, and the daemon logs the rule (`approval.no_approver`).
    let events = fixture
        .base
        .store
        .read_from(session, 0, 4096)
        .expect("the approval session log");
    let denied = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == rsia_protocol::MessageRole::Tool => {
                Some(message)
            }
            _ => None,
        })
        .expect("the denied call is journaled");
    assert!(denied.is_error, "the call is recorded as refused");
    let text: String = denied
        .content
        .iter()
        .filter_map(|block| match block {
            rsia_protocol::ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(text.contains("approval_denied"), "{text}");
    assert!(
        text.contains("no_approver"),
        "the denial names the missing approver: {text}"
    );
    fixture
        .wait_until("the turn ends", || fixture.turn_finished())
        .await;
    fixture
        .wait_until("the denial reply is queued", || fixture.outbox_rows() >= 1)
        .await;
    let _ = fixture.outbox.drain_bot(&pa, 0).await;
    let bodies = outbox_bodies_for_peer(&fixture, "alice");
    assert!(
        bodies
            .iter()
            .any(|body| body == "This action needs your approval on the computer"),
        "the fixed approval prompt: {bodies:?}"
    );
    assert!(
        log_text(&fixture).contains("no_approver_channel"),
        "the outbox names the missing approver channel"
    );
    assert!(
        log_text(&fixture).contains("approval.no_approver"),
        "the denied call is logged"
    );
}

/// A streaming bot runs the whole service path: the queue attaches a draft,
/// the turn's deltas edit one preview, and the final first part settles it so
/// the outbox sends nothing for a single-part answer.
#[tokio::test]
async fn acceptance_streaming_draft_settles_the_preview() {
    let mut streaming = bot("pa");
    streaming.streaming = true;
    let fixture = ChannelFixture::new(vec![streaming], vec![text_turn("the answer")]);
    let key = key_of(&fixture, "pa");
    fixture.adapters[&key].enable_edit("om_preview");
    bind(&fixture, &key, "ou_stream");

    let outcome = fixture
        .ingest(
            &key,
            event(
                &fixture,
                &key,
                "ou_stream",
                Some("hello"),
                true,
                "evt-stream",
            ),
        )
        .await
        .expect("the direct message is admitted");
    let (_session, turn) = accepted(Ok(outcome));
    wait_outbox_delivered(&fixture, turn).await;

    let adapter = &fixture.adapters[&key];
    assert_eq!(adapter.sends().len(), 1, "only the preview was sent");
    let edits = adapter.edits();
    assert!(!edits.is_empty(), "the preview was edited");
    assert!(
        edits.iter().all(|(id, _)| id == "om_preview"),
        "every edit addressed the preview"
    );
    assert_eq!(
        edits.last().map(|(_, text)| text.as_str()),
        Some("the answer"),
        "the final edit carries the durable answer"
    );
    fixture.service.shutdown().await;
}

/// AC-1 through the whole service: with `streaming` off, even an edit-capable
/// adapter draws one message and no preview edit at all.
#[tokio::test]
async fn acceptance_streaming_off_sends_one_message_without_edits() {
    let fixture = ChannelFixture::new(vec![bot("pa")], vec![text_turn("the answer")]);
    let key = key_of(&fixture, "pa");
    // The capability is on; only the bot switch is off.
    fixture.adapters[&key].enable_edit("om_preview");
    bind(&fixture, &key, "ou_off");

    let outcome = fixture
        .ingest(
            &key,
            event(&fixture, &key, "ou_off", Some("hello"), true, "evt-off"),
        )
        .await
        .expect("the direct message is admitted");
    let (_session, turn) = accepted(Ok(outcome));
    wait_outbox_delivered(&fixture, turn).await;

    let adapter = &fixture.adapters[&key];
    assert!(adapter.edits().is_empty(), "no preview was edited");
    assert_eq!(adapter.sends().len(), 1, "one message only");
    fixture.service.shutdown().await;
}

/// AC-28, AC-29: the ack receipt is placed within a second and withdrawn after
/// every reply part settles; the sweep retries a refused withdrawal until the
/// platform reports the reaction gone.
async fn delivery_fixture(interval: u32, streaming: bool) -> (ChannelFixture, BotKey) {
    let mut settings = bot("pa");
    settings.part_interval_ms = interval;
    settings.streaming = streaming;
    let mut fixture = ChannelFixture::new(vec![settings], vec![delivery_turn("the answer")]);
    let key = key_of(&fixture, "pa");
    bind(&fixture, &key, "alice");
    fixture.service.start().await;
    let adapter = fixture.factory.latest("pa").expect("started adapter");
    adapter.script_reaction_id("re_1");
    fixture.adapters.insert(key.clone(), adapter);
    (fixture, key)
}

async fn start_delivery_async(fixture: &ChannelFixture, key: &BotKey) -> TurnId {
    accepted(
        fixture
            .ingest(
                key,
                event(fixture, key, "alice", Some("hello"), true, "evt-delivery"),
            )
            .await,
    )
    .1
}

fn delivery_rows(fixture: &ChannelFixture, turn: TurnId) -> Vec<(u32, String)> {
    fixture.base.index.with_connection(|conn| {
        let mut statement = conn
            .prepare(
                "SELECT part_no, status FROM channel_outbox WHERE turn_id = ?1 ORDER BY part_no",
            )
            .unwrap();
        statement
            .query_map([turn.to_string()], |row| Ok((row.get(0)?, row.get(1)?)))
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
    })
}

async fn delivery_done(fixture: &ChannelFixture, key: &BotKey, turn: TurnId) {
    fixture
        .wait_until("reply parts settle", || {
            !fixture
                .base
                .index
                .channel_outbox_turn_has_unfinished(turn)
                .unwrap()
        })
        .await;
    fixture
        .wait_until("receipt is withdrawn", || {
            fixture.adapters[key].reaction_removes().len() == 1
        })
        .await;
}

#[tokio::test]
async fn acceptance_reaction_stays_until_reply_send_completes() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("send is in flight", || {
            adapter.events().contains(&"send_started") && adapter.events().contains(&"add_returned")
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    let events = adapter.events();
    assert!(
        events
            .iter()
            .position(|event| *event == "add_returned")
            .unwrap()
            < events
                .iter()
                .position(|event| *event == "send_completed")
                .unwrap()
    );
    assert!(
        events
            .iter()
            .position(|event| *event == "send_completed")
            .unwrap()
            < events
                .iter()
                .position(|event| *event == "remove_started")
                .unwrap()
    );
    assert!(
        fixture.base.index.channel_reactions_for_turn(turn).unwrap()[0]
            .removed_at
            .is_some()
    );
}

#[tokio::test]
async fn acceptance_fast_delivery_and_slow_add_remove_once() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.hold_add();
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("fast reply settles", || {
            !delivery_rows(&fixture, turn).is_empty()
                && !fixture
                    .base
                    .index
                    .channel_outbox_turn_has_unfinished(turn)
                    .unwrap()
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    adapter.release_add();
    delivery_done(&fixture, &key, turn).await;
}

#[tokio::test]
async fn acceptance_slow_add_stores_row_until_delivery() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.hold_add();
    adapter.hold_send();
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("pending reply exists", || {
            !delivery_rows(&fixture, turn).is_empty()
        })
        .await;
    adapter.release_add();
    fixture
        .wait_until("add returns", || adapter.events().contains(&"add_returned"))
        .await;
    let rows = fixture.base.index.channel_reactions_for_turn(turn).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].removed_at, None);
    assert!(adapter.reaction_removes().is_empty());
    adapter.release_send();
    delivery_done(&fixture, &key, turn).await;
}

#[tokio::test]
async fn acceptance_reaction_waits_for_last_of_three_parts() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.use_parts(3);
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("first delivered and second sending", || {
            delivery_rows(&fixture, turn)
                .first()
                .is_some_and(|(_, status)| status == "delivered")
                && adapter.sends().len() == 2
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(
        delivery_rows(&fixture, turn),
        vec![
            (1, "delivered".into()),
            (2, "delivered".into()),
            (3, "delivered".into())
        ]
    );
}

#[tokio::test]
async fn acceptance_streaming_single_draft_withdraws_after_finalize() {
    let (fixture, key) = delivery_fixture(1, true).await;
    fixture.adapters[&key].enable_edit("om_preview");
    let turn = start_delivery_async(&fixture, &key).await;
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(delivery_rows(&fixture, turn), vec![(1, "delivered".into())]);
    assert!(
        fixture.adapters[&key]
            .edits()
            .iter()
            .any(|(_, text)| text.contains("the answer"))
    );
}

#[tokio::test]
async fn acceptance_streaming_multiple_drafts_wait_for_remaining_parts() {
    let (fixture, key) = delivery_fixture(1, true).await;
    let adapter = &fixture.adapters[&key];
    adapter.enable_edit("om_preview");
    adapter.use_parts(3);
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("first part finalized", || {
            delivery_rows(&fixture, turn).len() == 3
                && delivery_rows(&fixture, turn)[0].1 == "delivered"
        })
        .await;
    fixture
        .wait_until("turn fan-out finishes", || fixture.turn_finished())
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(
        delivery_rows(&fixture, turn),
        vec![
            (1, "delivered".into()),
            (2, "delivered".into()),
            (3, "delivered".into())
        ]
    );
    assert_eq!(
        adapter.sends(),
        vec!["part 1: the answer", "part 2", "part 3"]
    );
    assert_eq!(adapter.edits().len(), 1);
}

#[tokio::test]
async fn acceptance_streaming_finalize_failure_waits_for_outbox_fallback() {
    let (fixture, key) = delivery_fixture(1, true).await;
    let adapter = &fixture.adapters[&key];
    adapter.enable_edit("om_preview");
    adapter.use_parts(3);
    adapter.fail_next_edit();
    adapter.set_send_delay(Duration::from_millis(50));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("finalize failed and queued parts", || {
            fixture.turn_finished() && delivery_rows(&fixture, turn).len() == 3
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(
        delivery_rows(&fixture, turn)
            .iter()
            .filter(|(_, status)| status == "delivered")
            .count(),
        3
    );
}

#[tokio::test]
async fn acceptance_plain_fallback_preserves_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.enable_cards();
    adapter.set_send_delay(Duration::from_millis(300));
    adapter.fail_next_send(SendFailure::Permanent {
        kind: SendErrorKind::BadFormat,
    });
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("plain retry is pending", || {
            delivery_rows(&fixture, turn)
                .first()
                .is_some_and(|(_, status)| status == "pending" || status == "attempting")
                && row_state(&fixture, first_part(&fixture, turn)).2 == "plain"
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(adapter.sends().len(), 2);
    assert_eq!(
        adapter.formats(),
        vec![
            rsia_channel::PartFormat::Card,
            rsia_channel::PartFormat::Plain
        ]
    );
}

#[tokio::test]
async fn acceptance_anchor_retry_preserves_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.set_send_delay(Duration::from_millis(300));
    adapter.fail_next_send(SendFailure::Permanent {
        kind: SendErrorKind::NotFound,
    });
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("anchor retry is pending", || {
            delivery_rows(&fixture, turn)
                .first()
                .is_some_and(|(_, status)| status == "pending" || status == "attempting")
                && row_reply_to(&fixture, first_part(&fixture, turn)).is_none()
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(adapter.sends().len(), 2);
}

#[tokio::test]
async fn acceptance_retry_after_yield_preserves_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.fail_next_send(SendFailure::Retryable {
        kind: SendErrorKind::RateLimited,
        retry_after: Some(Duration::from_secs(120)),
    });
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("retry-after row is parked", || {
            delivery_rows(&fixture, turn)
                .first()
                .is_some_and(|(_, status)| status == "pending")
                && row_state(&fixture, first_part(&fixture, turn)).1.is_some()
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    let now = fixture.base.runtime.clock.now().as_millis();
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE channel_outbox SET next_attempt_at = ?1 WHERE turn_id = ?2",
                rusqlite::params![now, turn.to_string()],
            )
        })
        .expect("make the retry due");
    fixture.drain(&key).await;
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(adapter.sends().len(), 2);
}

#[tokio::test]
async fn acceptance_permanent_failure_withdraws_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.fail_next_send(SendFailure::Permanent {
        kind: SendErrorKind::RateLimited,
    });
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("permanent failure settles", || {
            delivery_rows(&fixture, turn)
                .first()
                .is_some_and(|(_, status)| status == "failed")
        })
        .await;
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(delivery_rows(&fixture, turn), vec![(1, "failed".into())]);
}

#[tokio::test]
async fn acceptance_zero_rows_on_render_failure_clear_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    fixture.adapters[&key].fail_render();
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("empty render withdraws receipt", || {
            fixture.adapters[&key].reaction_removes().len() == 1
        })
        .await;
    assert!(delivery_rows(&fixture, turn).is_empty());
}

#[tokio::test]
async fn acceptance_recovery_prefix_and_pending_body_keep_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("body send is in flight", || adapter.sends().len() == 1)
        .await;
    let mut prefix = base_row(
        &key,
        "alice",
        Some(turn),
        0,
        "recovery prefix",
        fixture.base.runtime.clock.now(),
    );
    let prefix_id = prefix.part_id;
    prefix.status = OutboundStatus::Pending;
    adapter.hold_send_text("recovery prefix");
    insert_outbox(&fixture, &[prefix]);
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE channel_outbox SET status = 'delivered' WHERE turn_id = ?1 AND part_no = 1",
                [turn.to_string()],
            )
        })
        .expect("mark body delivered");
    fixture.service.outbox().recover().expect("recover outbox");
    fixture
        .wait_until("recovery prefix is pending", || {
            (row_state(&fixture, prefix_id).0 == "pending"
                || row_state(&fixture, prefix_id).0 == "attempting")
                && adapter.sends().contains(&"recovery prefix".to_string())
        })
        .await;
    assert!(adapter.reaction_removes().is_empty());
    adapter.release_send_text();
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(adapter.reaction_removes().len(), 1);
}

#[tokio::test]
async fn acceptance_sweep_does_not_remove_waiting_production_receipt() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("reply is in flight", || adapter.sends().len() == 1)
        .await;
    let old = fixture.base.runtime.clock.now().as_millis() - 11 * 60 * 1000;
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE channel_reactions SET created_at = ?1 WHERE turn_id = ?2",
                rusqlite::params![old, turn.to_string()],
            )
        })
        .expect("age reaction");
    fixture.reactions.sweep().await;
    assert!(adapter.reaction_removes().is_empty());
    delivery_done(&fixture, &key, turn).await;
    assert_eq!(adapter.reaction_removes().len(), 1);
}

#[tokio::test]
async fn acceptance_typing_stops_only_after_delivery() {
    let fixture = ChannelFixture::new(vec![telegram_bot("tg")], vec![delivery_turn("the answer")]);
    let tg = key_of(&fixture, "tg");
    bind(&fixture, &tg, "alice");
    let adapter = &fixture.adapters[&tg];
    adapter.without_ack_reaction();
    adapter.set_send_delay(Duration::from_millis(300));
    let turn = start_delivery_async(&fixture, &tg).await;
    fixture
        .wait_until("typing and reply are active", || {
            adapter.activity() == ["start"] && adapter.sends().len() == 1
        })
        .await;
    assert_eq!(adapter.activity(), ["start"]);
    fixture
        .wait_until("typing stops after delivery", || {
            adapter.activity() == ["start", "stop"]
                && !fixture
                    .base
                    .index
                    .channel_outbox_turn_has_unfinished(turn)
                    .unwrap()
        })
        .await;
    assert!(adapter.reaction_adds().is_empty());
    assert_eq!(
        adapter
            .activity()
            .iter()
            .filter(|event| **event == "stop")
            .count(),
        1
    );
}

#[tokio::test]
async fn acceptance_blocked_withdrawal_does_not_delay_next_turn() {
    let (fixture, key) = delivery_fixture(1, false).await;
    let adapter = &fixture.adapters[&key];
    adapter.set_send_delay(Duration::from_millis(200));
    adapter.hold_remove();
    let first = start_delivery_async(&fixture, &key).await;
    fixture
        .wait_until("first delivery starts removal", || {
            delivery_rows(&fixture, first)
                .first()
                .is_some_and(|(_, status)| status == "delivered")
                && adapter.events().contains(&"remove_started")
        })
        .await;
    assert_eq!(adapter.reaction_removes().len(), 1);
    accepted(
        fixture
            .ingest(
                &key,
                event(
                    &fixture,
                    &key,
                    "alice",
                    Some("second"),
                    true,
                    "evt-delivery-second",
                ),
            )
            .await,
    );
    fixture
        .wait_until("second turn starts while removal is held", || {
            turn_start_count(&fixture) >= 2
        })
        .await;
    adapter.release_remove();
    fixture
        .wait_until("first receipt removal completes", || {
            adapter.reaction_removes().len() == 1
        })
        .await;
    fixture.service.shutdown().await;
}

#[tokio::test]
async fn acceptance_reactions() {
    // AC-28: one direct message places the configured emoji within a second;
    // the same reaction id is withdrawn after the reply is delivered.
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![ScriptedTurn::Text {
            chunks: vec!["one".to_string(), "two".to_string()],
            delay: Some(Duration::from_millis(300)),
        }],
    );
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    fixture.adapters[&pa].script_reaction_id("re_1");
    let (_, turn) = accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("hello"), true, "evt-ack"),
            )
            .await,
    );
    wait_within(&fixture, Duration::from_secs(1), "the ack reaction", || {
        !fixture.adapters[&pa].reaction_adds().is_empty()
    })
    .await;
    let adds = fixture.adapters[&pa].reaction_adds();
    assert_eq!(adds.len(), 1);
    assert_eq!(adds[0].platform_message_id, "om_evt-ack");
    assert_eq!(adds[0].value, "OneSecond");
    assert_eq!(adds[0].reaction_id.as_deref(), Some("re_1"));
    fixture
        .wait_until("the turn ends", || fixture.turn_finished())
        .await;
    fixture
        .wait_until("the receipt is withdrawn", || {
            fixture
                .base
                .index
                .channel_reactions_for_turn(turn)
                .expect("the reaction rows")
                .iter()
                .any(|row| row.removed_at.is_some())
        })
        .await;
    let rows = fixture
        .base
        .index
        .channel_reactions_for_turn(turn)
        .expect("the reaction rows");
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].reaction_id.as_deref(), Some("re_1"));
    assert!(rows[0].removed_at.is_some(), "removed_at is set");
    let removes = fixture.adapters[&pa].reaction_removes();
    assert_eq!(removes.len(), 1);
    assert_eq!(removes[0].value, "re_1", "the same reaction id is removed");

    // AC-29: the sweep retries a stale receipt after the ten-minute window; a
    // refused removal leaves the row, and an "already gone" success clears it.
    let stale = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let stale_key = key_of(&stale, "pa");
    let now = stale.base.runtime.clock.now();
    let stale_at = Timestamp::from_millis(now.as_millis() - 11 * 60 * 1000);
    stale
        .base
        .index
        .channel_reaction_insert(&ChannelReactionRow {
            channel_id: stale_key.channel_id.clone(),
            bot_id: stale_key.bot_id.clone(),
            platform_message_id: "om_stale".to_string(),
            reaction_id: Some("re_stale".to_string()),
            emoji: "OneSecond".to_string(),
            turn_id: None,
            created_at: stale_at,
            removed_at: None,
        })
        .expect("insert the stale receipt");
    stale.adapters[&stale_key].fail_next_remove();
    stale.reactions.sweep().await;
    let removes = stale.adapters[&stale_key].reaction_removes();
    assert_eq!(removes.len(), 1, "the sweep retried the withdrawal");
    assert_eq!(removes[0].platform_message_id, "om_stale");
    assert_eq!(removes[0].value, "re_stale");
    assert!(
        reaction_removed_at(&stale, "om_stale").is_none(),
        "a refused removal leaves the row for the next sweep"
    );
    assert!(
        log_text(&stale).contains("channel.reaction_remove_failed"),
        "the refusal is logged"
    );
    // The adapter maps a platform "already gone" answer to `Ok`, so the second
    // sweep counts it as a successful cleanup.
    stale.adapters[&stale_key].succeed_next_remove();
    stale.reactions.sweep().await;
    assert_eq!(
        stale.adapters[&stale_key].reaction_removes().len(),
        2,
        "the second sweep retried"
    );
    assert!(
        reaction_removed_at(&stale, "om_stale").is_some(),
        "the receipt is marked removed"
    );
}

/// Whether one outbox row still exists.
fn row_exists(fixture: &ChannelFixture, part_id: PartId) -> Option<String> {
    fixture.base.index.with_connection(|conn| {
        conn.query_row(
            "SELECT body FROM channel_outbox WHERE part_id = ?1",
            [part_id.to_string()],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .expect("read the outbox row")
    })
}

/// A blocked platform withdrawal never stalls the peer's queue: the queued
/// turn starts while the adapter is still awaiting the reaction removal.
#[tokio::test]
async fn acceptance_turn_end_fanout_does_not_wait_for_reaction_removal() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![
            ScriptedTurn::Text {
                chunks: vec!["one".to_string()],
                delay: Some(Duration::from_millis(300)),
            },
            text_turn("two"),
        ],
    );
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    fixture.adapters[&pa].script_reaction_id("re_1");
    fixture.adapters[&pa].hold_remove();

    accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("first"), true, "evt-first"),
            )
            .await,
    );
    fixture
        .wait_until("the receipt is placed", || {
            !fixture.adapters[&pa].reaction_adds().is_empty()
        })
        .await;
    // Queue a second turn behind the running one.
    accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("second"), true, "evt-second"),
            )
            .await,
    );

    fixture
        .wait_until("the turn ends", || fixture.turn_finished())
        .await;
    fixture
        .wait_until("the removal is blocked", || {
            !fixture.adapters[&pa].reaction_removes().is_empty()
        })
        .await;
    fixture
        .wait_until("the queued turn starts", || turn_start_count(&fixture) == 2)
        .await;

    fixture.adapters[&pa].release_remove();
}

/// When one stored receipt was removed.
fn reaction_removed_at(fixture: &ChannelFixture, platform_message_id: &str) -> Option<i64> {
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT removed_at FROM channel_reactions WHERE platform_message_id = ?1",
                [platform_message_id],
                |row| row.get::<_, Option<i64>>(0),
            )
        })
        .expect("the reaction row")
}

/// AC-2, AC-15, AC-17, AC-27: two paired bots run isolated conversations and
/// neither the raw text nor the injected secret reaches the outbox or the log.
#[tokio::test]
async fn acceptance_two_bots_paired_conversation() {
    let fixture = ChannelFixture::new(
        vec![bot("pa"), bot("work")],
        vec![
            text_turn(&format!("the key is {REPLY_TOKEN} in this reply")),
            text_turn("two"),
            text_turn("three"),
        ],
    );
    let pa = key_of(&fixture, "pa");
    let work = key_of(&fixture, "work");
    bind(&fixture, &pa, "alice");
    bind(&fixture, &work, "bob");

    let pa_text = format!("alice says hello with {INJECTED_TOKEN}");
    let work_text = "bob says hello too".to_string();

    let admitted = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "alice", Some(&pa_text), true, "evt-pa"),
        )
        .await
        .expect("the pa bot admits its peer");
    assert!(
        matches!(admitted, IngestOutcome::Accepted { .. }),
        "{admitted:?}"
    );
    let admitted = fixture
        .ingest(
            &work,
            event(&fixture, &work, "bob", Some(&work_text), true, "evt-work"),
        )
        .await
        .expect("the work bot admits its peer");
    assert!(
        matches!(admitted, IngestOutcome::Accepted { .. }),
        "{admitted:?}"
    );

    fixture
        .wait_until("both turns start", || turn_start_count(&fixture) == 2)
        .await;
    fixture
        .wait_until("both replies are queued", || fixture.outbox_rows() == 2)
        .await;
    fixture.drain(&pa).await;
    fixture.drain(&work).await;

    // AC-2: each message ran on its own bot's agent and workspace, and the two
    // Sessions are distinct.
    let pa_session = session_for(&fixture, &pa, "alice").expect("the pa conversation");
    let work_session = session_for(&fixture, &work, "bob").expect("the work conversation");
    assert_ne!(
        pa_session, work_session,
        "the two bots own distinct sessions"
    );
    assert_eq!(
        session_target(&fixture, &pa_session),
        bot_target(&fixture, "pa")
    );
    assert_eq!(
        session_target(&fixture, &work_session),
        bot_target(&fixture, "work")
    );
    // The service's own status is not the only witness: each Session must land
    // on the target the bot's configuration names.
    let pa_target = settings_of(&fixture, "pa").target;
    let work_target = settings_of(&fixture, "work").target;
    assert_eq!(
        session_target(&fixture, &pa_session),
        (
            pa_target.agent_id.to_string(),
            pa_target.workspace_id.to_string()
        ),
        "pa's Session uses the configured target"
    );
    assert_eq!(
        session_target(&fixture, &work_session),
        (
            work_target.agent_id.to_string(),
            work_target.workspace_id.to_string()
        ),
        "work's Session uses the configured target"
    );
    assert_ne!(
        bot_target(&fixture, "pa"),
        bot_target(&fixture, "work"),
        "the fixture gives each bot a distinct target"
    );

    // AC-15: a second message from the same peer joins the same Session.
    let again = fixture
        .ingest(
            &pa,
            event(
                &fixture,
                &pa,
                "alice",
                Some("alice again"),
                true,
                "evt-pa-2",
            ),
        )
        .await
        .expect("the second pa message is admitted");
    assert!(matches!(again, IngestOutcome::Accepted { .. }), "{again:?}");
    fixture
        .wait_until("the second turn starts", || turn_start_count(&fixture) == 3)
        .await;
    fixture
        .wait_until("the third reply is queued", || fixture.outbox_rows() == 3)
        .await;
    fixture.drain(&pa).await;
    assert_eq!(
        session_for(&fixture, &pa, "alice").as_deref(),
        Some(pa_session.as_str()),
        "the second message reuses the peer's Session"
    );

    // AC-17: the outbox body carries no injected secret and no raw user text,
    // and every part reached the adapter.
    let rows = outbox_rows(&fixture);
    assert_eq!(rows.len(), 3, "one reply per turn");
    for (bot_id, body, status) in &rows {
        assert_eq!(status, "delivered", "{bot_id} delivered its part");
        assert!(
            !body.contains(INJECTED_TOKEN),
            "the body is redacted: {body}"
        );
        assert!(
            !body.contains(REPLY_TOKEN),
            "the assistant reply is redacted: {body}"
        );
        assert!(
            !body.contains("alice says hello"),
            "no raw user text: {body}"
        );
        assert!(!body.contains("alice again"), "no raw user text: {body}");
        assert!(!body.contains("bob says hello"), "no raw user text: {body}");
    }
    let pa_sends = fixture.adapters[&pa].sends();
    let work_sends = fixture.adapters[&work].sends();
    assert!(
        pa_sends.len() >= 2,
        "pa sent one part per turn: {pa_sends:?}"
    );
    assert!(!work_sends.is_empty(), "work sent its reply");
    assert!(
        pa_sends
            .iter()
            .chain(&work_sends)
            .all(|part| !part.contains(INJECTED_TOKEN) && !part.contains(REPLY_TOKEN)),
        "no send request carries either secret"
    );

    // AC-27: the log keeps the message bodies out of it.
    let log = log_text(&fixture);
    assert!(
        !log.contains(&pa_text),
        "the user body never reaches the log"
    );
    assert!(
        !log.contains(&work_text),
        "the user body never reaches the log"
    );
    assert!(
        !log.contains("alice again"),
        "the user body never reaches the log"
    );
    assert!(
        !log.contains(INJECTED_TOKEN),
        "the injected token stays out"
    );
    assert!(!log.contains(REPLY_TOKEN), "the assistant token stays out");
    assert!(
        log.contains("rsia.redact.v2"),
        "the redaction ruleset is recorded for the send"
    );
    assert!(
        !log.contains("(completed, no output)"),
        "the assistant body never reaches the log"
    );
}

/// AC-1, AC-13, AC-14, AC-30: unpaired, duplicate, group, media, and a storage
/// failure each take the specified admission path.
#[tokio::test]
async fn acceptance_unpaired_duplicate_group_media() {
    let fixture = ChannelFixture::new(vec![bot("pa")], vec![text_turn("one")]);
    let pa = key_of(&fixture, "pa");

    // AC-1: an unpaired peer gets exactly one pairing reply and no turn.
    let outcome = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "alice", Some("hello"), true, "evt-unpaired"),
        )
        .await
        .expect("the unpaired event is admitted");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));
    let bodies = outbox_bodies_for_peer(&fixture, "alice");
    assert_eq!(bodies.len(), 1, "one pairing reply");
    assert!(
        bodies[0].contains("Pairing code"),
        "the reply carries a code: {}",
        bodies[0]
    );
    assert_eq!(
        turn_start_count(&fixture),
        0,
        "an unpaired peer starts no turn"
    );

    // AC-14: a redelivered event id is absorbed before it can start a turn.
    bind(&fixture, &pa, "bob");
    let first = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "bob", Some("first"), true, "evt-dup"),
        )
        .await
        .expect("the bound event is admitted");
    assert!(matches!(first, IngestOutcome::Accepted { .. }), "{first:?}");
    fixture
        .wait_until("the bound turn starts", || turn_start_count(&fixture) == 1)
        .await;
    let duplicate = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "bob", Some("first"), true, "evt-dup"),
        )
        .await
        .expect("a duplicate is not an error");
    assert_eq!(duplicate, IngestOutcome::Duplicate);
    assert_eq!(inbound_count(&fixture, "evt-dup"), 1, "one audit row");
    assert_eq!(
        turn_start_count(&fixture),
        1,
        "a redelivery starts no second turn"
    );

    // AC-1/AC-13: an unaddressed group message is silent, even from an
    // unpaired peer, and writes no pending join.
    let group = fixture
        .ingest(
            &pa,
            event(
                &fixture,
                &pa,
                "alice",
                Some("group hello"),
                false,
                "evt-group",
            ),
        )
        .await
        .expect("a group message is admitted and refused");
    assert_eq!(group, IngestOutcome::Rejected(RejectReason::NotAddressed));
    assert_eq!(
        outbox_bodies_for_peer(&fixture, "alice").len(),
        1,
        "a group message produces no reply"
    );
    assert!(
        log_text(&fixture).contains("channel.inbound.not_addressed"),
        "the rejection is logged"
    );

    // Media has no text: one fixed reply, no turn.
    let media = fixture
        .ingest(&pa, event(&fixture, &pa, "carol", None, true, "evt-media"))
        .await
        .expect("a media message is admitted and refused");
    assert_eq!(
        media,
        IngestOutcome::Rejected(RejectReason::UnsupportedMedia)
    );
    let replies = outbox_bodies_for_peer(&fixture, "carol");
    assert_eq!(replies.len(), 1, "one media reply");
    assert_eq!(replies[0], "This kind of message is not supported yet");

    // AC-30: a storage failure at the dedup write refuses the event, so the
    // adapter would not acknowledge it, and no turn starts. The second half of
    // AC-30 (a platform redelivery yields exactly one Turn) cannot run here
    // because the table is gone; AC-14's duplicate test above is that
    // redelivery equivalent.
    let turns_before = turn_start_count(&fixture);
    fixture.base.index.with_connection(|conn| {
        conn.execute_batch("DROP TABLE channel_inbound")
            .expect("drop the ingress table")
    });
    let failed = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "bob", Some("after"), true, "evt-fail"),
        )
        .await;
    assert!(
        matches!(failed, Err(ChannelError::Transport(_))),
        "the write failure is a transport error: {failed:?}"
    );
    assert_eq!(
        turn_start_count(&fixture),
        turns_before,
        "no turn starts without the audit row"
    );
}

/// AC-3, AC-21, AC-22: a code is bound to its bot, single-use, expiring, and
/// the approval path locks after five failures while one bot keeps three codes.
#[tokio::test]
async fn acceptance_pairing_security() {
    let fixture = ChannelFixture::new(vec![bot("pa"), bot("work")], vec![text_turn("one")]);
    let pa = key_of(&fixture, "pa");
    let work = key_of(&fixture, "work");
    let channel = ChannelId::new("feishu");

    // Issue a real code for alice on pa.
    let outcome = fixture
        .ingest(
            &pa,
            event(&fixture, &pa, "alice", Some("pair me"), true, "evt-code"),
        )
        .await
        .expect("an unpaired peer is admitted");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));
    let bodies = outbox_bodies_for_peer(&fixture, "alice");
    let code = pairing_code(&bodies[0]);

    // AC-3: the same code submitted to the other bot is refused and binds
    // nothing, and the issuing bot still holds it.
    let error = fixture
        .service
        .approve_pairing(&approve_of(&code, Some(&work.bot_id)))
        .expect_err("a code never crosses bots");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        binding_count(&fixture, &work, "alice"),
        0,
        "no cross-bot binding"
    );
    assert_eq!(
        fixture
            .service
            .pending_pairings(Some(&channel), Some(&pa.bot_id))
            .expect("list the pa pairings")
            .len(),
        1,
        "the wrong bot left the code pending"
    );

    // The issuing bot accepts it, and the code is then single-use (AC-21).
    let created = fixture
        .service
        .approve_pairing(&approve_of(&code, Some(&pa.bot_id)))
        .expect("the issuing bot approves its code");
    assert_eq!(created.target_id, PeerId::new("alice"));
    assert_eq!(binding_count(&fixture, &pa, "alice"), 1);
    let error = fixture
        .service
        .approve_pairing(&approve_of(&code, Some(&pa.bot_id)))
        .expect_err("a used code is refused");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        binding_count(&fixture, &pa, "alice"),
        1,
        "a used code adds no binding"
    );

    // AC-21: an expired code is refused.
    let now = fixture.base.runtime.clock.now().as_millis();
    insert_pairing(
        &fixture,
        &pa,
        "bob",
        "23456789",
        now - 700_000,
        now - 100_000,
    );
    let error = fixture
        .service
        .approve_pairing(&approve_of("2345-6789", Some(&pa.bot_id)))
        .expect_err("an expired code is refused");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(
        binding_count(&fixture, &pa, "bob"),
        0,
        "an expired code binds nothing"
    );

    // AC-21: a wrong code is refused.
    let error = fixture
        .service
        .approve_pairing(&approve_of("AAAAAAAB", Some(&pa.bot_id)))
        .expect_err("a wrong code is refused");
    assert_eq!(error.code, ErrorCode::Validation_);
    assert_eq!(binding_count(&fixture, &pa, "carol"), 0);

    // AC-21: five consecutive failures lock approval, and a valid code is
    // refused while the lock holds.
    let locked = ChannelFixture::new(vec![bot("pa")], vec![text_turn("one")]);
    let locked_pa = key_of(&locked, "pa");
    locked
        .ingest(
            &locked_pa,
            event(
                &locked,
                &locked_pa,
                "alice",
                Some("pair me"),
                true,
                "evt-lock",
            ),
        )
        .await
        .expect("an unpaired peer is admitted");
    let valid = pairing_code(&outbox_bodies_for_peer(&locked, "alice")[0]);
    let wrong = ["AAAAAAAB", "AAAAAAAC", "AAAAAAAD", "AAAAAAAE", "AAAAAAAF"];
    for code in &wrong[..4] {
        let error = locked
            .service
            .approve_pairing(&approve_of(code, Some(&locked_pa.bot_id)))
            .expect_err("a wrong code is refused");
        assert_eq!(error.code, ErrorCode::Validation_, "{code}");
    }
    let error = locked
        .service
        .approve_pairing(&approve_of(wrong[4], Some(&locked_pa.bot_id)))
        .expect_err("the fifth failure arms the lock");
    assert_eq!(error.code, ErrorCode::Validation_);
    let error = locked
        .service
        .approve_pairing(&approve_of(wrong[4], Some(&locked_pa.bot_id)))
        .expect_err("the next attempt is refused by the armed lock");
    assert_eq!(error.code, ErrorCode::TooManyRequests);
    let error = locked
        .service
        .approve_pairing(&approve_of(&valid, Some(&locked_pa.bot_id)))
        .expect_err("a valid code is refused while locked");
    assert_eq!(error.code, ErrorCode::TooManyRequests);
    assert_eq!(
        binding_count(&locked, &locked_pa, "alice"),
        0,
        "the lock refuses to bind"
    );

    // AC-22: a fourth pending code evicts the oldest, keeping three.
    let capped = ChannelFixture::new(vec![bot("pa")], vec![text_turn("one")]);
    let capped_pa = key_of(&capped, "pa");
    let now = capped.base.runtime.clock.now().as_millis();
    for (peer, code, offset) in [
        ("p1", "23456789", 3_000),
        ("p2", "2345678A", 2_000),
        ("p3", "2345678B", 1_000),
    ] {
        insert_pairing(&capped, &capped_pa, peer, code, now - offset, now + 600_000);
    }
    capped
        .ingest(
            &capped_pa,
            event(&capped, &capped_pa, "p4", Some("pair me"), true, "evt-cap"),
        )
        .await
        .expect("the fourth peer is admitted");
    let pending = capped
        .service
        .pending_pairings(Some(&channel), Some(&capped_pa.bot_id))
        .expect("list the pending codes");
    assert_eq!(pending.len(), 3, "one bot keeps three pending codes");
    assert!(
        !pending
            .iter()
            .any(|row| row.requester_id == PeerId::new("p1")),
        "the oldest pending code is evicted"
    );
    assert!(
        pending
            .iter()
            .any(|row| row.requester_id == PeerId::new("p4")),
        "the newest code is kept"
    );
}

/// AC-4, AC-5, AC-6, AC-7, AC-8, AC-9, AC-12, AC-25: a rejected document keeps
/// the old snapshot, an app change clears one bot's data, a removed bot keeps
/// its rows, the identifier and master-switch rules hold, a target-only change
/// keeps bindings, and one bot's start failure does not touch the other.
#[tokio::test]
async fn acceptance_lifecycle_config() {
    // AC-4: an unknown target agent is refused with the field path and the
    // previous snapshot keeps serving.
    let fixture = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    fixture.service.start().await;
    fixture
        .wait_until("both bots listen", || {
            fixture
                .service
                .status()
                .iter()
                .filter(|row| row.phase == ChannelPhase::Listening)
                .count()
                == 2
        })
        .await;
    let before = fixture.service.status();
    let before_target = bot_target(&fixture, "work");
    let mut bots = fixture.bots();
    bots.iter_mut()
        .find(|settings| settings.key.bot_id == BotId::new("work"))
        .expect("the work settings")
        .target
        .agent_id = AgentId::parse("agent-missing").unwrap();
    let error = fixture
        .apply(&fixture.render(true, &bots))
        .expect_err("an unknown agent is refused");
    assert_eq!(
        invalid_field(&error),
        (
            ErrorCode::ConfigInvalid,
            "channels.feishu.work.agent_id".to_string()
        )
    );
    assert_eq!(
        fixture.service.status(),
        before,
        "the refused document leaves every slot and status row unchanged"
    );
    assert_eq!(
        bot_target(&fixture, "work"),
        before_target,
        "the previous target still serves"
    );
    fixture.service.shutdown().await;

    // AC-5: two bots on one (domain, app_id) are refused at the second bot's
    // app_id, in table-name order.
    let duplicate = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let before = duplicate.service.status();
    let BotCredential::Feishu { app_id: pa_app, .. } = settings_of(&duplicate, "pa").credential
    else {
        unreachable!("the fixture configures a Feishu bot");
    };
    let mut bots = duplicate.bots();
    let BotCredential::Feishu { app_id, .. } = &mut bots
        .iter_mut()
        .find(|settings| settings.key.bot_id == BotId::new("work"))
        .expect("the work settings")
        .credential
    else {
        unreachable!("the fixture configures a Feishu bot");
    };
    *app_id = pa_app;
    let error = duplicate
        .apply(&duplicate.render(true, &bots))
        .expect_err("a duplicate app id is refused");
    assert_eq!(
        invalid_field(&error),
        (
            ErrorCode::ConfigInvalid,
            "channels.feishu.work.app_id".to_string()
        )
    );
    assert!(
        duplicate.service.status() == before,
        "a refused document leaves the previous snapshot in place"
    );

    // AC-6: an app change clears that bot's bindings and pending pairings and
    // leaves the other bot untouched.
    let changed = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let pa = key_of(&changed, "pa");
    let work = key_of(&changed, "work");
    changed.service.start().await;
    changed
        .wait_until("both bots listen", || {
            changed.service.status().iter().all(|row| {
                row.phase == ChannelPhase::Listening || row.phase == ChannelPhase::Starting
            })
        })
        .await;
    bind(&changed, &pa, "alice");
    let now = changed.base.runtime.clock.now().as_millis();
    insert_pairing(&changed, &pa, "alice", "2345678A", now, now + 600_000);
    let work_binding = bind(&changed, &work, "bobby");
    let mut bots = changed.bots();
    let BotCredential::Feishu { app_id, .. } = &mut bots
        .iter_mut()
        .find(|settings| settings.key.bot_id == BotId::new("pa"))
        .expect("the pa settings")
        .credential
    else {
        unreachable!("the fixture configures a Feishu bot");
    };
    *app_id = "cli_pa_v2".to_string();
    changed
        .apply(&changed.render(true, &bots))
        .expect("the app change applies");
    changed.reload().await;
    assert_eq!(
        binding_count(&changed, &pa, "alice"),
        0,
        "pa's bindings were cleared"
    );
    assert!(
        pairings(&changed, &pa).is_empty(),
        "pa's pending pairings were cleared"
    );
    assert_eq!(
        changed
            .state("pa")
            .expect("pa's state row")
            .app_identity
            .as_deref(),
        Some("feishu:cli_pa_v2"),
        "the new application identity is recorded"
    );
    assert_eq!(
        binding_row(&changed, &work, "bobby")
            .expect("work's binding survives")
            .binding_id,
        work_binding
    );
    assert!(
        log_text(&changed).contains("channel.app_identity_changed"),
        "the identity change is logged"
    );
    changed.service.shutdown().await;

    // AC-7: a bot removed from the document stops but keeps its rows, and the
    // trusted surface can still unbind it.
    let removed = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let work = key_of(&removed, "work");
    removed.service.start().await;
    removed
        .wait_until("both bots listen", || {
            removed.service.status().iter().all(|row| {
                row.phase == ChannelPhase::Listening || row.phase == ChannelPhase::Starting
            })
        })
        .await;
    let kept_binding = bind(&removed, &work, "bobby");
    let kept_session = insert_conversation(&removed, &work, "bobby", kept_binding);
    let kept_pa = settings_of(&removed, "pa");
    removed
        .apply(&removed.render(true, &[kept_pa]))
        .expect("removing a bot applies");
    removed.reload().await;
    removed
        .wait_until("the removed bot stops", || {
            status_of(&removed, "work").is_some_and(|row| row.phase == ChannelPhase::Stopped)
        })
        .await;
    let row = status_of(&removed, "work").expect("a status row for the removed bot");
    assert!(!row.enabled, "a removed bot reports enabled = false");
    assert_eq!(row.phase, ChannelPhase::Stopped);
    assert_eq!(
        removed.adapters[&work].stops(),
        1,
        "the removed bot's adapter stopped"
    );
    assert_eq!(
        binding_row(&removed, &work, "bobby")
            .expect("the binding stays readable")
            .binding_id,
        kept_binding
    );
    assert_eq!(
        session_for(&removed, &work, "bobby"),
        Some(kept_session.to_string()),
        "the conversation stays readable"
    );
    removed
        .service
        .unbind(kept_binding)
        .expect("unbind works after removal");
    assert_eq!(
        binding_row(&removed, &work, "bobby")
            .expect("the binding row remains for audit")
            .status,
        BindingStatus::Deleted
    );
    removed.service.shutdown().await;

    // AC-8: a bot id with a space and an uppercase bot id are both refused,
    // with the field naming the bot table.
    let names = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let document = names.document();
    let spaced = document.replace("[channels.feishu.work]", "[channels.feishu.\"Work Bot\"]");
    let error = names
        .apply(&spaced)
        .expect_err("a bot id with a space is refused");
    assert_eq!(
        invalid_field(&error),
        (
            ErrorCode::ConfigInvalid,
            "channels.feishu.Work Bot".to_string()
        )
    );
    let uppercase = document.replace("[channels.feishu.work]", "[channels.feishu.WORK]");
    let error = names
        .apply(&uppercase)
        .expect_err("an uppercase bot id is refused");
    assert_eq!(
        invalid_field(&error),
        (ErrorCode::ConfigInvalid, "channels.feishu.WORK".to_string())
    );

    // AC-9: the master switch stops both bots, and one bot's own switch cannot
    // bypass it.
    let master = ChannelFixture::new(vec![bot("pa"), bot("work")], Vec::new());
    let pa = key_of(&master, "pa");
    let work = key_of(&master, "work");
    master.service.start().await;
    master
        .wait_until("both bots listen", || {
            master
                .service
                .status()
                .iter()
                .filter(|row| row.phase == ChannelPhase::Listening)
                .count()
                == 2
        })
        .await;
    master
        .apply(&master.render(false, &master.bots()))
        .expect("the master switch applies");
    master.reload().await;
    master
        .wait_until("the master switch stops both bots", || {
            master
                .service
                .status()
                .iter()
                .all(|row| row.phase == ChannelPhase::Stopped)
        })
        .await;
    let mut only_pa = master.bots();
    for settings in &mut only_pa {
        settings.enabled = settings.key.bot_id == BotId::new("pa");
    }
    master
        .apply(&master.render(false, &only_pa))
        .expect("re-enabling one bot applies");
    master.reload().await;
    assert_eq!(
        master
            .service
            .status()
            .iter()
            .map(|row| row.phase)
            .collect::<Vec<_>>(),
        vec![ChannelPhase::Stopped, ChannelPhase::Stopped],
        "the per-bot switch cannot bypass the master switch"
    );
    assert_eq!(
        master.adapters[&pa].starts(),
        1,
        "the bypass attempt started no adapter"
    );
    assert_eq!(master.adapters[&work].starts(), 1);
    master.service.shutdown().await;

    // AC-12: a target-only change keeps the binding, refreshes the slot, and
    // the next created Session uses the new workspace.
    let target = ChannelFixture::new(vec![bot("pa"), bot("work")], vec![text_turn("ok")]);
    let pa = key_of(&target, "pa");
    target.service.start().await;
    target
        .wait_until("pa listens", || {
            status_of(&target, "pa").is_some_and(|row| row.phase == ChannelPhase::Listening)
        })
        .await;
    let kept = bind(&target, &pa, "alice");
    let mut bots = target.bots();
    bots.iter_mut()
        .find(|settings| settings.key.bot_id == BotId::new("pa"))
        .expect("the pa settings")
        .target
        .workspace_id = target.other_workspace.clone();
    target
        .apply(&target.render(true, &bots))
        .expect("the target change applies");
    target.reload().await;
    assert_eq!(
        binding_row(&target, &pa, "alice")
            .expect("the binding survives a target change")
            .binding_id,
        kept
    );
    let status = status_of(&target, "pa").expect("pa's status row");
    assert_eq!(
        status.workspace_id,
        Some(target.other_workspace.clone()),
        "the slot points at the new workspace"
    );
    assert!(
        !log_text(&target).contains("channel.app_identity_changed"),
        "a target-only change clears no identity"
    );
    bind(&target, &pa, "carol");
    let (session, _) = accepted(
        target
            .ingest(
                &pa,
                event(
                    &target,
                    &pa,
                    "carol",
                    Some("new workspace"),
                    true,
                    "evt-target",
                ),
            )
            .await,
    );
    assert_eq!(
        session_target(&target, &session.to_string()).1,
        target.other_workspace.clone().to_string(),
        "the next Session lands in the new workspace"
    );
    target.service.shutdown().await;

    // AC-25: one bot's adapter factory fails with a configuration error; the
    // other bot stays listening, healthy, and able to receive and send.
    let isolated = ChannelFixture::new(vec![bot("pa"), bot("work")], vec![text_turn("ok")]);
    let pa = key_of(&isolated, "pa");
    isolated
        .factory
        .fail_create_with("work", ChannelError::Config("injected".to_string()));
    bind(&isolated, &pa, "alice");
    isolated.service.start().await;
    isolated
        .wait_until("work degrades", || {
            status_of(&isolated, "work").is_some_and(|row| {
                row.phase == ChannelPhase::Degraded
                    && row.degraded_reason.as_deref() == Some("config")
            })
        })
        .await;
    isolated
        .wait_until("pa listens", || {
            status_of(&isolated, "pa").is_some_and(|row| row.phase == ChannelPhase::Listening)
        })
        .await;
    let work_row = status_of(&isolated, "work").expect("work's status row");
    assert_eq!(work_row.phase, ChannelPhase::Degraded);
    assert_eq!(
        work_row.degraded_reason.as_deref(),
        Some("config"),
        "the failure names its reason"
    );
    let pa_row = status_of(&isolated, "pa").expect("pa's status row");
    assert_eq!(pa_row.phase, ChannelPhase::Listening, "pa still listens");
    assert_eq!(
        pa_row.degraded_reason, None,
        "pa is unaffected by work's failure"
    );
    assert!(
        log_text(&isolated).contains("channel.bot.degraded")
            && log_text(&isolated).contains("reason=config"),
        "the factory failure is logged with its label"
    );
    accepted(
        isolated
            .ingest(
                &pa,
                event(&isolated, &pa, "alice", Some("hello"), true, "evt-isolated"),
            )
            .await,
    );
    isolated
        .wait_until("pa finishes its turn", || isolated.turn_finished())
        .await;
    isolated
        .wait_until("pa queues its reply", || isolated.outbox_rows() >= 1)
        .await;
    isolated.drain(&pa).await;
    assert!(
        !isolated.adapters[&pa].sends().is_empty(),
        "pa still sends through its own adapter"
    );
    isolated.service.shutdown().await;
}

/// AC-9: a message queued behind a hanging turn gets its receipt within a
/// second, at acceptance, and before any turn starts for it.
#[tokio::test]
async fn a_queued_message_gets_its_receipt_at_acceptance() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![ScriptedTurn::TextThenHang {
            chunks: vec!["thinking".to_string()],
        }],
    );
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    fixture.adapters[&pa].script_reaction_id("re_1");
    fixture.adapters[&pa].script_reaction_id("re_2");
    let peer = ConversationKey {
        channel_id: pa.channel_id.clone(),
        bot_id: pa.bot_id.clone(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("alice"),
        thread_id: None,
    };

    let (_, first) = accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("first"), true, "evt-first"),
            )
            .await,
    );
    fixture
        .wait_until("the first turn runs", || {
            fixture.service.queues().running(&peer) == Some(first)
        })
        .await;

    let (_, second) = accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("second"), true, "evt-second"),
            )
            .await,
    );

    wait_within(
        &fixture,
        Duration::from_secs(1),
        "the queued receipt",
        || {
            fixture.adapters[&pa]
                .reaction_adds()
                .iter()
                .any(|add| add.platform_message_id == "om_evt-second")
        },
    )
    .await;
    assert_ne!(fixture.service.queues().running(&peer), Some(second));
    assert_eq!(fixture.adapters[&pa].reaction_adds().len(), 2);
    fixture.service.shutdown().await;
}

/// A queued turn whose start fails for a non-conflict reason withdraws the
/// receipt acceptance already placed.
#[tokio::test]
async fn a_queued_turn_that_fails_to_start_withdraws_its_receipt() {
    let fixture = ChannelFixture::new(vec![bot("pa")], Vec::new());
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    // The direct enqueue below bypasses `ingest`, so start the service here to
    // make the bot's adapter reachable for the withdrawal.
    fixture.service.start().await;
    let key = ConversationKey {
        channel_id: pa.channel_id.clone(),
        bot_id: pa.bot_id.clone(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("alice"),
        thread_id: None,
    };
    let turn = TurnId::new();
    fixture.adapters[&pa].script_reaction_id("re_start_fail");
    fixture
        .reactions
        .add(&key, "om_never", turn, "OneSecond")
        .await;
    let now = fixture.base.runtime.clock.now();
    let message = SessionMessage::new(
        MessageId::new(),
        MessageRole::User,
        vec![ContentBlock::Text { text: "x".into() }],
        MessageSource {
            producer: channel_producer(&key),
            form: None,
        },
        None,
        false,
        now,
    )
    .expect("a user message");
    fixture
        .service
        .queues()
        .enqueue(QueuedTurn {
            key: key.clone(),
            session_id: SessionId::new(),
            turn_id: turn,
            message,
            external_id: "evt-start-fail".into(),
            platform_message_id: "om_never".into(),
            backlog: Vec::new(),
            sender_id: Some(PeerId::new("alice")),
            enqueued_at: now,
            queued_notice_sent: false,
        })
        .expect("the queue has room");
    wait_within(
        &fixture,
        Duration::from_secs(5),
        "the receipt is withdrawn",
        || {
            fixture.adapters[&pa]
                .reaction_removes()
                .iter()
                .any(|remove| remove.value == "re_start_fail")
        },
    )
    .await;
    fixture.service.shutdown().await;
}

/// `/stop` ends the running turn, so its acceptance receipt is withdrawn.
#[tokio::test]
async fn a_stopped_turn_withdraws_its_receipt() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![ScriptedTurn::TextThenHang {
            chunks: vec!["thinking".to_string()],
        }],
    );
    let pa = key_of(&fixture, "pa");
    bind(&fixture, &pa, "alice");
    fixture.adapters[&pa].script_reaction_id("re_stop");
    let (_, turn) = accepted(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("long"), true, "evt-long"),
            )
            .await,
    );
    wait_within(&fixture, Duration::from_secs(1), "the receipt", || {
        !fixture.adapters[&pa].reaction_adds().is_empty()
    })
    .await;
    let _ = command_session(
        fixture
            .ingest(
                &pa,
                event(&fixture, &pa, "alice", Some("/stop"), true, "evt-stop"),
            )
            .await,
    );
    wait_within(
        &fixture,
        Duration::from_secs(5),
        "the receipt is withdrawn",
        || {
            fixture.adapters[&pa]
                .reaction_removes()
                .iter()
                .any(|remove| remove.value == "re_stop")
        },
    )
    .await;
    let rows = fixture
        .base
        .index
        .channel_reactions_for_turn(turn)
        .expect("the reaction rows");
    assert!(rows.iter().all(|row| row.removed_at.is_some()));
    fixture.service.shutdown().await;
}

#[tokio::test]
async fn two_platforms_coexist_and_only_the_changed_one_restarts() {
    let fixture = ChannelFixture::new(vec![bot("pa"), telegram_bot("tg")], Vec::new());
    let feishu_key = key_of(&fixture, "pa");
    let telegram_key = key_of(&fixture, "tg");
    let mut bots = fixture.bots();
    fixture.service.start().await;
    fixture
        .wait_until("both platforms listen", || {
            fixture
                .service
                .status()
                .iter()
                .filter(|row| row.phase == ChannelPhase::Listening)
                .count()
                == 2
        })
        .await;
    assert_eq!(fixture.factory.instances_of(&feishu_key).len(), 1);
    assert_eq!(fixture.factory.instances_of(&telegram_key).len(), 1);

    let telegram = bots
        .iter_mut()
        .find(|settings| settings.key == telegram_key)
        .expect("the fixture builds the Telegram settings");
    let BotCredential::Telegram {
        bot_token_ref,
        proxy,
        ..
    } = &telegram.credential
    else {
        panic!("the fixture bot carries a Telegram credential");
    };
    telegram.credential = BotCredential::Telegram {
        bot_token_ref: bot_token_ref.clone(),
        api_base: "https://tg.example".into(),
        proxy: proxy.clone(),
    };
    let document = fixture.render(true, &bots);
    fixture.apply(&document).expect("the document applies");
    fixture.reload().await;

    assert_eq!(
        fixture.factory.instances_of(&feishu_key).len(),
        1,
        "the unchanged Feishu bot keeps its adapter"
    );
    assert_eq!(
        fixture.factory.instances_of(&telegram_key).len(),
        2,
        "the changed Telegram bot restarts once"
    );
    fixture.service.shutdown().await;
}

/// AC-5: on a platform without a reaction receipt, acceptance starts the
/// typing indicator and the end of the turn stops it. The receipt is spawned
/// by the ingress, so this pins that path rather than `ReactionService` alone.
#[tokio::test]
async fn a_typing_platform_starts_the_indicator_at_acceptance() {
    let fixture = ChannelFixture::new(
        vec![telegram_bot("tg")],
        vec![ScriptedTurn::Text {
            chunks: vec!["hi".to_string()],
            delay: None,
        }],
    );
    let tg = key_of(&fixture, "tg");
    bind(&fixture, &tg, "alice");
    fixture.adapters[&tg].without_ack_reaction();

    accepted(
        fixture
            .ingest(
                &tg,
                event(&fixture, &tg, "alice", Some("hello"), true, "evt-typing"),
            )
            .await,
    );
    fixture
        .wait_until("the typing indicator starts and stops", || {
            fixture.adapters[&tg].activity() == ["start", "stop"]
        })
        .await;
    assert!(
        fixture.adapters[&tg].reaction_adds().is_empty(),
        "a typing platform places no reaction"
    );
    fixture.service.shutdown().await;
}
