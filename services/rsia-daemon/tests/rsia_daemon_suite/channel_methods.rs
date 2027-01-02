//! The six channel protocol methods (spec 110 §3.5, §4.3, AC-27).
//!
//! Every test drives the real `ChannelService` over the real data root the
//! channel lifecycle tests use, and calls the handler directly after running
//! the catalog's own parameter canonicalization, so a request is validated
//! exactly as the router validates it.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_daemon::channel::methods::{
    ChannelBindingSetMemoryHandler, ChannelBindingSetToolsHandler, ChannelBindingsHandler,
    ChannelCommandCache, ChannelPairApproveHandler, ChannelPairDenyHandler,
    ChannelPairPendingHandler, ChannelStatusHandler, ChannelUnbindHandler,
};
use rsia_daemon::channel::settings::peer_hash;
use rsia_daemon::{ConnectionContext, Handler, NotificationQueue, RequestMeta};
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, ErrorCode, ErrorObject, GroupToolProfile,
    MemoryInjection, MessageRole, Method, PairingId, PeerId, SessionEvent, TargetKind, Timestamp,
};
use rsia_storage::channel::{ChannelBindingRow, ChannelPairingRow};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use support::channel_fixture::{ChannelFixture, telegram_bot};
use support::channel_ingress::IngressHarness;
use support::channel_service::{BotDoc, LifecycleHarness, document};

/// The channel every fixture bot serves.
const CHANNEL: &str = "feishu";

/// A document entry for the first bot.
fn pa_doc(harness: &LifecycleHarness) -> BotDoc {
    BotDoc::new(
        "pa",
        harness.pa_agent.clone(),
        harness.pa_workspace.clone(),
        "app-pa",
    )
}

/// A document entry for the second bot.
fn work_doc(harness: &LifecycleHarness) -> BotDoc {
    BotDoc::new(
        "work",
        harness.work_agent.clone(),
        harness.work_workspace.clone(),
        "app-work",
    )
}

/// Assert a wire timestamp is a Unix-millisecond integer and return it.
///
/// `rsia_protocol::Timestamp` is frozen as integer milliseconds (spec 15), so a
/// string here would be a wire regression rather than a formatting choice.
fn unix_millis(field: &Value) -> i64 {
    field
        .as_i64()
        .unwrap_or_else(|| panic!("a timestamp is a Unix-millisecond integer: {field}"))
}

/// Call one handler with the catalog's parameter validation in front of it.
async fn call<H: Handler + ?Sized>(
    handler: &H,
    method: &str,
    params: Value,
    key: Option<&str>,
) -> Result<Value, ErrorObject> {
    let spec = Method::find(method).expect("the method is catalogued");
    (spec.params_canonical)(&params).expect("the params are canonical");
    let (outbound, _inbound) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, outbound);
    let meta = RequestMeta {
        idempotency_key: key.map(str::to_string),
        ..RequestMeta::default()
    };
    handler.handle(params, &meta, &conn).await
}

/// The SHA-256 hex the pairing table stores for one display code.
fn code_hash(display: &str) -> String {
    let normalized: String = display
        .chars()
        .filter(|character| *character != '-' && !character.is_whitespace())
        .map(|character| character.to_ascii_uppercase())
        .collect();
    let digest = Sha256::digest(normalized.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn channel_status_lists_configured_and_removed_bots() {
    let harness = LifecycleHarness::new();
    harness
        .apply(document(true, &[pa_doc(&harness), work_doc(&harness)]))
        .await;
    harness
        .wait_phase("pa", rsia_protocol::ChannelPhase::Listening)
        .await;
    harness
        .wait_phase("work", rsia_protocol::ChannelPhase::Listening)
        .await;

    harness.apply(document(true, &[pa_doc(&harness)])).await;
    harness
        .wait_phase("work", rsia_protocol::ChannelPhase::Stopped)
        .await;

    let value = call(
        &ChannelStatusHandler::new(Arc::clone(&harness.service)),
        "channel.status",
        json!({}),
        None,
    )
    .await
    .expect("channel.status succeeds");
    let bots = value["bots"].as_array().expect("a bots list");
    assert_eq!(bots.len(), 2, "one configured and one removed bot: {value}");

    let pa = bots
        .iter()
        .find(|bot| bot["bot_id"] == json!("pa"))
        .expect("the configured bot");
    assert_eq!(pa["enabled"], json!(true));
    assert_eq!(pa["phase"], json!("listening"));
    assert_eq!(pa["agent_id"], json!(harness.pa_agent.clone()));
    assert_eq!(pa["workspace_id"], json!(harness.pa_workspace.clone()));
    assert!(
        pa["app_identity"].as_str().is_some_and(|id| !id.is_empty()),
        "the configured bot keeps its identity: {pa}"
    );

    let work = bots
        .iter()
        .find(|bot| bot["bot_id"] == json!("work"))
        .expect("the removed bot");
    assert_eq!(work["enabled"], json!(false));
    assert_eq!(work["phase"], json!("stopped"));
    assert_eq!(work["agent_id"], json!(harness.work_agent.clone()));
    assert_eq!(work["workspace_id"], json!(harness.work_workspace.clone()));

    let text = value.to_string();
    assert!(!text.contains("app_secret"), "no secret field: {text}");
    assert!(
        !text.contains("app_secret_ref"),
        "no secret reference field: {text}"
    );
    harness.service.shutdown().await;
}

#[tokio::test]
async fn channel_bindings_pages_and_filters() {
    let harness = LifecycleHarness::new();
    for index in 0..60 {
        harness.bind("pa", &format!("peer-{index:02}"));
    }
    for index in 0..3 {
        harness.bind("work", &format!("work-{index:02}"));
    }

    let handler = ChannelBindingsHandler::new(Arc::clone(&harness.service));
    let first = call(&handler, "channel.bindings", json!({}), None)
        .await
        .expect("the first page");
    assert_eq!(first["items"].as_array().expect("items").len(), 50);
    assert_eq!(first["has_more"], json!(true));
    let cursor = first["next_cursor"].as_str().expect("a cursor").to_string();

    let second = call(
        &handler,
        "channel.bindings",
        json!({ "cursor": cursor }),
        None,
    )
    .await
    .expect("the second page");
    assert_eq!(second["items"].as_array().expect("items").len(), 13);
    assert_eq!(second["has_more"], json!(false));
    assert_eq!(second["next_cursor"], Value::Null);

    let work = call(
        &handler,
        "channel.bindings",
        json!({ "bot_id": "work" }),
        None,
    )
    .await
    .expect("the filtered page");
    let items = work["items"].as_array().expect("items");
    assert_eq!(items.len(), 3, "the bot filter narrows the page");
    assert!(
        items.iter().all(|item| item["bot_id"] == json!("work")),
        "every row belongs to the filtered bot"
    );

    let invalid = call(
        &handler,
        "channel.bindings",
        json!({ "cursor": "not-a-binding" }),
        None,
    )
    .await
    .expect_err("an invalid cursor is refused");
    assert_eq!(invalid.code, ErrorCode::CursorInvalid.number());
    harness.service.shutdown().await;
}

#[tokio::test]
async fn channel_pair_pending_never_returns_a_code() {
    let harness = LifecycleHarness::new();
    harness.pair("pa", "peer-1", &code_hash("ABCD-EFGH"));

    let value = call(
        &ChannelPairPendingHandler::new(Arc::clone(&harness.service)),
        "channel.pair.pending",
        json!({}),
        None,
    )
    .await
    .expect("channel.pair.pending succeeds");

    let pending = value["pending"].as_array().expect("a pending list");
    assert_eq!(pending.len(), 1);
    let row = &pending[0];
    assert_eq!(row["channel_id"], json!(CHANNEL));
    assert_eq!(row["bot_id"], json!("pa"));
    assert_eq!(row["target_kind"], json!("direct"));
    assert_eq!(row["target_hint"], json!(peer_hash(&PeerId::new("peer-1"))));
    assert!(row["pending_id"].as_str().is_some(), "a pending id");
    assert_eq!(row["requester_label"], Value::Null);
    assert_eq!(row["label"], Value::Null);
    assert!(unix_millis(&row["created_at"]) > 0);
    assert!(unix_millis(&row["expires_at"]) > 0);

    let text = value.to_string();
    assert!(!text.contains("\"code\""), "no code field: {text}");
    assert!(!text.contains("code_hash"), "no code hash field: {text}");
    assert!(
        !text.contains("peer_label"),
        "the peer label is gone: {text}"
    );
    harness.service.shutdown().await;
}

#[tokio::test]
async fn pair_approve_returns_the_binding_view_and_deny_returns_ack() {
    let harness = LifecycleHarness::new();
    let cache = Arc::new(ChannelCommandCache::new());
    harness.pair("pa", "peer-1", &code_hash("ABCD-EFGH"));
    harness.pair("pa", "peer-2", &code_hash("JKLM-NPQR"));

    let view = call(
        &ChannelPairApproveHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.pair.approve",
        json!({ "code": "ABCD-EFGH" }),
        None,
    )
    .await
    .expect("approve succeeds");
    assert_eq!(view["channel_id"], json!(CHANNEL));
    assert_eq!(view["bot_id"], json!("pa"));
    assert_eq!(view["target_kind"], json!("direct"));
    assert_eq!(view["target_id"], json!("peer-1"));
    assert_eq!(view["label"], Value::Null);
    assert_eq!(view["status"], json!("normal"));
    assert_eq!(view["memory_injection"], json!("on"));
    assert_eq!(view["tool_profile"], json!("inherit"));
    assert_eq!(view["shared_dir"], Value::Null);
    assert!(view["binding_id"].as_str().is_some(), "a binding id");
    assert!(unix_millis(&view["paired_at"]) > 0);
    assert!(
        view.get("target").is_none(),
        "the binding view carries no target: {view}"
    );

    let ack = call(
        &ChannelPairDenyHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.pair.deny",
        json!({ "code": "JKLM-NPQR" }),
        None,
    )
    .await
    .expect("deny succeeds");
    assert_eq!(ack["accepted"], json!(true));
    assert_eq!(ack["idempotent_replay"], json!(false));
    assert!(harness.pairings("pa").is_empty(), "the code was deleted");
    harness.service.shutdown().await;
}

#[tokio::test]
async fn group_views_carry_the_kind_label_and_a_short_hint() {
    let harness = LifecycleHarness::new();
    let now = Timestamp::from_millis(1_793_232_000_000);
    harness
        .fixture
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id: BindingId::new(),
            channel_id: ChannelId::new(CHANNEL),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group_1234567890"),
            label: Some("Team".to_string()),
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::Off,
            tool_profile: GroupToolProfile::ReadOnly,
            shared_root: Some("shared".to_string()),
            paired_at: now,
            updated_at: now,
        })
        .expect("insert a group binding");
    let pending_id = PairingId::new();
    harness
        .fixture
        .index
        .channel_insert_pairing(&ChannelPairingRow {
            pending_id,
            channel_id: ChannelId::new(CHANNEL),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group_1234567890"),
            code_hash: None,
            requester_id: PeerId::new("ou_alice"),
            requester_label: Some("Alice".to_string()),
            label: Some("Team".to_string()),
            created_at: now,
            expires_at: Timestamp::from_millis(1_793_836_800_000),
        })
        .expect("insert a group pending");

    let page = call(
        &ChannelBindingsHandler::new(Arc::clone(&harness.service)),
        "channel.bindings",
        json!({ "bot_id": "pa" }),
        None,
    )
    .await
    .expect("channel.bindings succeeds");
    let row = &page["items"].as_array().expect("items")[0];
    assert_eq!(row["target_kind"], json!("group"));
    assert_eq!(row["target_id"], json!("oc_group_1234567890"));
    assert_eq!(row["label"], json!("Team"));
    assert_eq!(row["memory_injection"], json!("off"));
    assert_eq!(row["tool_profile"], json!("read_only"));
    assert_eq!(row["shared_dir"], json!("shared"));

    let pending = call(
        &ChannelPairPendingHandler::new(Arc::clone(&harness.service)),
        "channel.pair.pending",
        json!({ "bot_id": "pa" }),
        None,
    )
    .await
    .expect("channel.pair.pending succeeds");
    let row = &pending["pending"].as_array().expect("pending")[0];
    assert_eq!(row["pending_id"], json!(pending_id.to_string()));
    assert_eq!(row["target_kind"], json!("group"));
    assert_eq!(row["target_hint"], json!("oc_group"));
    assert_eq!(row["requester_label"], json!("Alice"));
    assert_eq!(row["label"], json!("Team"));
    harness.service.shutdown().await;
}

#[tokio::test]
async fn unbind_returns_ack_and_is_idempotent() {
    let harness = LifecycleHarness::new();
    let binding = harness.bind("pa", "peer-1");
    let handler = ChannelUnbindHandler::new(
        Arc::clone(&harness.service),
        Arc::new(ChannelCommandCache::new()),
    );

    let first = call(
        &handler,
        "channel.unbind",
        json!({ "binding_id": binding }),
        None,
    )
    .await
    .expect("unbind succeeds");
    assert_eq!(first["accepted"], json!(true));
    assert_eq!(first["idempotent_replay"], json!(false));
    assert_eq!(
        harness.binding("pa", "peer-1").expect("the row").status,
        rsia_protocol::BindingStatus::Deleted
    );

    let second = call(
        &handler,
        "channel.unbind",
        json!({ "binding_id": binding }),
        None,
    )
    .await
    .expect("a repeated unbind is still an ack");
    assert_eq!(second["accepted"], json!(true));
    harness.service.shutdown().await;
}

#[tokio::test]
async fn set_memory_and_set_tools_update_only_the_binding() {
    let harness = LifecycleHarness::new();
    let direct = harness.bind("pa", "peer-1");
    let cache = Arc::new(ChannelCommandCache::new());

    // A Direct binding only accepts the default intent.
    let invalid = call(
        &ChannelBindingSetMemoryHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_memory",
        json!({ "binding_id": direct, "memory_injection": "off" }),
        None,
    )
    .await
    .expect_err("a direct binding cannot disable memory");
    assert_eq!(invalid.code, ErrorCode::Validation_.number());

    let invalid = call(
        &ChannelBindingSetToolsHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_tools",
        json!({ "binding_id": direct, "tool_profile": "none" }),
        None,
    )
    .await
    .expect_err("a direct binding has no tool profile");
    assert_eq!(invalid.code, ErrorCode::Validation_.number());

    let view = call(
        &ChannelBindingSetMemoryHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_memory",
        json!({ "binding_id": direct, "memory_injection": "on" }),
        None,
    )
    .await
    .expect("memory on is the direct default");
    assert_eq!(view["memory_injection"], json!("on"));

    let view = call(
        &ChannelBindingSetToolsHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_tools",
        json!({ "binding_id": direct, "tool_profile": "inherit" }),
        None,
    )
    .await
    .expect("inherit is the direct default");
    assert_eq!(view["tool_profile"], json!("inherit"));

    // Group bindings accept the group intent.
    let now = Timestamp::from_millis(1_793_232_000_000);
    let group = BindingId::new();
    harness
        .fixture
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id: group,
            channel_id: ChannelId::new(CHANNEL),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group"),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: now,
            updated_at: now,
        })
        .expect("insert a group binding");

    let view = call(
        &ChannelBindingSetMemoryHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_memory",
        json!({ "binding_id": group, "memory_injection": "off" }),
        None,
    )
    .await
    .expect("a group may disable memory");
    assert_eq!(view["memory_injection"], json!("off"));
    assert_eq!(view["tool_profile"], json!("inherit"));

    let view = call(
        &ChannelBindingSetToolsHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_tools",
        json!({ "binding_id": group, "tool_profile": "none" }),
        None,
    )
    .await
    .expect("a group may set a tool profile");
    assert_eq!(view["tool_profile"], json!("none"));
    assert_eq!(view["shared_dir"], Value::Null);

    let invalid = call(
        &ChannelBindingSetToolsHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_tools",
        json!({ "binding_id": group, "tool_profile": "inherit", "shared_dir": "shared" }),
        None,
    )
    .await
    .expect_err("a shared dir requires read_only");
    assert_eq!(invalid.code, ErrorCode::Validation_.number());

    let direct_row = harness.binding("pa", "peer-1").expect("the direct row");
    assert_eq!(direct_row.memory_injection, MemoryInjection::On);
    assert_eq!(direct_row.tool_profile, GroupToolProfile::Inherit);

    let missing = call(
        &ChannelBindingSetMemoryHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.bindings.set_memory",
        json!({ "binding_id": BindingId::new(), "memory_injection": "on" }),
        None,
    )
    .await
    .expect_err("an unknown binding is not found");
    assert_eq!(missing.code, ErrorCode::NotFound_.number());
    harness.service.shutdown().await;
}

#[tokio::test]
async fn deny_accepts_a_pending_id() {
    let harness = LifecycleHarness::new();
    let cache = Arc::new(ChannelCommandCache::new());
    harness.pair("pa", "peer-1", &code_hash("ABCD-EFGH"));
    let pending = harness.pairings("pa");
    assert_eq!(pending.len(), 1);

    let ack = call(
        &ChannelPairDenyHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.pair.deny",
        json!({ "pending_id": pending[0].pending_id.to_string() }),
        None,
    )
    .await
    .expect("deny by pending id");
    assert_eq!(ack["accepted"], json!(true));
    assert!(harness.pairings("pa").is_empty());
    harness.service.shutdown().await;
}

#[tokio::test]
async fn deny_by_a_mistyped_pending_id_is_not_found() {
    let harness = LifecycleHarness::new();
    let cache = Arc::new(ChannelCommandCache::new());
    harness.pair("pa", "peer-1", &code_hash("ABCD-EFGH"));

    let missing = call(
        &ChannelPairDenyHandler::new(Arc::clone(&harness.service), Arc::clone(&cache)),
        "channel.pair.deny",
        json!({ "pending_id": rsia_protocol::PairingId::new().to_string() }),
        None,
    )
    .await
    .expect_err("a mistyped pending id is not an idempotent success");
    assert_eq!(missing.code, ErrorCode::NotFound_.number());
    assert_eq!(
        harness.pairings("pa").len(),
        1,
        "the existing pending join is untouched"
    );
    harness.service.shutdown().await;
}

#[tokio::test]
async fn command_idempotency_replays_the_same_result_and_rejects_different_params() {
    let harness = LifecycleHarness::new();
    let cache = Arc::new(ChannelCommandCache::new());
    harness.pair("pa", "peer-1", &code_hash("ABCD-EFGH"));
    harness.pair("pa", "peer-2", &code_hash("JKLM-NPQR"));

    let approve = ChannelPairApproveHandler::new(Arc::clone(&harness.service), Arc::clone(&cache));
    let first = call(
        &approve,
        "channel.pair.approve",
        json!({ "code": "ABCD-EFGH" }),
        Some("approve-1"),
    )
    .await
    .expect("the first approve");
    let replay = call(
        &approve,
        "channel.pair.approve",
        json!({ "code": "ABCD-EFGH" }),
        Some("approve-1"),
    )
    .await
    .expect("the replay");
    assert_eq!(replay, first, "the replay returns the same view");

    let conflict = call(
        &approve,
        "channel.pair.approve",
        json!({ "code": "JKLM-NPQR" }),
        Some("approve-1"),
    )
    .await
    .expect_err("a different code is a conflict");
    assert_eq!(conflict.code, ErrorCode::VersionConflict.number());

    let binding = harness.bind("work", "peer-3");
    let unbind = ChannelUnbindHandler::new(Arc::clone(&harness.service), Arc::clone(&cache));
    let first = call(
        &unbind,
        "channel.unbind",
        json!({ "binding_id": binding }),
        Some("unbind-1"),
    )
    .await
    .expect("the first unbind");
    assert_eq!(first["idempotent_replay"], json!(false));
    let replay = call(
        &unbind,
        "channel.unbind",
        json!({ "binding_id": binding }),
        Some("unbind-1"),
    )
    .await
    .expect("the replay");
    assert_eq!(replay["accepted"], json!(true));
    assert_eq!(
        replay["idempotent_replay"],
        json!(true),
        "an Ack replay says so"
    );
    harness.service.shutdown().await;
}

#[tokio::test]
async fn status_and_logs_contain_no_secret_or_body() {
    let user_body = "the user's private question";
    let assistant_body = "the assistant's private answer";

    // One real exchange: a paired peer message runs a scripted turn, so both
    // the user and the assistant body reach the session log.
    let exchange = IngressHarness::new(vec![ScriptedTurn::Text {
        chunks: vec![assistant_body.to_string()],
        delay: None,
    }]);
    exchange.bind("pa", "alice");
    let outcome = exchange
        .ingest(exchange.text_event("pa", "alice", user_body, "exchange-1"))
        .await
        .expect("the exchange is admitted");
    assert!(
        matches!(outcome, rsia_channel::IngestOutcome::Accepted { .. }),
        "the paired exchange starts a turn: {outcome:?}"
    );

    let session = exchange
        .conversation("pa", "alice")
        .expect("the conversation row")
        .session_id;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let answered = loop {
        let events = exchange
            .fixture
            .store
            .read_from(session, 0, 4096)
            .expect("read the session log");
        if events.iter().any(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message)
                    if message.role == MessageRole::Assistant
                        && message.content.iter().any(|block| {
                            matches!(block, rsia_protocol::ContentBlock::Text { text } if text.contains(assistant_body))
                        })
            )
        }) {
            break events;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the assistant reply was never written; session={session} last={:?} log={}",
            events.last().map(|event| event.event.clone()),
            exchange.log_text()
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert!(
        answered.iter().any(|event| matches!(
            &event.event,
            SessionEvent::Message(message) if message.role == MessageRole::User
        )),
        "the user body reached the session log"
    );

    let log = exchange.log_text();
    assert!(
        log.contains("channel.inbound.accepted"),
        "the exchange reached the daemon log"
    );
    assert!(!log.contains(user_body), "the log carries no user body");
    assert!(
        !log.contains(assistant_body),
        "the log carries no assistant body"
    );

    let harness = LifecycleHarness::new();
    harness.apply(document(true, &[pa_doc(&harness)])).await;
    harness
        .wait_phase("pa", rsia_protocol::ChannelPhase::Listening)
        .await;
    let status = call(
        &ChannelStatusHandler::new(Arc::clone(&harness.service)),
        "channel.status",
        json!({}),
        None,
    )
    .await
    .expect("channel.status succeeds");
    let text = status.to_string();
    for forbidden in ["app_secret", "app_secret_ref"] {
        assert!(
            !text.contains(forbidden),
            "the status view carries {forbidden}: {text}"
        );
    }
    harness.service.shutdown().await;
}

/// The binding id type is part of the cursor contract.
#[test]
fn the_binding_cursor_round_trips_a_binding_id() {
    let binding = BindingId::new();
    assert_eq!(
        BindingId::parse(&binding.to_string()).expect("a binding id parses"),
        binding
    );
}

/// AC-13: a group on the second platform resolves its workspace roots through
/// the published lookup, which is keyed only by `bot_id`.
#[tokio::test]
async fn a_telegram_group_resolves_its_workspace_roots() {
    let fixture = ChannelFixture::new(vec![telegram_bot("tg")], Vec::new());
    let settings = fixture
        .bots()
        .into_iter()
        .find(|settings| settings.key.bot_id == BotId::new("tg"))
        .expect("the fixture builds the Telegram bot");
    let workspace = fixture
        .base
        .registry
        .get_workspace(settings.target.workspace_id)
        .expect("the bot workspace is registered");
    std::fs::create_dir(workspace.primary_root.join("shared"))
        .expect("the shared directory is created");

    let group = BindingId::new();
    fixture
        .base
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id: group,
            channel_id: ChannelId::new("telegram"),
            bot_id: BotId::new("tg"),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group_1234567890"),
            label: Some("Team".to_string()),
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::Off,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(1_793_232_000_000),
            updated_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .expect("insert a Telegram group binding");

    let view = call(
        &ChannelBindingSetToolsHandler::new(
            Arc::clone(&fixture.service),
            Arc::new(ChannelCommandCache::new()),
        ),
        "channel.bindings.set_tools",
        json!({ "binding_id": group, "tool_profile": "read_only", "shared_dir": "shared" }),
        None,
    )
    .await
    .expect("the Telegram group's shared directory validates");
    assert_eq!(view["shared_dir"], json!("shared"));
    fixture.service.shutdown().await;
}
