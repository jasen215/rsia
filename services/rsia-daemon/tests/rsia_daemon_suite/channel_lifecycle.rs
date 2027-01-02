//! The channel runtime lifecycle (spec 110 §3.4, §3.6, AC-6, AC-7, AC-9,
//! AC-12, AC-25).
//!
//! Every test drives the real `ChannelService` over a real data root, turn
//! runtime, and published configuration with a fake adapter factory, so the
//! assertions observe the same phase, state, and adapter transitions the daemon
//! produces.

#![cfg(unix)]

use std::sync::Arc;

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use rsia_channel::{
    ChannelLifecycle, ChannelLifecycleKind, InboundEvent, IngestOutcome, RejectReason,
    SendErrorKind, SendFailure,
};
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelHealth, ChannelId, ChannelPhase, ConversationKey,
    GroupToolProfile, MemberRole, MemberState, PeerId, SessionId, TargetKind, Timestamp,
};
use rsia_storage::channel::{ChannelMemberRow, ChannelPendingMessageRow, ChannelSessionScopeRow};
use rsia_storage::registry::Registry;
use support::channel_service::{BotDoc, LifecycleHarness, document};

/// The first bot's document entry.
fn pa_doc(harness: &LifecycleHarness) -> BotDoc {
    BotDoc::new(
        "pa",
        harness.pa_agent.clone().clone(),
        harness.pa_workspace.clone().clone(),
        "app-pa",
    )
}

/// The second bot's document entry.
fn work_doc(harness: &LifecycleHarness) -> BotDoc {
    BotDoc::new(
        "work",
        harness.work_agent.clone(),
        harness.work_workspace.clone(),
        "app-work",
    )
}

/// The two-bot document both bots start from.
fn two_bot_document(harness: &LifecycleHarness) -> String {
    document(true, &[pa_doc(harness), work_doc(harness)])
}

/// One direct text event for the fake adapter's ingress.
fn event(bot: &str, peer: &str, external_id: &str) -> InboundEvent {
    InboundEvent {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new(bot),
        external_id: external_id.to_string(),
        platform_message_id: format!("om_{external_id}"),
        sender_id: PeerId::new(peer),
        sender_name: None,
        target_kind: Some(TargetKind::Direct),
        target_id: PeerId::new(peer),
        target_label: None,
        thread_id: None,
        parent_message_id: None,
        root_message_id: None,
        mentions_bot: false,
        bot_identity_known: true,
        sender_is_bot: false,
        text: Some("hello".to_string()),
        received_at: Timestamp::from_millis(1_793_232_000_000),
    }
}

/// The current phase of one bot.
fn phase(harness: &LifecycleHarness, bot: &str) -> ChannelPhase {
    harness.bot(bot).expect("the bot has a status row").phase
}

#[tokio::test]
async fn two_bots_start_independently() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));

    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    for bot in ["pa", "work"] {
        let instances = harness.factory.instances(bot);
        assert_eq!(instances.len(), 1, "{bot} created exactly one adapter");
        assert_eq!(instances[0].starts(), 1, "{bot} started once");
        let status = harness.bot(bot).expect("a status row");
        assert!(status.enabled, "{bot} is enabled");
        assert_eq!(status.health, ChannelHealth::Healthy, "{bot} is healthy");
        assert_eq!(status.degraded_reason, None, "{bot} is not degraded");
    }

    harness.service.shutdown().await;
    for bot in ["pa", "work"] {
        assert_eq!(
            harness.factory.latest(bot).expect("the adapter").stops(),
            1,
            "{bot} stopped once on shutdown"
        );
    }
}

#[tokio::test]
async fn one_bot_auth_failure_does_not_stop_other() {
    let harness = LifecycleHarness::new();
    harness.factory.fail("work");
    harness.set_config(two_bot_document(&harness));

    harness.start().await;
    harness.wait_phase("work", ChannelPhase::Degraded).await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    let work = harness.bot("work").expect("the degraded status row");
    assert_eq!(work.health, ChannelHealth::Degraded);
    assert_eq!(work.degraded_reason.as_deref(), Some("auth"));
    assert_eq!(
        harness.bot("pa").expect("the status row").health,
        ChannelHealth::Healthy
    );

    // The surviving bot still reaches the admission path: its adapter holds the
    // shared ingress, and an unpaired direct message is decided normally.
    let ingress = harness
        .factory
        .latest("pa")
        .expect("the pa adapter")
        .ingress()
        .expect("the supervisor handed pa an ingress");
    let outcome = ingress
        .ingest(event("pa", "alice", "evt-auth"))
        .await
        .expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));

    harness.service.shutdown().await;
}

#[tokio::test]
async fn removed_bot_is_stopped_and_keeps_data() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    let binding = harness.bind("work", "bobby");
    let session = harness.conversation("work", "bobby", binding);

    harness.apply(document(true, &[pa_doc(&harness)])).await;
    harness.wait_phase("work", ChannelPhase::Stopped).await;

    assert_eq!(
        harness
            .factory
            .latest("work")
            .expect("the work adapter")
            .stops(),
        1,
        "the removed bot's adapter stopped"
    );
    assert_eq!(
        harness
            .factory
            .latest("pa")
            .expect("the pa adapter")
            .stops(),
        0,
        "the remaining bot kept listening"
    );

    let kept = harness
        .binding("work", "bobby")
        .expect("the removed bot's binding is kept");
    assert_eq!(kept.status, BindingStatus::Normal);
    assert_eq!(
        kept.binding_id, binding,
        "the binding row is the same row, not a re-created one"
    );
    let conversations = harness.conversations("work");
    assert_eq!(conversations.len(), 1, "the conversation is kept");
    assert_eq!(conversations[0].session_id, session);

    // The trusted surface still unbinds a removed bot's peer.
    harness
        .service
        .unbind(binding)
        .expect("unbind works after removal");
    assert_eq!(
        harness
            .binding("work", "bobby")
            .expect("the binding row remains for audit")
            .status,
        BindingStatus::Deleted
    );

    let removed = harness
        .bot("work")
        .expect("a status row for the removed bot");
    assert!(!removed.enabled, "a removed bot reports enabled = false");
    assert_eq!(removed.phase, ChannelPhase::Stopped);
    assert_eq!(
        removed.workspace_id,
        Some(harness.work_workspace),
        "the last target is kept for status"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn master_switch_stops_all_bots() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    harness
        .apply(document(false, &[pa_doc(&harness), work_doc(&harness)]))
        .await;
    harness.wait_phase("pa", ChannelPhase::Stopped).await;
    harness.wait_phase("work", ChannelPhase::Stopped).await;
    assert_eq!(harness.factory.latest("pa").expect("pa").stops(), 1);
    assert_eq!(harness.factory.latest("work").expect("work").stops(), 1);

    // Enabling one bot under the off master switch does not bypass it.
    harness
        .apply(document(
            false,
            &[pa_doc(&harness).enabled(true), work_doc(&harness)],
        ))
        .await;
    assert_eq!(phase(&harness, "pa"), ChannelPhase::Stopped);
    assert_eq!(phase(&harness, "work"), ChannelPhase::Stopped);
    assert_eq!(
        harness.factory.instances("pa").len(),
        1,
        "the master switch prevented a second start"
    );
    assert_eq!(harness.factory.latest("pa").expect("pa").starts(), 1);

    harness.service.shutdown().await;
}

#[tokio::test]
async fn app_id_change_clears_bindings_and_pairings_once() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    harness.bind("pa", "alice");
    harness.pair("pa", "alice", "hash-pa");
    let work_binding = harness.bind("work", "bobby");
    harness.pair("work", "bobby", "hash-work");

    let changed = document(
        true,
        &[
            BotDoc::new(
                "pa",
                harness.pa_agent.clone(),
                harness.pa_workspace.clone(),
                "app-pa-2",
            ),
            work_doc(&harness),
        ],
    );
    harness.apply(changed.clone()).await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    assert!(
        harness.binding("pa", "alice").is_none(),
        "pa's bindings were cleared"
    );
    assert!(
        harness.pairings("pa").is_empty(),
        "pa's pairings were cleared"
    );
    assert_eq!(
        harness
            .binding("work", "bobby")
            .expect("work's binding is untouched")
            .binding_id,
        work_binding
    );
    assert_eq!(
        harness.pairings("work").len(),
        1,
        "work's pairing is untouched"
    );
    assert_eq!(
        harness
            .state("pa")
            .expect("pa's state")
            .app_identity
            .as_deref(),
        Some("feishu:app-pa-2")
    );

    let text = harness.wait_for_log("channel.app_identity_changed").await;
    assert_eq!(
        text.matches("channel.app_identity_changed").count(),
        1,
        "one clear per identity change"
    );
    assert!(text.contains("cleared_bindings=1"), "{text}");
    assert!(text.contains("cleared_pairings=1"), "{text}");

    // A reload of the same snapshot does not clear again.
    harness.reload().await;
    let text = harness.log_text();
    assert_eq!(
        text.matches("channel.app_identity_changed").count(),
        1,
        "an unchanged identity is not reconciled twice"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn first_start_with_empty_app_identity_does_not_clear() {
    let harness = LifecycleHarness::new();
    harness.set_config(document(true, &[pa_doc(&harness)]));
    let binding = harness.bind("pa", "alice");
    harness.pair("pa", "alice", "hash-first");

    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    assert_eq!(
        harness
            .binding("pa", "alice")
            .expect("the binding survives")
            .binding_id,
        binding,
        "a first start clears nothing"
    );
    assert_eq!(harness.pairings("pa").len(), 1, "the pairing survives");
    assert_eq!(
        harness
            .state("pa")
            .expect("the state row")
            .app_identity
            .as_deref(),
        Some("feishu:app-pa"),
        "the first start writes the identity"
    );
    assert!(
        !harness.log_text().contains("channel.app_identity_changed"),
        "a first start is not an identity change"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn workspace_change_does_not_clear_bindings() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    let binding = harness.bind("pa", "alice");

    harness
        .apply(document(
            true,
            &[
                BotDoc::new(
                    "pa",
                    harness.pa_agent.clone(),
                    harness.other_workspace.clone(),
                    "app-pa",
                ),
                work_doc(&harness),
            ],
        ))
        .await;
    assert_eq!(
        harness
            .binding("pa", "alice")
            .expect("the binding survives")
            .binding_id,
        binding,
        "a target-only change clears nothing"
    );
    assert_eq!(
        harness.factory.instances("pa").len(),
        1,
        "a target-only change does not restart the adapter"
    );

    // The next session uses the new workspace.
    let ingress = harness
        .factory
        .latest("pa")
        .expect("the pa adapter")
        .ingress()
        .expect("the supervisor handed pa an ingress");
    let outcome = ingress
        .ingest(event("pa", "alice", "evt-workspace"))
        .await
        .expect("the event is admitted");
    let session = match outcome {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the event was not accepted: {other:?}"),
    };
    let session_binding = harness
        .fixture
        .registry
        .session_binding(session)
        .expect("the session binding");
    assert_eq!(
        session_binding.workspace_id,
        harness.other_workspace.clone(),
        "the next session uses the new workspace"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn credential_or_domain_change_enters_restart_pending_then_listening() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    let old = harness.factory.latest("pa").expect("the first adapter");
    // Hold the stop in flight so the status projection is observed between
    // the credential change and the replacement adapter.
    old.hold_stop();
    harness.set_config(document(
        true,
        &[pa_doc(&harness).domain("lark"), work_doc(&harness)],
    ));
    let reload = {
        let service = Arc::clone(&harness.service);
        let config = Arc::clone(&harness.config);
        tokio::spawn(async move {
            let snapshot = config.snapshot().0;
            service.reload(&snapshot).await;
        })
    };
    harness.wait_phase("pa", ChannelPhase::RestartPending).await;
    old.release_stop();
    reload.await.expect("the reload completes");
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness
        .wait_until("the replacement adapter starts", || {
            harness
                .factory
                .instances("pa")
                .last()
                .is_some_and(|adapter| adapter.starts() == 1)
        })
        .await;

    let instances = harness.factory.instances("pa");
    assert_eq!(instances.len(), 2, "one replacement adapter");
    assert_eq!(old.stops(), 1, "the old adapter stopped first");
    assert_eq!(instances[1].starts(), 1, "the replacement adapter started");
    assert_eq!(
        harness.factory.latest("work").expect("work").starts(),
        1,
        "the untouched bot was not restarted"
    );
    assert!(
        harness
            .wait_for_log("channel.bot.restart_pending")
            .await
            .contains("channel.bot.restart_pending"),
        "the change passed through RestartPending"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn a_heartbeat_change_restarts_the_adapter() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    assert_eq!(harness.factory.instances("pa").len(), 1);

    harness
        .apply(document(
            true,
            &[pa_doc(&harness).heartbeat(false), work_doc(&harness)],
        ))
        .await;
    harness
        .wait_until("the adapter is replaced", || {
            harness.factory.instances("pa").len() == 2
        })
        .await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    assert_eq!(
        harness.factory.instances("work").len(),
        1,
        "the untouched bot keeps its adapter"
    );
    harness.service.shutdown().await;
}

/// One member row for a binding.
fn add_member(harness: &LifecycleHarness, binding: BindingId, peer: &str) {
    harness
        .fixture
        .index
        .channel_insert_member(&ChannelMemberRow {
            binding_id: binding,
            peer_id: PeerId::new(peer),
            role: MemberRole::Owner,
            state: MemberState::Active,
            display: None,
            added_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .expect("a member row");
}

/// One backlog row for a binding.
fn add_pending(harness: &LifecycleHarness, binding: BindingId, peer: &str, message_id: &str) {
    harness
        .fixture
        .index
        .channel_pending_insert(
            &ChannelPendingMessageRow {
                binding_id: binding,
                thread_id: None,
                platform_message_id: message_id.to_string(),
                sender_id: PeerId::new(peer),
                sender_label: peer.to_string(),
                body: "hello".to_string(),
                received_at: Timestamp::from_millis(1_793_232_000_000),
            },
            8,
        )
        .expect("a backlog row");
}

/// One frozen scope row for a binding.
fn add_scope(harness: &LifecycleHarness, binding: BindingId, peer: &str) {
    harness
        .fixture
        .index
        .channel_insert_session_scope(&ChannelSessionScopeRow {
            session_id: SessionId::new(),
            binding_id: binding,
            key: ConversationKey {
                channel_id: ChannelId::new("feishu"),
                bot_id: BotId::new("pa"),
                target_kind: TargetKind::Direct,
                target_id: PeerId::new(peer),
                thread_id: None,
            },
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            frozen_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .expect("a scope row");
}

/// The number of rows one child table holds for `binding`.
fn rows_for(harness: &LifecycleHarness, table: &str, binding: BindingId) -> i64 {
    harness.fixture.index.with_connection(|conn| {
        conn.query_row(
            &format!("SELECT COUNT(*) FROM {table} WHERE binding_id = ?1"),
            [binding.to_string()],
            |row| row.get(0),
        )
        .expect("a count")
    })
}

/// The outbox status of the only row.
fn outbox_status(harness: &LifecycleHarness) -> String {
    harness.fixture.index.with_connection(|conn| {
        conn.query_row("SELECT status FROM channel_outbox LIMIT 1", [], |row| {
            row.get(0)
        })
        .expect("the outbox row")
    })
}

#[tokio::test]
async fn bot_removed_freezes_the_binding_without_deleting_rows() {
    let harness = LifecycleHarness::new();
    harness.set_config(document(true, &[pa_doc(&harness)]));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    let binding = harness.bind("pa", "alice");
    add_member(&harness, binding, "alice");
    add_pending(&harness, binding, "alice", "om_1");
    add_scope(&harness, binding, "alice");

    let ingress = harness
        .factory
        .latest("pa")
        .expect("the adapter")
        .ingress()
        .expect("the ingress");
    ingress
        .lifecycle(ChannelLifecycle {
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("alice"),
            thread_id: None,
            kind: ChannelLifecycleKind::BotRemoved,
        })
        .await
        .expect("the lifecycle is acknowledged");

    assert_eq!(
        harness
            .binding("pa", "alice")
            .expect("the binding is kept")
            .status,
        BindingStatus::Frozen,
        "a removed bot freezes its binding"
    );
    assert_eq!(rows_for(&harness, "channel_members", binding), 1);
    assert_eq!(rows_for(&harness, "channel_pending_messages", binding), 1);
    assert_eq!(rows_for(&harness, "channel_session_scopes", binding), 1);

    let text = harness.wait_for_log("channel.binding.frozen").await;
    assert!(
        text.contains("channel.binding.frozen"),
        "the freeze is logged: {text}"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn a_forbidden_send_leaves_the_binding_normal() {
    let harness = LifecycleHarness::new();
    harness.set_config(document(true, &[pa_doc(&harness)]));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.bind("pa", "alice");

    harness
        .factory
        .latest("pa")
        .expect("the adapter")
        .fail_next_send(SendFailure::Permanent {
            kind: SendErrorKind::Forbidden,
        });
    let key = ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("alice"),
        thread_id: None,
    };
    harness
        .service
        .outbox()
        .enqueue_text(&key, "hello".to_string(), None)
        .expect("the reply enqueues");
    harness
        .service
        .outbox()
        .drain_bot(&rsia_daemon::channel::settings::BotKey::from(&key), 0)
        .await;

    assert_eq!(outbox_status(&harness), "failed");
    assert_eq!(
        harness.binding("pa", "alice").expect("the binding").status,
        BindingStatus::Normal,
        "a refused send never freezes the binding"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn changing_app_identity_clears_members_backlog_and_scopes() {
    let harness = LifecycleHarness::new();
    harness.set_config(two_bot_document(&harness));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.wait_phase("work", ChannelPhase::Listening).await;

    let pa_binding = harness.bind("pa", "alice");
    add_member(&harness, pa_binding, "alice");
    add_pending(&harness, pa_binding, "alice", "om_pa");
    add_scope(&harness, pa_binding, "alice");
    let work_binding = harness.bind("work", "bobby");
    add_member(&harness, work_binding, "bobby");
    add_pending(&harness, work_binding, "bobby", "om_work");
    add_scope(&harness, work_binding, "bobby");

    harness
        .apply(document(
            true,
            &[
                BotDoc::new(
                    "pa",
                    harness.pa_agent.clone(),
                    harness.pa_workspace.clone(),
                    "app-pa-2",
                ),
                work_doc(&harness),
            ],
        ))
        .await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;

    for table in [
        "channel_members",
        "channel_pending_messages",
        "channel_session_scopes",
    ] {
        assert_eq!(
            rows_for(&harness, table, pa_binding),
            0,
            "{table} is cleared"
        );
        assert_eq!(
            rows_for(&harness, table, work_binding),
            1,
            "{table} keeps the other bot's rows"
        );
    }
    assert!(
        harness
            .fixture
            .index
            .channel_bindings_for_bot(&ChannelId::new("feishu"), &BotId::new("pa"))
            .expect("the bindings")
            .is_empty(),
        "the bot's bindings are cleared"
    );

    harness.service.shutdown().await;
}

#[tokio::test]
async fn a_disbanded_chat_freezes_the_binding() {
    let harness = LifecycleHarness::new();
    harness.set_config(document(true, &[pa_doc(&harness)]));
    harness.start().await;
    harness.wait_phase("pa", ChannelPhase::Listening).await;
    harness.bind("pa", "alice");

    let ingress = harness
        .factory
        .latest("pa")
        .expect("the adapter")
        .ingress()
        .expect("the ingress");
    ingress
        .lifecycle(ChannelLifecycle {
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::new("pa"),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("alice"),
            thread_id: None,
            kind: ChannelLifecycleKind::ChatDisbanded,
        })
        .await
        .expect("the lifecycle is acknowledged");

    assert_eq!(
        harness
            .binding("pa", "alice")
            .expect("the binding is kept")
            .status,
        BindingStatus::Frozen
    );
    harness.service.shutdown().await;
}
