//! Channel composition into daemon startup and shutdown (spec 110 §3.5).
//!
//! `prepare` builds the channel service over the same runtime, clock, index,
//! and published configuration the turn plane uses, and `run` starts it after
//! the supervisor is up and stops it during the signal drain. These tests pin
//! the composition only: the seven acceptance groups live in
//! `channel_acceptance.rs`.

#![cfg(unix)]
// The shared fixtures are compiled whole; each test binary uses a subset.
#![allow(dead_code)]

pub mod support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_channel::{InboundEvent, IngestOutcome, Timestamp};
use rsia_daemon::{ConnectionContext, NotificationQueue, Router, prepare_with_secrets};
use rsia_protocol::{
    AgentId, BindingId, BindingStatus, BotId, ChannelId, ChannelPhase, ErrorCode, GroupToolProfile,
    MemoryInjection, PeerId, TargetKind,
};
use rsia_provider::secret::InMemorySecretStore;
use rsia_storage::channel::ChannelBindingRow;
use rsia_storage::registry::Registry as _;
use rsia_testkit::ScriptedTurn;
use support::channel_fixture::{ChannelFixture, bot};
use support::channel_service::{BotDoc, document};
use support::{config, paths, temp_root};

/// One provider and its default model pair, so the turn runtime is built.
const PROVIDER: &str = r#"
[model]
default_provider = "test"
default_model = "test-model"

[context]
agent_instructions = 4000

[[providers]]
provider_id = "test"
kind = "openai_compatible"
base_url = "https://example.test/v1"

[[providers.models]]
model = "test-model"
context_window = 200000
max_output_tokens = 8192
"#;

#[tokio::test]
async fn prepare_without_channels_leaves_the_runtime_absent() {
    let temp = temp_root();
    let config = config(&temp, paths(&temp).socket);

    let prepared = prepare_with_secrets(&config, Arc::new(InMemorySecretStore::new()))
        .await
        .expect("prepare succeeds");

    assert!(
        prepared.shared.channel.is_none(),
        "no [channels] table means no channel runtime"
    );

    let router = Router::from_catalog(std::sync::Arc::clone(&prepared.shared));
    let (outbound, _inbound) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, outbound);
    let error = router
        .dispatch("channel.status", serde_json::json!({}), &conn)
        .await
        .expect_err("an absent runtime leaves the method unwired");
    assert_eq!(error.code_enum(), ErrorCode::NotImplemented);
}

#[tokio::test]
async fn prepare_with_channels_builds_the_service_and_shuts_down() {
    let temp = temp_root();
    let layout = paths(&temp);
    std::fs::create_dir_all(&layout.root).expect("the data root");
    let registry =
        rsia_storage::registry::RegistryService::open(layout.clone()).expect("the registry opens");
    let agent = AgentId::parse("agent-a").unwrap();
    let mut agent_config = rsia_testkit::agent_config(agent.clone(), "Scout");
    agent_config.workspace_mode = rsia_core::domain::WorkspaceMode::Follow;
    rsia_testkit::seed_agent(&registry, agent.clone(), agent_config).expect("the agent");
    let workspace_root = temp_root();
    let workspace = registry
        .register_workspace(rsia_storage::registry::RegisterWorkspace {
            path: workspace_root.path().to_path_buf(),
            to: None,
            id: None,
            name: None,
            mode: Some(rsia_protocol::RootMode::Rw),
            trust: Some(rsia_protocol::WorkspaceTrust::Trusted),
        })
        .expect("the workspace")
        .id;
    drop(registry);

    let channels = document(
        true,
        &[BotDoc::new(
            "p33-degraded",
            agent.clone(),
            workspace.clone(),
            "cli_p33_degraded",
        )],
    );
    std::fs::write(
        layout.root.join("config.toml"),
        format!("{PROVIDER}\n[agents.agent-a]\nname = \"Scout\"\nworkspace_mode = \"follow\"\n{channels}"),
    )
    .expect("config.toml");

    let config = config(&temp, layout.socket);
    let prepared = prepare_with_secrets(&config, Arc::new(InMemorySecretStore::new()))
        .await
        .expect("prepare succeeds");
    let channel = prepared
        .shared
        .channel
        .as_ref()
        .expect("a configured bot builds the channel runtime");

    let status = channel.status();
    assert_eq!(status.len(), 1, "one configured bot");
    assert_eq!(status[0].bot_id, BotId::new("p33-degraded"));
    assert_eq!(status[0].agent_id, Some(agent));
    assert_eq!(status[0].workspace_id, Some(workspace));

    channel.start().await;
    let phase = channel.status()[0].phase;
    assert_eq!(
        phase,
        ChannelPhase::Degraded,
        "an unset secret degrades the bot without failing startup"
    );
    channel.shutdown().await;
}

/// One quick scripted answer; the fixture only needs a turn to finish.
fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

#[tokio::test]
async fn channel_fixture_ingests_into_the_runtime() {
    let fixture = ChannelFixture::new(vec![bot("pa")], vec![text_turn()]);
    let key = fixture
        .adapters
        .keys()
        .next()
        .cloned()
        .expect("the fixture preloads one adapter");

    fixture
        .base
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id: BindingId::new(),
            channel_id: ChannelId::new("feishu"),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("alice"),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(1_793_232_000_000),
            updated_at: Timestamp::from_millis(1_793_232_000_000),
        })
        .expect("insert the binding");

    let event = InboundEvent {
        channel_id: key.channel_id.clone(),
        bot_id: key.bot_id.clone(),
        external_id: "evt-1".to_string(),
        platform_message_id: "om_evt-1".to_string(),
        sender_id: PeerId::new("alice"),
        sender_name: None,
        target_kind: Some(TargetKind::Direct),
        target_id: PeerId::new("alice"),
        target_label: None,
        thread_id: None,
        parent_message_id: None,
        root_message_id: None,
        mentions_bot: false,
        bot_identity_known: true,
        sender_is_bot: false,
        text: Some("hello".to_string()),
        received_at: Timestamp::from_millis(1_793_232_000_000),
    };
    let outcome = fixture
        .ingest(&key, event)
        .await
        .expect("the bound event is admitted");
    assert!(
        matches!(outcome, IngestOutcome::Accepted { .. }),
        "{outcome:?}"
    );

    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && !fixture.turn_started() {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert!(
        fixture.turn_started(),
        "the turn started within two seconds"
    );

    // The writer announced `TurnStart`/`TurnEnd` through the hub in its
    // fan-out, so the service's event loop can enqueue the reply. Wait for the
    // outbox row before draining, then assert the adapter sent one part.
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline && fixture.outbox_rows() == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    fixture.drain(&key).await;

    let adapter = fixture.adapters.get(&key).expect("the preloaded adapter");
    assert_eq!(adapter.sends().len(), 1, "one part sent");
    assert!(fixture.turn_finished());
}
