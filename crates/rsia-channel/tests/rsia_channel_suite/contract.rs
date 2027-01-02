//! Contract assertions for the channel adapter seam (spec 110 §3.3).

use std::sync::Arc;

use rsia_channel::{
    ApprovalCard, ApprovalChoice, BotTarget, ChannelAdapter, ChannelCapabilities, ChannelError,
    ChannelId, ConversationKey, GroupToolProfile, InboundIngress, ListenerHealth, MemberRole,
    MemberState, MemoryInjection, OutboundDraft, OutboundPart, PairingId, PartFormat, SendFailure,
    SentPart, TargetKind, ThreadId, channel_producer,
};
use rsia_extension::SeamFuture;
use rsia_protocol::{AgentId, BotId, PeerId, WorkspaceId};

/// An adapter without platform rendering: every required method is a no-op,
/// so only the trait's default methods can be under test.
struct TextOnlyAdapter;

impl ChannelAdapter for TextOnlyAdapter {
    fn id(&self) -> ChannelId {
        ChannelId::new("test")
    }

    fn capabilities(&self) -> ChannelCapabilities {
        ChannelCapabilities {
            supports_cards: false,
            supports_ack_reaction: false,
            supports_message_edit: false,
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
        _part: &OutboundPart,
        _reply_to: Option<&str>,
    ) -> SeamFuture<'_, Result<SentPart, SendFailure>> {
        Box::pin(async {
            Ok(SentPart {
                platform_message_id: None,
            })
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
        ListenerHealth::Healthy
    }
}

#[test]
fn adapter_trait_is_object_safe() {
    fn takes_adapter(_: &dyn ChannelAdapter) {}
    fn takes_ingress(_: &dyn InboundIngress) {}
    let _ = (takes_adapter, takes_ingress);
}

#[test]
fn channel_producer_names_the_channel_and_bot() {
    assert_eq!(
        channel_producer(&ConversationKey {
            channel_id: ChannelId::new("feishu"),
            bot_id: BotId::parse("pa").unwrap(),
            target_kind: TargetKind::Direct,
            target_id: PeerId::new("ou_x"),
            thread_id: None,
        }),
        "channel:feishu/pa"
    );
}

#[test]
fn target_identity_is_derived_not_stored_in_bindings() {
    let target = BotTarget {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::parse("pa").unwrap(),
        agent_id: AgentId::parse("agent-a").unwrap(),
        workspace_id: WorkspaceId::parse("workspace-a").unwrap(),
        preset_id: None,
        app_identity: "feishu:cli_a1".into(),
    };
    assert_eq!(target.app_identity, "feishu:cli_a1");
}

#[test]
fn error_display_never_includes_the_config_detail() {
    assert_eq!(
        ChannelError::Config("app_secret=sekrit".into()).to_string(),
        "config error"
    );
    assert!(
        !ChannelError::Config("app_secret=sekrit".into())
            .to_string()
            .contains("sekrit")
    );
}

#[test]
fn the_conversation_vocabulary_is_reachable_from_the_crate_root() {
    let key = ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::parse("pa").unwrap(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_1"),
        thread_id: Some(ThreadId::parse("omt_1").unwrap()),
    };
    assert_eq!(key.target_kind.as_str(), "group");
    assert_eq!(GroupToolProfile::Inherit.as_str(), "inherit");
    assert_eq!(MemberRole::Member.as_str(), "member");
    assert_eq!(MemberState::Active.as_str(), "active");
    assert_eq!(MemoryInjection::On.as_str(), "on");
    assert!(PairingId::parse(&PairingId::new().to_string()).is_ok());
}

#[test]
fn render_approval_defaults_to_the_plain_text() {
    let card = ApprovalCard {
        title: "Your approval is required (tool call)".into(),
        body: "run_command ls -la\n\nValid until 12:30".into(),
        text: "Your approval is required (tool call)\nrun_command ls -la\n\
               Reply /approve a1b2 to allow once\n\
               Reply /deny a1b2 to deny\n\
               Reply /always a1b2 to always allow (writes the project rule)\n\
               Valid until 12:30"
            .into(),
        choices: vec![ApprovalChoice {
            label: "Allow once".into(),
            command: "/approve a1b2".into(),
        }],
        tone: rsia_channel::ApprovalCardTone::Pending,
    };
    let part = TextOnlyAdapter.render_approval(&card);
    assert_eq!(part.part_no, 1);
    assert_eq!(part.text, card.text);
    assert_eq!(part.plain_text, card.text);
    assert_eq!(part.format, PartFormat::Plain);
}

#[tokio::test]
async fn activity_indicators_default_to_no_ops() {
    let adapter = TextOnlyAdapter;
    let key = ConversationKey {
        channel_id: ChannelId::new("test"),
        bot_id: BotId::parse("pa").unwrap(),
        target_kind: TargetKind::Direct,
        target_id: PeerId::new("peer"),
        thread_id: None,
    };
    adapter.activity_start(&key).await;
    adapter.activity_stop(&key).await;
}
