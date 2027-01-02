//! Group admission, the mention gate, member handling, and topic session
//! mapping (spec 110.2 §3.5 rules 6-12 and §4.1).
//!
//! Every test drives the real `IngressService`; a started turn never finishes
//! (no channel event loop calls `turn_finished`), so assertions poll for the
//! durable effect.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rsia_channel::{ChannelError, InboundEvent, IngestOutcome, RejectReason};
use rsia_core::EventStore;
use rsia_core::turn::Clock;
use rsia_daemon::channel::addressing::is_addressed;
use rsia_protocol::{
    BindingStatus, BotId, ChannelId, PeerId, SESSION_MODEL_KIND, SessionEvent, SessionId,
    TargetKind, ThreadId, Timestamp,
};
use rsia_storage::channel::ChannelPendingMessageRow;
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;
use support::method_fixture::ALIAS_CONFIG;

const START: i64 = 1_793_232_000_000;

/// A clock the command throttle reads and a test advances by hand.
struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    fn new(now: i64) -> Self {
        Self {
            now: AtomicI64::new(now),
        }
    }

    fn advance(&self, millis: i64) {
        self.now.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.now.load(Ordering::SeqCst))
    }
}

fn turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn turns(count: usize) -> Vec<ScriptedTurn> {
    (0..count).map(|_| turn()).collect()
}

fn session_model_events(harness: &IngressHarness, session: SessionId) -> Vec<serde_json::Value> {
    harness
        .fixture
        .store
        .read_from(session, 0, 4096)
        .expect("read the session log")
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. } if kind == SESSION_MODEL_KIND => {
                Some(payload)
            }
            _ => None,
        })
        .collect()
}

fn all_session_model_events(harness: &IngressHarness) -> Vec<serde_json::Value> {
    harness
        .all_sessions()
        .into_iter()
        .flat_map(|session| session_model_events(harness, session))
        .collect()
}

fn publish(harness: &IngressHarness, document: &str) {
    harness
        .fixture
        .runtime
        .config
        .apply(rsia_daemon::ConfigApplyRequest {
            generation: None,
            dry_run: false,
            content: Some(document.to_owned()),
            expected_version: None,
        })
        .expect("the publication applies");
}

fn base_event(text: Option<&str>) -> InboundEvent {
    InboundEvent {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        external_id: "evt".to_string(),
        platform_message_id: "om_evt".to_string(),
        sender_id: PeerId::new("alice"),
        sender_name: Some("Alice".to_string()),
        target_kind: Some(TargetKind::Group),
        target_id: PeerId::new("oc_group"),
        target_label: Some("Team".to_string()),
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

fn anchored(target: &str) -> impl Fn(&str) -> Result<bool, ChannelError> + '_ {
    move |id| Ok(id == target)
}

fn never(_: &str) -> Result<bool, ChannelError> {
    Ok(false)
}

// ---------------------------------------------------------------------------
// The five rule 7 tests.
// ---------------------------------------------------------------------------

#[test]
fn mentions_bot_addresses_even_without_other_evidence() {
    let mut event = base_event(Some("hi"));
    event.mentions_bot = true;
    assert!(
        is_addressed(&event, false, false, never).expect("the gate decides"),
        "a mention needs no other evidence"
    );
}

#[test]
fn replying_to_a_bot_outbox_message_addresses() {
    let mut event = base_event(Some("hi"));
    event.parent_message_id = Some("om_bot".to_string());
    assert!(
        is_addressed(&event, false, false, anchored("om_bot")).expect("the gate decides"),
        "a reply to the bot's own message addresses"
    );
    assert!(
        !is_addressed(&event, false, false, anchored("om_other")).expect("the gate decides"),
        "a reply to someone else does not"
    );
}

#[test]
fn a_topic_root_owned_by_the_bot_addresses_in_a_topic_group() {
    let mut event = base_event(Some("hi"));
    event.thread_id = Some(ThreadId::new("th_1"));
    event.root_message_id = Some("om_root".to_string());
    assert!(
        is_addressed(&event, false, false, anchored("om_root")).expect("the gate decides"),
        "a topic root the bot opened addresses, without a Normal binding"
    );

    // A plain group's root id is not topic evidence.
    event.thread_id = None;
    assert!(
        !is_addressed(&event, true, true, anchored("om_root")).expect("the gate decides"),
        "a plain group root is only a reply chain"
    );
}

#[test]
fn a_known_control_command_addresses_but_an_unknown_slash_does_not() {
    assert!(is_addressed(&base_event(Some("/stop")), false, false, never).expect("decided"));
    assert!(is_addressed(&base_event(Some("/new")), false, false, never).expect("decided"));
    assert!(is_addressed(&base_event(Some("/model")), false, false, never).expect("decided"));
    assert!(
        is_addressed(&base_event(Some("/model fast")), false, false, never).expect("decided"),
        "a one-token /model addresses too"
    );
    assert!(
        is_addressed(&base_event(Some("/approve a1b2")), false, false, never).expect("decided")
    );
    assert!(
        !is_addressed(&base_event(Some("@helper /status")), false, false, never).expect("decided"),
        "a mention of someone else is not removed: the message is for them"
    );
    assert!(
        is_addressed(&base_event(Some(" /status")), false, false, never).expect("decided"),
        "the adapter leaves the bot's own mention as leading whitespace"
    );
    assert!(!is_addressed(&base_event(Some("/deploy now")), false, false, never).expect("decided"));
    assert!(!is_addressed(&base_event(Some("/stopx")), false, false, never).expect("decided"));
}

#[test]
fn an_established_topic_conversation_addresses_but_a_frozen_one_does_not() {
    let mut event = base_event(Some("hello"));
    event.thread_id = Some(ThreadId::new("th_1"));
    assert!(
        is_addressed(&event, true, true, never).expect("decided"),
        "an existing topic under a Normal binding is a continuing conversation"
    );
    assert!(
        !is_addressed(&event, false, true, never).expect("decided"),
        "a frozen binding must not keep the topic open"
    );
    assert!(
        !is_addressed(&event, true, false, never).expect("decided"),
        "a topic with no conversation row is not established"
    );

    event.thread_id = None;
    assert!(
        !is_addressed(&event, true, true, never).expect("decided"),
        "a plain group has no continuing-topic rule"
    );
}

// ---------------------------------------------------------------------------
// Group admission.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn addressed_group_creates_one_turn() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let event = harness.group_text_event(
        "pa",
        "oc_group",
        "alice",
        "set a reminder for me",
        "evt-g1",
        None,
    );
    let outcome = harness.ingest(event).await.expect("the event is admitted");
    let session = match outcome {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("group mention was not accepted: {other:?}"),
    };

    harness
        .wait_until("the group turn starts", || harness.turn_start_count() == 1)
        .await;

    let key = harness.group_key("pa", "oc_group", None);
    let conversation = harness
        .conversation_for(&key)
        .expect("the group conversation exists");
    assert_eq!(conversation.session_id, session);
    assert_eq!(
        harness.scope_row(session),
        Some(("read_only".to_string(), Some("shared".to_string()))),
        "the binding's posture is frozen on the session"
    );

    harness
        .wait_until("the attributed body is written", || {
            harness
                .session_user_texts(session)
                .iter()
                .any(|text| text.starts_with("[Alice] set a reminder for me"))
        })
        .await;
}

#[tokio::test]
async fn unaddressed_member_message_enters_backlog_only() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let mut event = harness.group_text_event(
        "pa",
        "oc_group",
        "alice",
        "what time do we leave tomorrow?",
        "evt-g2",
        None,
    );
    event.mentions_bot = false;

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotAddressed));

    assert_eq!(harness.pending_count(binding, None), 1, "one backlog row");
    assert_eq!(
        harness.pending_bodies(binding, None),
        vec!["what time do we leave tomorrow?".to_string()]
    );
    assert!(harness.outbox_bodies().is_empty(), "no reply");
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert_eq!(harness.group_pending_count("pa"), 0, "no pending request");
    assert_eq!(
        harness.member_state(binding, "alice").as_deref(),
        Some("active")
    );
}

#[tokio::test]
async fn unbound_group_mention_writes_pending_without_reply() {
    let harness = IngressHarness::new(turns(2));
    let event = harness.group_text_event("pa", "oc_new", "alice", "are you there", "evt-g3", None);

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));

    assert_eq!(harness.group_pending_count("pa"), 1, "one group pending");
    let (requester, label, target) = harness
        .newest_group_pending("pa")
        .expect("the pending row exists");
    assert_eq!(requester, "alice", "the sender is the requester");
    assert_eq!(label.as_deref(), Some("Team"));
    assert_eq!(target.as_deref(), Some("oc_new"));
    assert!(
        harness.outbox_bodies().is_empty(),
        "an unbound group gets no reply"
    );
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn stranger_mention_records_a_candidate() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);

    let event = harness.group_text_event(
        "pa",
        "oc_group",
        "mallory",
        "hello everyone",
        "evt-g4",
        None,
    );
    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotMember));

    assert_eq!(
        harness.member_state(binding, "mallory").as_deref(),
        Some("candidate")
    );
    assert!(harness.outbox_bodies().is_empty(), "silent");
    assert_eq!(harness.turn_start_count(), 0);
    assert_eq!(harness.group_pending_count("pa"), 0);
}

#[tokio::test]
async fn self_loop_writes_the_dedup_row() {
    let harness = IngressHarness::new(turns(2));
    let mut event = harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-g5", None);
    event.sender_is_bot = true;

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::SelfLoop));

    let (session, outcome) = harness.inbound_row("evt-g5").expect("one inbound row");
    assert_eq!(session, None);
    assert_eq!(outcome, "self_loop");
    assert_eq!(harness.inbound_count("evt-g5"), 1);
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn identity_unknown_is_audited_separately() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    let mut event = harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-g6", None);
    event.bot_identity_known = false;

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Rejected(RejectReason::IdentityUnknown)
    );

    let (_, outcome) = harness.inbound_row("evt-g6").expect("one inbound row");
    assert_eq!(outcome, "identity_unknown", "not the not_addressed bucket");
    assert!(harness.outbox_bodies().is_empty());
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn two_topics_do_not_share_a_session() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let first = harness
        .ingest(harness.group_text_event(
            "pa",
            "oc_group",
            "alice",
            "topic one",
            "evt-g7a",
            Some("th_1"),
        ))
        .await
        .expect("the first topic is admitted");
    let second = harness
        .ingest(harness.group_text_event(
            "pa",
            "oc_group",
            "alice",
            "topic two",
            "evt-g7b",
            Some("th_2"),
        ))
        .await
        .expect("the second topic is admitted");

    let (
        IngestOutcome::Accepted {
            session_id: first_session,
            ..
        },
        IngestOutcome::Accepted {
            session_id: second_session,
            ..
        },
    ) = (first, second)
    else {
        panic!("both topics must start a turn");
    };
    assert_ne!(
        first_session, second_session,
        "topics own separate sessions"
    );

    let first_key = harness.group_key("pa", "oc_group", Some("th_1"));
    let second_key = harness.group_key("pa", "oc_group", Some("th_2"));
    assert_eq!(
        harness
            .conversation_for(&first_key)
            .expect("the first conversation")
            .session_id,
        first_session
    );
    assert_eq!(
        harness
            .conversation_for(&second_key)
            .expect("the second conversation")
            .session_id,
        second_session
    );

    harness
        .wait_until("both turns start", || harness.turn_start_count() == 2)
        .await;
}

#[tokio::test]
async fn group_photo_from_stranger_is_silent() {
    let harness = IngressHarness::new(turns(2));
    let _binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);

    let mut event = harness.group_text_event("pa", "oc_group", "mallory", "", "evt-g8", None);
    event.text = None;
    event.mentions_bot = false;

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotAddressed));
    assert!(harness.outbox_bodies().is_empty(), "no media reply");
    assert_eq!(
        harness.member_state(_binding, "mallory"),
        None,
        "no candidate"
    );
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn bound_group_media_mention_gets_one_media_reply() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let mut event = harness.group_text_event("pa", "oc_group", "alice", "", "evt-g9", None);
    event.text = None;

    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Rejected(RejectReason::UnsupportedMedia)
    );

    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1, "exactly one media reply");
    assert_eq!(bodies[0], "This kind of message is not supported yet");
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn duplicate_after_new_does_not_reuse_the_old_session() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let first = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "first line", "evt-g10", None))
        .await
        .expect("the first message is admitted");
    let old_session = match first {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the first message was not accepted: {other:?}"),
    };

    let new = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "/new", "evt-g10-new", None))
        .await
        .expect("/new runs");
    let new_session = match new {
        IngestOutcome::Command {
            session_id: Some(session_id),
        } => session_id,
        other => panic!("/new did not create a session: {other:?}"),
    };
    assert_ne!(old_session, new_session);

    let duplicate = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "first line", "evt-g10", None))
        .await
        .expect("the redelivery is absorbed");
    assert_eq!(duplicate, IngestOutcome::Duplicate);

    let key = harness.group_key("pa", "oc_group", None);
    assert_eq!(
        harness
            .conversation_for(&key)
            .expect("the conversation remains")
            .session_id,
        new_session,
        "the duplicate did not resurrect the old session"
    );
    assert_eq!(harness.scope_count(old_session), 1);
    assert_eq!(
        harness.scope_count(new_session),
        1,
        "a new scope row per session"
    );
}

#[tokio::test]
async fn origin_is_channel_group() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-g11", None))
        .await
        .expect("the event is admitted");
    let session = match outcome {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the group message was not accepted: {other:?}"),
    };

    assert_eq!(
        harness.session_origin(session).as_deref(),
        Some("channel-group"),
        "the group origin is recorded on the session header"
    );
    assert_eq!(harness.scope_count(session), 1);
}

/// The queue item keeps the pending rows until the drain takes it.
#[tokio::test]
async fn the_backlog_survives_enqueue() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness.add_member(binding, "bob", Some("Bob"));

    let mut quiet =
        harness.group_text_event("pa", "oc_group", "bob", "8 o'clock", "evt-g12a", None);
    quiet.mentions_bot = false;
    harness
        .ingest(quiet)
        .await
        .expect("the backlog row is stored");

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "let's go", "evt-g12b", None))
        .await
        .expect("the addressed message is admitted");
    assert!(matches!(outcome, IngestOutcome::Accepted { .. }));

    // The drain deletes after dequeue, not at enqueue. Poll for the turn to
    // start and then allow the drain's own delete.
    harness
        .wait_until("the backlogged turn starts", || {
            harness.turn_start_count() == 1
        })
        .await;
    harness
        .wait_until_within(
            Duration::from_secs(1),
            "the drain deletes the backlog",
            || harness.pending_count(binding, None) == 0,
        )
        .await;

    let session = match outcome {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        _ => unreachable!("checked above"),
    };
    harness
        .wait_until("the attributed body is written", || {
            harness
                .session_user_texts(session)
                .iter()
                .any(|text| text.starts_with("[Alice] let's go"))
        })
        .await;
    assert!(
        harness
            .session_user_texts(session)
            .iter()
            .all(|text| !text.starts_with("[Bob]")),
        "the backlog never enters session history"
    );
}

#[tokio::test]
async fn a_deleted_binding_never_creates_a_group_pending() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Deleted);
    harness.add_member(binding, "alice", Some("Alice"));

    let event = harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-del", None);
    let outcome = harness.ingest(event).await.expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));
    assert_eq!(
        harness.group_pending_count("pa"),
        0,
        "a deleted binding is silent, not a new request"
    );
    assert!(harness.outbox_bodies().is_empty(), "no reply");
    assert_eq!(harness.turn_start_count(), 0);
}

#[tokio::test]
async fn a_non_owner_new_does_not_switch_the_session() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness.add_member(binding, "bob", Some("Bob"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let first = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-own1", None))
        .await
        .expect("the owner's message is admitted");
    let session = match first {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the owner's message was not accepted: {other:?}"),
    };

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/new", "evt-own2", None))
        .await
        .expect("/new is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Command {
            session_id: Some(session)
        },
        "a non-Owner command names the current session and changes nothing"
    );

    let key = harness.group_key("pa", "oc_group", None);
    assert_eq!(
        harness
            .conversation_for(&key)
            .expect("the conversation remains")
            .session_id,
        session,
        "the session did not switch"
    );
    assert_eq!(harness.scope_count(session), 1);
    assert_eq!(
        harness.outbox_bodies(),
        vec!["Only the Owner can run this command in a group"]
    );
}

#[tokio::test]
async fn a_non_owner_status_is_only_the_hint() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "bob", Some("Bob"));

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/status", "evt-status", None))
        .await
        .expect("/status is decided");
    assert_eq!(outcome, IngestOutcome::Command { session_id: None });

    let bodies = harness.outbox_bodies();
    assert_eq!(
        bodies,
        vec!["Only the Owner can run this command in a group"]
    );
    assert!(
        bodies.iter().all(|body| !body.contains("session")),
        "no status facts leak to a non-Owner"
    );
    assert_eq!(harness.all_sessions().len(), 1, "no session was created");
}

#[tokio::test]
async fn a_mentioned_command_executes() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let first = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-m1", None))
        .await
        .expect("the first message is admitted");
    let old_session = match first {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the first message was not accepted: {other:?}"),
    };

    // The adapter removes the bot's own mention before the daemon sees the
    // text, so the ingress receives the mention flag and the bare command.
    let command = harness.group_text_event("pa", "oc_group", "alice", "/new", "evt-m2", None);
    let outcome = harness.ingest(command).await.expect("the command runs");
    let new_session = match outcome {
        IngestOutcome::Command {
            session_id: Some(session_id),
        } => session_id,
        other => panic!("the mentioned command did not execute: {other:?}"),
    };
    assert_ne!(old_session, new_session);
}

#[tokio::test]
async fn a_command_after_another_members_mention_is_not_addressed() {
    let harness = IngressHarness::new(turns(1));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    // `@bob /new` is addressed to bob, not to the bot. The adapter leaves the
    // mention in place because it is not the bot's own.
    let mut event = harness.group_text_event(
        "pa",
        "oc_group",
        "alice",
        "@bob /new",
        "evt-other-mention",
        None,
    );
    event.mentions_bot = false;
    let outcome = harness.ingest(event).await.expect("the event is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Rejected(RejectReason::NotAddressed),
        "a command for another member must not execute"
    );
    assert!(
        harness
            .conversation_for(&harness.group_key("pa", "oc_group", None))
            .is_none(),
        "/new did not create or switch a session"
    );
}

#[tokio::test]
async fn the_group_notice_is_throttled_to_once_per_minute() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    let mut first = harness.group_text_event("pa", "oc_group", "alice", "", "evt-media1", None);
    first.text = None;
    let mut second = harness.group_text_event("pa", "oc_group", "alice", "", "evt-media2", None);
    second.text = None;

    harness.ingest(first).await.expect("the first media event");
    harness
        .ingest(second)
        .await
        .expect("the second media event");

    assert_eq!(
        harness.outbox_bodies(),
        vec!["This kind of message is not supported yet"],
        "the second notice waits for the interval"
    );
}

#[tokio::test]
async fn the_backlog_caps_at_fifty_rows() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));

    for index in 1..=51 {
        let mut event = harness.group_text_event(
            "pa",
            "oc_group",
            "alice",
            &format!("m{index}"),
            &format!("evt-cap{index}"),
            None,
        );
        event.mentions_bot = false;
        harness
            .ingest(event)
            .await
            .expect("the backlog row is stored");
    }

    assert_eq!(harness.pending_count(binding, None), 50);
    let bodies = harness.pending_bodies(binding, None);
    assert_eq!(
        bodies.first().map(String::as_str),
        Some("m2"),
        "oldest evicted"
    );
    assert_eq!(bodies.last().map(String::as_str), Some("m51"));
}

#[tokio::test]
async fn the_backlog_ttl_is_thirty_minutes() {
    let harness = IngressHarness::new(turns(2));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    let key = harness.group_key("pa", "oc_group", None);
    harness
        .index()
        .channel_pending_insert(
            &ChannelPendingMessageRow {
                binding_id: binding,
                thread_id: None,
                platform_message_id: "om_old".to_string(),
                sender_id: PeerId::new("alice"),
                sender_label: "Alice".to_string(),
                body: "old".to_string(),
                received_at: Timestamp::from_millis(START),
            },
            50,
        )
        .expect("insert the pending row");

    let inside = harness
        .index()
        .channel_pending_for(
            &key,
            binding,
            Timestamp::from_millis(START + 29 * 60 * 1000),
            30 * 60 * 1000,
        )
        .expect("read the pending rows");
    assert_eq!(inside.len(), 1, "29 minutes is inside the TTL");

    let expired = harness
        .index()
        .channel_pending_for(
            &key,
            binding,
            Timestamp::from_millis(START + 31 * 60 * 1000),
            30 * 60 * 1000,
        )
        .expect("read the pending rows");
    assert!(expired.is_empty(), "31 minutes is outside the TTL");
}

#[tokio::test]
async fn a_non_owner_model_is_only_the_hint() {
    let clock = Arc::new(ManualClock::new(START));
    let harness = IngressHarness::new_with_clock(turns(2), Arc::clone(&clock) as Arc<dyn Clock>);
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness.add_member(binding, "bob", Some("Bob"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let list = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/model", "evt-hint1", None))
        .await
        .expect("/model is decided");
    assert_eq!(list, IngestOutcome::Command { session_id: None });

    // The hint is throttled per conversation; a later command is due again.
    clock.advance(61_000);
    let switch = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/model fast", "evt-hint2", None))
        .await
        .expect("/model fast is decided");
    assert_eq!(switch, IngestOutcome::Command { session_id: None });

    assert_eq!(
        harness.outbox_bodies(),
        vec![
            "Only the Owner can run this command in a group",
            "Only the Owner can run this command in a group",
        ],
        "neither the list nor the switch leaks to a non-Owner"
    );
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert!(
        all_session_model_events(&harness).is_empty(),
        "a non-Owner command writes no event"
    );
}

#[tokio::test]
async fn an_owner_model_switches_the_group_session() {
    let harness = IngressHarness::new(turns(4));
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");
    publish(&harness, ALIAS_CONFIG);

    let first = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "hi", "evt-model1", None))
        .await
        .expect("the group message is admitted");
    let session = match first {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the group message was not accepted: {other:?}"),
    };

    // No `@` mention: the command word alone addresses the bot.
    let mut command =
        harness.group_text_event("pa", "oc_group", "alice", "/model fast", "evt-model2", None);
    command.mentions_bot = false;
    let outcome = harness.ingest(command).await.expect("/model fast runs");
    assert_eq!(
        outcome,
        IngestOutcome::Command {
            session_id: Some(session)
        }
    );

    assert_eq!(
        session_model_events(&harness, session),
        vec![serde_json::json!({ "provider_id": "test", "model": "m2" })],
        "the group session records the concrete pair"
    );
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body == "Model test/m2 (session override)\nApplies to the next turn."),
        "the Owner receives the switch receipt"
    );
}
