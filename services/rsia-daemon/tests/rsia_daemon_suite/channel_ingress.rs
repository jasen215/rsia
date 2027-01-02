//! Inbound admission, deduplication, session mapping, and the reply brakes
//! (spec 110 §4.1 and AC-1, AC-2, AC-13, AC-14, AC-15, AC-30).
//!
//! Every test drives the real `IngressService` over a real data root and turn
//! runtime. A started turn never finishes here (no channel event loop calls
//! `turn_finished`), so assertions poll for the durable effect instead of
//! awaiting quiescence.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use rsia_channel::{ChannelError, IngestOutcome, RejectReason};
use rsia_core::EventStore;
use rsia_daemon::channel::queues::PEER_CAPACITY;
use rsia_protocol::SessionEvent;
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;

/// One quick scripted answer; the ingress tests only need a turn to start.
fn turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn turns(count: usize) -> Vec<ScriptedTurn> {
    (0..count).map(|_| turn()).collect()
}

#[tokio::test]
async fn unpaired_private_message_replies_with_a_code_and_creates_no_turn() {
    let harness = IngressHarness::new(turns(2));
    let event = harness.text_event("pa", "alice", "hello", "evt-1");

    let outcome = harness.ingest(event).await.expect("the event is admitted");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));

    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1, "exactly one reply");
    assert!(
        bodies[0].contains("Pairing code"),
        "the reply carries a pairing code: {}",
        bodies[0]
    );

    let (session, outcome) = harness.inbound_row("evt-1").expect("one inbound row");
    assert_eq!(session, None, "an unpaired event names no session");
    assert_eq!(outcome, "unpaired");

    assert_eq!(harness.turn_start_count(), 0, "no turn was started");
    assert_eq!(harness.all_sessions().len(), 1, "no session was created");
}

#[tokio::test]
async fn unpaired_peer_receives_the_pairing_code_without_a_turn_end() {
    let harness = IngressHarness::new(turns(2));
    let worker = harness.spawn_outbox_worker("pa");
    let event = harness.text_event("pa", "alice", "hello", "evt-1");

    let outcome = harness.ingest(event).await.expect("the event is admitted");
    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Unpaired));

    // No turn ended and the test never wakes the worker: the enqueue itself
    // must make the pairing code reach the adapter.
    harness
        .wait_until_within(
            std::time::Duration::from_secs(2),
            "the pairing code is delivered",
            || harness.outbox_statuses() == vec!["delivered".to_string()],
        )
        .await;
    worker.abort();

    let sends = harness.adapter.sends();
    assert_eq!(sends.len(), 1, "exactly one reply was sent");
    assert!(
        sends[0].contains("Pairing code"),
        "the sent reply carries a pairing code: {}",
        sends[0]
    );
}

#[tokio::test]
async fn duplicate_external_id_creates_one_turn_and_one_inbound_row() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    let event = harness.text_event("pa", "alice", "hello", "evt-2");

    let first = harness
        .ingest(event.clone())
        .await
        .expect("first is admitted");
    let session = match first {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the first event was not accepted: {other:?}"),
    };

    let second = harness.ingest(event).await.expect("second is a duplicate");
    assert_eq!(second, IngestOutcome::Duplicate);

    harness
        .wait_until("the turn starts", || {
            harness
                .fixture
                .store
                .read_from(session, 0, 4096)
                .expect("read the session log")
                .iter()
                .any(|event| matches!(event.event, SessionEvent::TurnStart { .. }))
        })
        .await;

    assert_eq!(harness.turn_start_count(), 1, "one turn, not two");
    assert_eq!(harness.inbound_count("evt-2"), 1, "one dedup row");
}

#[tokio::test]
async fn non_direct_message_is_rejected_and_silent() {
    let harness = IngressHarness::new(turns(2));
    let mut event = harness.text_event("pa", "alice", "hello", "evt-3");
    event.target_kind = None;
    event.target_id = rsia_protocol::PeerId::new("oc_group");

    let outcome = harness.ingest(event).await.expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotDirect));
    assert!(harness.outbox_bodies().is_empty(), "no reply is sent");

    let log = harness.wait_for_log("channel.inbound.not_direct").await;
    assert_eq!(
        log.matches("channel.inbound.not_direct").count(),
        1,
        "exactly one log line"
    );

    let (session, outcome) = harness.inbound_row("evt-3").expect("one inbound row");
    assert_eq!(session, None);
    assert_eq!(outcome, "not_direct");
}

#[tokio::test]
async fn non_direct_media_is_rejected_without_a_media_reply() {
    let harness = IngressHarness::new(turns(2));
    let mut event = harness.event("pa", "alice", None, false, "evt-3b");
    event.target_kind = None;
    event.target_id = rsia_protocol::PeerId::new("oc_group");
    let outcome = harness.ingest(event).await.expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotDirect));
    assert!(
        harness.outbox_bodies().is_empty(),
        "a group image gets no unsupported-media reply"
    );
}

#[tokio::test]
async fn an_unknown_chat_type_is_rejected_without_side_effects() {
    let harness = IngressHarness::new(turns(1));
    let mut event = harness.text_event("pa", "alice", "hello", "evt-unknown-kind");
    event.target_kind = None;

    let outcome = harness.ingest(event).await.expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::NotDirect));
    assert!(harness.outbox_bodies().is_empty(), "no reply is sent");
    assert_eq!(harness.turn_start_count(), 0, "no turn is started");
    let key = harness.key("pa", "alice");
    assert!(
        harness
            .index()
            .channel_conversation(&key)
            .expect("the conversation read succeeds")
            .is_none(),
        "the dedup placeholder never becomes a conversation"
    );
    let (session, outcome) = harness
        .inbound_row("evt-unknown-kind")
        .expect("one inbound row");
    assert_eq!(session, None);
    assert_eq!(outcome, "not_direct");
}

#[tokio::test]
async fn two_bots_route_to_their_own_agent_and_workspace() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    harness.bind("work", "bobby");

    let pa_session = accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "hi", "evt-4a"))
            .await,
    );
    let work_session = accepted_session(
        harness
            .ingest(harness.text_event("work", "bobby", "hi", "evt-4b"))
            .await,
    );

    assert_ne!(pa_session, work_session, "each bot owns its own session");

    let pa = harness.binding_of(pa_session);
    let work = harness.binding_of(work_session);
    assert_eq!(pa.agent_id, harness.target("pa").agent_id);
    assert_eq!(pa.workspace_id, harness.target("pa").workspace_id);
    assert_eq!(work.agent_id, harness.target("work").agent_id);
    assert_eq!(work.workspace_id, harness.target("work").workspace_id);
    assert_ne!(pa.workspace_id, work.workspace_id);
}

#[tokio::test]
async fn same_peer_messages_share_one_session_and_new_switches() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");

    let first = accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "one", "evt-5a"))
            .await,
    );
    let second = accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "two", "evt-5b"))
            .await,
    );
    assert_eq!(first, second, "one peer talks to one session");

    let switched = harness
        .service
        .execute_command(
            rsia_daemon::channel::commands::ControlCommand::New,
            &harness.key("pa", "alice"),
            None,
        )
        .await
        .expect("new runs")
        .expect("new creates a session");

    assert_ne!(switched, first, "the conversation moved");
    let conversation = harness.conversation("pa", "alice").expect("the row");
    assert_eq!(conversation.session_id, switched);
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body.contains(&switched.to_string().chars().take(8).collect::<String>())),
        "the reply names the new short session id"
    );
    assert_eq!(
        harness.session_status(first),
        Some(rsia_core::domain::SessionStatus::Active),
        "the old session is still readable"
    );
}

#[tokio::test]
async fn queue_full_rejects_and_replies_at_most_every_30s() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    let key = harness.key("pa", "alice");

    // The first message starts the running turn; wait for the drain to take it
    // so the pending count below is deterministic.
    accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "first", "evt-6-0"))
            .await,
    );
    harness
        .wait_until("the drain takes the first turn", || {
            harness.service.queues().running(&key).is_some()
        })
        .await;

    let mut accepted = 1;
    loop {
        let outcome = harness
            .ingest(harness.text_event("pa", "alice", "more", &format!("evt-6-{accepted}")))
            .await
            .expect("every event is decided");
        match outcome {
            IngestOutcome::Accepted { .. } => accepted += 1,
            IngestOutcome::Rejected(RejectReason::QueueFull) => break,
            other => panic!("unexpected outcome {other:?}"),
        }
        assert!(accepted <= PEER_CAPACITY + 2, "the queue never overflows");
    }

    assert_eq!(
        accepted, PEER_CAPACITY,
        "one running turn plus eight pending turns"
    );
    assert_eq!(harness.service.queues().pending(&key), PEER_CAPACITY - 1);
    assert_eq!(harness.service.queues().capacity(), PEER_CAPACITY);

    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1, "the first overflow replied once");
    assert!(bodies[0].contains("Still processing the previous message"));

    // A second overflow inside 30 seconds adds no second reply.
    let again = harness
        .ingest(harness.text_event("pa", "alice", "more", "evt-6-again"))
        .await
        .expect("the event is decided");
    assert_eq!(again, IngestOutcome::Rejected(RejectReason::QueueFull));
    assert_eq!(harness.outbox_bodies().len(), 1, "the reply is throttled");
    assert_eq!(
        harness.inbound_row("evt-6-again").map(|row| row.1),
        Some("queue_full".to_string())
    );
}

#[tokio::test]
async fn ingest_write_failure_returns_err_so_no_ack() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    harness
        .fixture
        .index
        .with_connection(|conn| conn.execute_batch("DROP TABLE channel_inbound"))
        .expect("break the inbound table");

    let outcome = harness
        .ingest(harness.text_event("pa", "alice", "hello", "evt-7"))
        .await;

    assert!(
        matches!(outcome, Err(ChannelError::Transport(_))),
        "a write failure must not acknowledge: {outcome:?}"
    );
    assert!(harness.outbox_bodies().is_empty(), "no reply");
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert!(harness.conversation("pa", "alice").is_none(), "no session");
}

#[tokio::test]
async fn oversize_text_is_rejected_and_acked() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    let text = "a".repeat(32 * 1024 + 1);

    let outcome = harness
        .ingest(harness.text_event("pa", "alice", &text, "evt-8"))
        .await
        .expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::TooLarge));
    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("The message is too long"));
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert_eq!(
        harness.inbound_row("evt-8").map(|row| row.1),
        Some("too_large".to_string())
    );
}

#[tokio::test]
async fn media_message_is_rejected_and_acked() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");
    let event = harness.event("pa", "alice", None, true, "evt-9");

    let outcome = harness.ingest(event).await.expect("the event is decided");

    assert_eq!(
        outcome,
        IngestOutcome::Rejected(RejectReason::UnsupportedMedia)
    );
    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("This kind of message is not supported yet"));
    assert_eq!(harness.turn_start_count(), 0, "no turn");
    assert_eq!(
        harness.inbound_row("evt-9").map(|row| row.1),
        Some("unsupported_media".to_string())
    );
}

#[tokio::test]
async fn frozen_binding_is_rejected_and_replies() {
    let harness = IngressHarness::new(turns(2));
    harness.bind_status("pa", "alice", rsia_protocol::BindingStatus::Frozen);

    let outcome = harness
        .ingest(harness.text_event("pa", "alice", "hello", "evt-10a"))
        .await
        .expect("the event is decided");

    assert_eq!(outcome, IngestOutcome::Rejected(RejectReason::Frozen));
    let bodies = harness.outbox_bodies();
    assert_eq!(bodies.len(), 1);
    assert!(bodies[0].contains("The channel is paused"));
    assert_eq!(harness.turn_start_count(), 0, "no turn");

    // A second message within ten minutes is rejected without another reply.
    let again = harness
        .ingest(harness.text_event("pa", "alice", "hello", "evt-10b"))
        .await
        .expect("the event is decided");
    assert_eq!(again, IngestOutcome::Rejected(RejectReason::Frozen));
    assert_eq!(harness.outbox_bodies().len(), 1, "the reply is throttled");
}

#[tokio::test]
async fn archived_session_is_replaced() {
    let harness = IngressHarness::new(turns(2));
    harness.bind("pa", "alice");

    let old = accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "one", "evt-11a"))
            .await,
    );
    // The drain starts the turn and records it; only then is archiving a pure
    // registry operation with no start in flight.
    harness
        .wait_until("the first turn is recorded", || {
            harness
                .conversation("pa", "alice")
                .and_then(|row| row.last_turn_id)
                .is_some()
        })
        .await;
    harness
        .fixture
        .registry
        .archive_session(old)
        .expect("archive the old session");

    let new = accepted_session(
        harness
            .ingest(harness.text_event("pa", "alice", "two", "evt-11b"))
            .await,
    );

    assert_ne!(new, old, "an archived session is not reused");
    let conversation = harness.conversation("pa", "alice").expect("the row");
    assert_eq!(
        conversation.session_id, new,
        "the row moved to the new session"
    );
    assert_eq!(
        harness.session_status(old),
        Some(rsia_core::domain::SessionStatus::Archived)
    );
}

fn accepted_session(outcome: Result<IngestOutcome, ChannelError>) -> rsia_protocol::SessionId {
    match outcome.expect("the event is decided") {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("the event was not accepted: {other:?}"),
    }
}
