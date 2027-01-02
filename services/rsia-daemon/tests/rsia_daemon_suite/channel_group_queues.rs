//! Queue fairness across the topics of one binding (spec 110.2 §3.5).
//!
//! Turns are queued per conversation but dispatched per binding: every topic of
//! a group shares two slots, and a freed slot grants the conversation that has
//! waited longest. These tests drive the real ingress and queue with a scripted
//! provider; a turn ends only when the test reports its `TurnEnd`, so the test
//! controls every slot release.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::Duration;

use rsia_channel::{IngestOutcome, RejectReason};
use rsia_core::turn::{Clock, SystemClock};
use rsia_daemon::channel::queues::{PENDING_CAPACITY, QUEUED_NOTICE};
use rsia_protocol::{BindingStatus, ConversationKey, SessionId, Timestamp, TurnId};
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;

/// A clock the test advances by hand, for the reply throttles.
struct ManualClock {
    millis: AtomicI64,
}

impl ManualClock {
    fn new(millis: i64) -> Arc<Self> {
        Arc::new(Self {
            millis: AtomicI64::new(millis),
        })
    }

    fn advance(&self, millis: i64) {
        self.millis.fetch_add(millis, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now(&self) -> Timestamp {
        Timestamp::from_millis(self.millis.load(Ordering::SeqCst))
    }
}

/// A scripted answer. The runtime completes it, but the queue only advances
/// when the test reports the turn's `TurnEnd`, so the test owns every slot
/// release even though the session is free again.
fn quick_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn accepted(outcome: IngestOutcome) -> (SessionId, TurnId) {
    match outcome {
        IngestOutcome::Accepted {
            session_id,
            turn_id,
        } => (session_id, turn_id),
        other => panic!("expected an accepted turn, got {other:?}"),
    }
}

/// How many queued notices one conversation's outbox holds.
fn notices_for(harness: &IngressHarness, key: &ConversationKey) -> usize {
    let thread = key
        .thread_id
        .as_ref()
        .map(ToString::to_string)
        .unwrap_or_default();
    let count: i64 = harness
        .index()
        .with_connection(|conn| {
            conn.query_row(
                "SELECT COUNT(*) FROM channel_outbox \
                 WHERE channel_id = ?1 AND bot_id = ?2 AND target_kind = ?3 \
                 AND target_id = ?4 AND thread_id = ?5 AND body = ?6",
                rusqlite::params![
                    key.channel_id.as_str(),
                    key.bot_id.as_str(),
                    key.target_kind.as_str(),
                    key.target_id.as_str(),
                    thread,
                    QUEUED_NOTICE
                ],
                |row| row.get(0),
            )
        })
        .expect("count the queued notices");
    usize::try_from(count).expect("a non-negative count")
}

/// Build a bound group with one active speaker and return the binding id.
fn bound_group(harness: &IngressHarness) -> rsia_protocol::BindingId {
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    binding
}

async fn queued_turn(
    harness: &IngressHarness,
    thread: &str,
    text: &str,
    external_id: &str,
) -> IngestOutcome {
    accepted_event(harness, thread, text, external_id).await
}

async fn accepted_event(
    harness: &IngressHarness,
    thread: &str,
    text: &str,
    external_id: &str,
) -> IngestOutcome {
    harness
        .ingest(harness.group_text_event(
            "pa",
            "oc_group",
            "alice",
            text,
            external_id,
            Some(thread),
        ))
        .await
        .expect("the event is decided")
}

#[tokio::test]
async fn two_topics_share_two_binding_slots_and_round_robin() {
    let harness = IngressHarness::new(vec![
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
    ]);
    let _binding = bound_group(&harness);

    let first = harness.group_key("pa", "oc_group", Some("th_1"));
    let second = harness.group_key("pa", "oc_group", Some("th_2"));
    let third = harness.group_key("pa", "oc_group", Some("th_3"));

    let (_, first_turn) = accepted(queued_turn(&harness, "th_1", "one", "evt-q-1").await);
    let (_, second_turn) = accepted(queued_turn(&harness, "th_2", "two", "evt-q-2").await);

    // Two topics of one binding run together: the binding has two slots.
    harness
        .wait_until("the first topic runs", || {
            harness.service.queues().running(&first) == Some(first_turn)
        })
        .await;
    harness
        .wait_until("the second topic runs", || {
            harness.service.queues().running(&second) == Some(second_turn)
        })
        .await;

    // Both slots are busy, so three more messages merely queue.
    let (_, first_next) = accepted(queued_turn(&harness, "th_1", "one continued", "evt-q-3").await);
    let (_, second_next) =
        accepted(queued_turn(&harness, "th_2", "two continued", "evt-q-4").await);
    let (_, third_turn) = accepted(queued_turn(&harness, "th_3", "three", "evt-q-5").await);

    assert_eq!(harness.service.queues().pending(&first), 1);
    assert_eq!(harness.service.queues().pending(&second), 1);
    assert_eq!(harness.service.queues().pending(&third), 1);
    assert_eq!(harness.service.queues().running(&third), None);

    // Releasing a slot grants the never-served topic, not either busy topic's
    // next message.
    harness.service.queues().finished(&first, first_turn);
    harness
        .wait_until("the third topic takes the freed slot", || {
            harness.service.queues().running(&third) == Some(third_turn)
        })
        .await;
    assert_eq!(
        harness.service.queues().running(&first),
        None,
        "the first topic's next message still waits"
    );
    assert_eq!(harness.service.queues().pending(&first), 1);
    assert_eq!(
        harness.service.queues().running(&second),
        Some(second_turn),
        "the second topic still holds its slot"
    );

    // The next release goes to the first topic, which has waited longer than
    // the second topic's queued message.
    harness.service.queues().finished(&second, second_turn);
    harness
        .wait_until("the first topic takes the next freed slot", || {
            harness.service.queues().running(&first) == Some(first_next)
        })
        .await;
    assert_eq!(
        harness.service.queues().running(&second),
        None,
        "the second topic's next message waits its turn"
    );
    assert_eq!(harness.service.queues().pending(&second), 1);
    let _ = second_next;
}

#[tokio::test]
async fn a_released_slot_goes_to_the_longest_waiting_conversation() {
    let harness = IngressHarness::new(vec![
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
        quick_turn(),
    ]);
    let _binding = bound_group(&harness);

    let first = harness.group_key("pa", "oc_group", Some("th_1"));
    let second = harness.group_key("pa", "oc_group", Some("th_2"));
    let third = harness.group_key("pa", "oc_group", Some("th_3"));
    let fourth = harness.group_key("pa", "oc_group", Some("th_4"));

    // First serve the two topics that will later wait: their grant order is
    // recorded now, oldest first.
    let (_, first_turn) = accepted(queued_turn(&harness, "th_1", "one", "evt-w-1").await);
    let (_, second_turn) = accepted(queued_turn(&harness, "th_2", "two", "evt-w-2").await);
    harness
        .wait_until("the first topic runs", || {
            harness.service.queues().running(&first) == Some(first_turn)
        })
        .await;
    harness
        .wait_until("the second topic runs", || {
            harness.service.queues().running(&second) == Some(second_turn)
        })
        .await;
    harness.service.queues().finished(&first, first_turn);
    harness.service.queues().finished(&second, second_turn);
    harness
        .wait_until("both topics are idle", || {
            harness.service.queues().running(&first).is_none()
                && harness.service.queues().running(&second).is_none()
        })
        .await;

    // Two other topics now hold both binding slots.
    let (_, third_turn) = accepted(queued_turn(&harness, "th_3", "three", "evt-w-5").await);
    let (_, fourth_turn) = accepted(queued_turn(&harness, "th_4", "four", "evt-w-6").await);
    harness
        .wait_until("the third topic runs", || {
            harness.service.queues().running(&third) == Some(third_turn)
        })
        .await;
    harness
        .wait_until("the fourth topic runs", || {
            harness.service.queues().running(&fourth) == Some(fourth_turn)
        })
        .await;

    // Both earlier topics queue a new message while no slot is free.
    let (_, first_next) = accepted(queued_turn(&harness, "th_1", "one continued", "evt-w-3").await);
    let (_, second_next) =
        accepted(queued_turn(&harness, "th_2", "two continued", "evt-w-4").await);
    assert_eq!(harness.service.queues().pending(&first), 1);
    assert_eq!(harness.service.queues().pending(&second), 1);
    assert_eq!(harness.service.queues().running(&first), None);
    assert_eq!(harness.service.queues().running(&second), None);

    // The first topic was granted a slot before the second, so it has waited
    // longest and wins the slot the fourth topic releases.
    harness.service.queues().finished(&fourth, fourth_turn);
    harness
        .wait_until("the longest-waiting topic wins the slot", || {
            harness.service.queues().running(&first) == Some(first_next)
        })
        .await;
    assert_eq!(
        harness.service.queues().running(&second),
        None,
        "the second topic's next message keeps waiting"
    );
    assert_eq!(harness.service.queues().pending(&second), 1);
    assert_eq!(harness.service.queues().pending(&first), 0);
    let _ = second_next;
}

#[tokio::test(start_paused = true)]
async fn a_turn_waiting_sixty_seconds_gets_one_queued_notice() {
    let harness = IngressHarness::new(vec![quick_turn(), quick_turn()]);
    let _binding = bound_group(&harness);
    let key = harness.group_key("pa", "oc_group", Some("th_1"));

    let (_, running) = accepted(queued_turn(&harness, "th_1", "one", "evt-n-1").await);
    harness
        .wait_until("the first turn runs", || {
            harness.service.queues().running(&key) == Some(running)
        })
        .await;

    // Wait 50 seconds: the queued turn is still waiting and nothing is said.
    accepted(queued_turn(&harness, "th_1", "two", "evt-n-2").await);
    tokio::time::sleep(Duration::from_secs(50)).await;
    assert!(
        !harness
            .outbox_bodies()
            .iter()
            .any(|body| body == QUEUED_NOTICE),
        "no notice before sixty seconds"
    );

    // At sixty seconds exactly one notice is enqueued for the waiting turn.
    tokio::time::sleep(Duration::from_secs(12)).await;
    let notices = harness
        .outbox_bodies()
        .into_iter()
        .filter(|body| body == QUEUED_NOTICE)
        .count();
    assert_eq!(notices, 1, "one notice for the waiting turn");

    // Much later the timer has still fired once; the turn itself is not lost.
    tokio::time::sleep(Duration::from_secs(600)).await;
    let notices = harness
        .outbox_bodies()
        .into_iter()
        .filter(|body| body == QUEUED_NOTICE)
        .count();
    assert_eq!(
        notices, 1,
        "the queued notice is sent at most once per turn"
    );
    assert_eq!(
        harness.service.queues().pending(&key),
        1,
        "the turn is kept"
    );
    assert_eq!(harness.service.queues().running(&key), Some(running));
}

#[tokio::test(start_paused = true)]
async fn the_queued_notice_is_throttled_per_conversation() {
    let clock = ManualClock::new(SystemClock.now().as_millis());
    let harness = IngressHarness::new_with_clock(
        vec![
            quick_turn(),
            quick_turn(),
            quick_turn(),
            quick_turn(),
            quick_turn(),
            quick_turn(),
        ],
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let _binding = bound_group(&harness);
    let first = harness.group_key("pa", "oc_group", Some("th_1"));
    let second = harness.group_key("pa", "oc_group", Some("th_2"));

    // Both binding slots are busy: the first topic in its own conversation and
    // the second topic in another.
    let (_, first_turn) = accepted(queued_turn(&harness, "th_1", "one", "evt-c-1").await);
    let (_, second_turn) = accepted(queued_turn(&harness, "th_2", "two", "evt-c-2").await);
    harness
        .wait_until("the first topic runs", || {
            harness.service.queues().running(&first) == Some(first_turn)
        })
        .await;
    harness
        .wait_until("the second topic runs", || {
            harness.service.queues().running(&second) == Some(second_turn)
        })
        .await;

    // Two turns wait behind the first conversation's running turn, one behind
    // the second's.
    accepted(queued_turn(&harness, "th_1", "one continued", "evt-c-3").await);
    accepted(queued_turn(&harness, "th_1", "one continued two", "evt-c-4").await);
    accepted(queued_turn(&harness, "th_2", "two continued", "evt-c-5").await);
    assert_eq!(harness.service.queues().pending(&first), 2);
    assert_eq!(harness.service.queues().pending(&second), 1);

    // Past the first sixty-second window each conversation has been told once,
    // not once per waiting message.
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert_eq!(
        notices_for(&harness, &first),
        1,
        "one notice for two waiting turns in one conversation"
    );
    assert_eq!(
        notices_for(&harness, &second),
        1,
        "another conversation keeps its own notice"
    );

    // The throttled second turn in the first conversation gets its notice in
    // the next window; the second conversation has nothing left to say.
    clock.advance(61 * 1000);
    tokio::time::sleep(Duration::from_secs(70)).await;
    assert_eq!(notices_for(&harness, &first), 2);
    assert_eq!(notices_for(&harness, &second), 1);
    assert_eq!(
        harness.service.queues().pending(&first),
        2,
        "nothing dropped"
    );
}

#[tokio::test]
async fn a_full_conversation_replies_once_per_thirty_seconds() {
    let clock = ManualClock::new(SystemClock.now().as_millis());
    let harness = IngressHarness::new_with_clock(
        vec![quick_turn(), quick_turn()],
        Arc::clone(&clock) as Arc<dyn Clock>,
    );
    let _binding = bound_group(&harness);
    let key = harness.group_key("pa", "oc_group", Some("th_1"));

    let (_, running) = accepted(queued_turn(&harness, "th_1", "one", "evt-f-0").await);
    harness
        .wait_until("the first turn runs", || {
            harness.service.queues().running(&key) == Some(running)
        })
        .await;

    for position in 0..PENDING_CAPACITY {
        accepted(queued_turn(&harness, "th_1", "more", &format!("evt-f-{}", position + 1)).await);
    }
    assert_eq!(
        harness.service.queues().pending(&key),
        PENDING_CAPACITY,
        "the queue is full"
    );

    let overflow = queued_turn(&harness, "th_1", "overflow", "evt-f-overflow").await;
    assert_eq!(overflow, IngestOutcome::Rejected(RejectReason::QueueFull));
    let bodies = harness.outbox_bodies();
    assert_eq!(
        bodies
            .iter()
            .filter(|body| body.as_str() == "Still processing the previous message")
            .count(),
        1,
        "the first overflow replies once"
    );

    // Inside thirty seconds another overflow is silent.
    let again = queued_turn(&harness, "th_1", "overflow", "evt-f-again").await;
    assert_eq!(again, IngestOutcome::Rejected(RejectReason::QueueFull));

    // After thirty seconds the reply is due again.
    clock.advance(31 * 1000);
    let later = queued_turn(&harness, "th_1", "overflow", "evt-f-later").await;
    assert_eq!(later, IngestOutcome::Rejected(RejectReason::QueueFull));

    let bodies = harness.outbox_bodies();
    assert_eq!(
        bodies
            .iter()
            .filter(|body| body.as_str() == "Still processing the previous message")
            .count(),
        2,
        "one reply per thirty-second window"
    );
    assert_eq!(
        harness.inbound_row("evt-f-again").map(|row| row.1),
        Some("queue_full".to_string())
    );
}

/// AC-2 through the queue: each turn's reply anchors on the message that
/// triggered it, even when a second message waits behind the first.
#[tokio::test]
async fn each_turns_reply_anchor_is_its_own_trigger() {
    let harness = IngressHarness::new(vec![quick_turn(), quick_turn()]);
    let _binding = bound_group(&harness);
    let key = harness.group_key("pa", "oc_group", Some("th_1"));

    let (_, first_turn) = accepted(queued_turn(&harness, "th_1", "one", "evt-anchor-1").await);
    harness
        .wait_until("the first turn runs", || {
            harness.service.queues().running(&key) == Some(first_turn)
        })
        .await;
    assert_eq!(
        harness
            .service
            .queues()
            .turn_reply_anchor(first_turn)
            .as_deref(),
        Some("om_evt-anchor-1")
    );

    // The second message is still only queued, but its anchor is already known.
    let (_, second_turn) = accepted(queued_turn(&harness, "th_1", "two", "evt-anchor-2").await);
    assert_eq!(
        harness
            .service
            .queues()
            .turn_reply_anchor(second_turn)
            .as_deref(),
        Some("om_evt-anchor-2"),
        "a queued turn already owns its anchor"
    );

    harness.service.queues().finished(&key, first_turn);
    harness
        .wait_until("the second turn takes the slot", || {
            harness.service.queues().running(&key) == Some(second_turn)
        })
        .await;
    assert_eq!(
        harness
            .service
            .queues()
            .turn_reply_anchor(second_turn)
            .as_deref(),
        Some("om_evt-anchor-2"),
        "the running turn keeps its own anchor, not the session's last inbound"
    );
}
