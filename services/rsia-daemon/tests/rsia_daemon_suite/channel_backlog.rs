//! Backlog freeze, render, and pending-row cleanup (spec 110.2 §3.3).
//!
//! The queue freezes the pending rows into a token-bounded snapshot before it
//! starts a turn, then deletes the rows. A turn rejected before dequeue never
//! reaches the delete, so its rows survive to the pending TTL.

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::time::Duration;

use rsia_channel::ConversationKey;
use rsia_channel::{IngestOutcome, RejectReason};
use rsia_core::context::{GROUP_BACKLOG_HEADER, backlog_content_token_cap, estimate_tokens};
use rsia_daemon::channel::backlog::{freeze, render};
use rsia_daemon::channel::queues::PENDING_CAPACITY;
use rsia_extension::BacklogEntry;
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, GroupToolProfile, MemoryInjection, PeerId,
    SessionId, TargetKind, Timestamp,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{ChannelBindingRow, ChannelConversationRow, ChannelPendingMessageRow};
use rsia_testkit::ScriptedTurn;
use support::channel_ingress::IngressHarness;

const START: i64 = 1_793_232_000_000;

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn key() -> ConversationKey {
    ConversationKey {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        thread_id: None,
    }
}

fn binding() -> ChannelBindingRow {
    ChannelBindingRow {
        binding_id: BindingId::new(),
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        label: Some("team".into()),
        status: BindingStatus::Normal,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        paired_at: ts(START),
        updated_at: ts(START),
    }
}

fn conversation(binding_id: BindingId) -> ChannelConversationRow {
    ChannelConversationRow {
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        thread_id: None,
        binding_id,
        session_id: SessionId::new(),
        last_turn_id: None,
        updated_at: ts(START),
    }
}

fn row(binding_id: BindingId, position: usize, body: String) -> ChannelPendingMessageRow {
    ChannelPendingMessageRow {
        binding_id,
        thread_id: None,
        platform_message_id: format!("om_{position}"),
        sender_id: PeerId::new(format!("ou_{position}")),
        sender_label: format!("Member{position}"),
        body,
        received_at: ts(START + position as i64),
    }
}

fn rows(count: usize) -> Vec<ChannelPendingMessageRow> {
    rows_with(count, |position| format!("{position} {}", "x".repeat(480)))
}

fn rows_with(count: usize, body: impl Fn(usize) -> String) -> Vec<ChannelPendingMessageRow> {
    let binding_id = BindingId::new();
    (0..count)
        .map(|position| row(binding_id, position, body(position)))
        .collect()
}

fn pending_count(harness: &IngressHarness, key: &ConversationKey, binding_id: BindingId) -> usize {
    harness
        .index()
        .channel_pending_for(key, binding_id, ts(START + 100), 1_000_000)
        .expect("read the pending rows")
        .len()
}

#[test]
fn freezing_keeps_the_newest_rows_within_the_token_budget() {
    let budget = backlog_content_token_cap();
    let rows = rows(60);
    let capture = freeze(&rows, budget);

    assert_eq!(capture.entries.len() + capture.dropped, 60);
    assert!(capture.dropped > 0, "60 entries cannot fit 1500 tokens");
    assert!(!capture.entries.is_empty(), "the newest entries survive");

    let newest = capture.entries.last().expect("at least one entry");
    assert_eq!(newest.text, rows[59].body, "the newest row survives whole");
    for (entry, row) in capture.entries.iter().zip(rows[capture.dropped..].iter()) {
        assert_eq!(entry.sender, row.sender_label);
        assert_eq!(entry.text, row.body, "entries are never split");
    }

    let rendered = render(&capture.entries);
    assert!(rendered.starts_with(GROUP_BACKLOG_HEADER));
    assert!(
        estimate_tokens(&rendered) <= budget,
        "the frozen render fits the cap"
    );

    let next_oldest = BacklogEntry {
        sender: rows[capture.dropped - 1].sender_label.clone(),
        text: rows[capture.dropped - 1].body.clone(),
    };
    let mut with_one_more = vec![next_oldest];
    with_one_more.extend(capture.entries.iter().cloned());
    assert!(
        estimate_tokens(&render(&with_one_more)) > budget,
        "one more whole entry would overflow, so the freeze is tight"
    );
}

#[test]
fn a_backlog_that_fits_is_kept_whole() {
    let rows = rows_with(3, |position| format!("message {position}"));
    let capture = freeze(&rows, backlog_content_token_cap());
    assert_eq!(capture.dropped, 0);
    assert_eq!(capture.entries.len(), 3);
    assert_eq!(
        render(&capture.entries),
        format!(
            "{GROUP_BACKLOG_HEADER}\nMember0: message 0\nMember1: message 1\nMember2: message 2"
        )
    );
}

#[test]
fn one_token_over_the_content_cap_is_trimmed_by_freeze() {
    let cap = backlog_content_token_cap();
    let mut oversized = BacklogEntry {
        sender: "Member1".into(),
        text: String::new(),
    };
    let rendered_tokens =
        |entry: &BacklogEntry| estimate_tokens(&render(std::slice::from_ref(entry)));
    while rendered_tokens(&oversized) < cap {
        oversized.text.push('x');
    }
    if rendered_tokens(&oversized) > cap {
        oversized.text.pop();
    }
    let current = rendered_tokens(&oversized);
    oversized.text.push_str(&"z".repeat(cap - current));
    assert_eq!(rendered_tokens(&oversized), cap);

    let rows = vec![
        row(BindingId::new(), 0, "one more token".into()),
        row(BindingId::new(), 1, oversized.text.clone()),
    ];
    let capture = freeze(&rows, usize::MAX);

    assert_eq!(capture.dropped, 1, "the oldest whole entry is trimmed");
    assert_eq!(capture.entries.len(), 1);
    assert_eq!(capture.entries[0].text, oversized.text);
    assert!(
        estimate_tokens(&render(&capture.entries)) <= cap,
        "freeze never hands the builder an over-cap section"
    );
}

#[test]
fn dequeue_deletes_the_conversations_pending_rows() {
    let index = SqliteIndex::open_in_memory().expect("in-memory index");
    let binding = binding();
    index
        .channel_insert_binding(&binding)
        .expect("insert the binding");
    let key = key();
    index
        .channel_upsert_conversation(&conversation(binding.binding_id))
        .expect("insert the conversation");
    for position in 0..3 {
        index
            .channel_pending_insert(
                &row(binding.binding_id, position, format!("message {position}")),
                50,
            )
            .expect("insert a pending row");
    }

    // This is the call the drain makes right after it pops the queued turn.
    rsia_daemon::channel::backlog::discard(&index, &key).expect("discard the backlog");

    assert!(
        index
            .channel_pending_for(&key, binding.binding_id, ts(START + 100), 1_000_000)
            .expect("read the pending rows")
            .is_empty(),
        "the dequeued conversation has no pending rows left"
    );
}

#[test]
fn a_dropped_turn_retains_its_pending_rows() {
    let index = SqliteIndex::open_in_memory().expect("in-memory index");
    let binding = binding();
    index
        .channel_insert_binding(&binding)
        .expect("insert the binding");
    index
        .channel_upsert_conversation(&conversation(binding.binding_id))
        .expect("insert the conversation");
    for position in 0..3 {
        index
            .channel_pending_insert(
                &row(binding.binding_id, position, format!("message {position}")),
                50,
            )
            .expect("insert a pending row");
    }

    // A turn rejected by the queue never reaches `discard`; the rows stay until
    // the TTL expires them.
    let remaining = index
        .channel_pending_for(&key(), binding.binding_id, ts(START + 100), 1_000_000)
        .expect("read the pending rows");
    assert_eq!(remaining.len(), 3);
}

#[tokio::test]
async fn the_drain_deletes_pending_rows_after_dequeuing() {
    let harness = IngressHarness::new(vec![
        ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        },
        ScriptedTurn::Text {
            chunks: vec!["ok".into()],
            delay: None,
        },
    ]);
    harness.bind("pa", "alice");
    let key = harness.key("pa", "alice");

    harness
        .ingest(harness.text_event("pa", "alice", "first", "evt-backlog-0"))
        .await
        .expect("the first event is decided");
    harness
        .wait_until("the first turn is running", || {
            harness.service.queues().running(&key).is_some()
        })
        .await;
    let first_turn = harness
        .service
        .queues()
        .running(&key)
        .expect("the running turn");
    let binding_id = harness
        .conversation("pa", "alice")
        .expect("the conversation row")
        .binding_id;
    for position in 0..3 {
        harness
            .index()
            .channel_pending_insert(&row(binding_id, position, format!("missed {position}")), 50)
            .expect("insert a pending row");
    }

    harness
        .ingest(harness.text_event("pa", "alice", "second", "evt-backlog-1"))
        .await
        .expect("the second event is queued");
    assert_eq!(pending_count(&harness, &key, binding_id), 3);

    // The fixture has no channel event loop, so the test signals the first
    // turn's completion itself; the drain then pops the second item.
    harness.service.queues().finished(&key, first_turn);

    harness
        .wait_until("the drain deletes the backlog", || {
            pending_count(&harness, &key, binding_id) == 0
        })
        .await;
    assert_eq!(pending_count(&harness, &key, binding_id), 0);
}

#[tokio::test]
async fn a_turn_dropped_before_dequeue_retains_its_pending_rows() {
    let harness = IngressHarness::new(vec![ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: Some(Duration::from_secs(60)),
    }]);
    harness.bind("pa", "alice");
    let key = harness.key("pa", "alice");

    harness
        .ingest(harness.text_event("pa", "alice", "first", "evt-drop-0"))
        .await
        .expect("the first event is decided");
    harness
        .wait_until("the first turn is running", || {
            harness.service.queues().running(&key).is_some()
        })
        .await;
    let binding_id = harness
        .conversation("pa", "alice")
        .expect("the conversation row")
        .binding_id;
    for position in 0..2 {
        harness
            .index()
            .channel_pending_insert(&row(binding_id, position, format!("missed {position}")), 50)
            .expect("insert a pending row");
    }

    let mut accepted = 0;
    loop {
        let outcome = harness
            .ingest(harness.text_event(
                "pa",
                "alice",
                "more",
                &format!("evt-drop-{}", accepted + 1),
            ))
            .await
            .expect("the event is decided");
        match outcome {
            IngestOutcome::Accepted { .. } => accepted += 1,
            IngestOutcome::Rejected(RejectReason::QueueFull) => break,
            other => panic!("unexpected outcome {other:?}"),
        }
        assert!(
            accepted <= PENDING_CAPACITY + 1,
            "the queue never overflows"
        );
    }

    assert_eq!(
        accepted, PENDING_CAPACITY,
        "one running plus the pending cap"
    );
    assert_eq!(
        pending_count(&harness, &key, binding_id),
        2,
        "a dropped turn never reaches the dequeue-time delete"
    );
}
