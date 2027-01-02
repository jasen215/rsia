#![allow(dead_code, unused_imports)]
//! The channel repository: migration 0008 and the seven-table read/write seam.

use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelHealth, ChannelId, ChannelPhase, ConversationKey,
    GroupToolProfile, MemoryInjection, PartId, PeerId, SessionId, TargetKind, Timestamp, TurnId,
};
use rsia_storage::channel::{
    ChannelBindingRow, ChannelInboundRow, ChannelOutboxRow, ChannelStateRow, InboundOutcome,
    OutboundFormat, OutboundLane, OutboundStatus,
};
use rsia_storage::{SCHEMA_VERSION, SqliteIndex};

const HOUR_MS: i64 = 60 * 60 * 1000;
const DAY_MS: i64 = 24 * HOUR_MS;

fn channel() -> ChannelId {
    ChannelId::new("feishu")
}

fn bot() -> BotId {
    BotId::new("pa")
}

fn peer() -> PeerId {
    PeerId::new("ou_alice")
}

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn table_exists(index: &SqliteIndex, name: &str) -> bool {
    index.with_connection(|conn| {
        conn.query_row(
            "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [name],
            |_| Ok(()),
        )
        .is_ok()
    })
}

fn binding(binding_id: BindingId, status: BindingStatus) -> ChannelBindingRow {
    ChannelBindingRow {
        binding_id,
        channel_id: channel(),
        bot_id: bot(),
        target_kind: TargetKind::Direct,
        target_id: peer(),
        label: None,
        status,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        paired_at: ts(1_000),
        updated_at: ts(1_000),
    }
}

fn inbound(external_id: &str, received_at: Timestamp) -> ChannelInboundRow {
    ChannelInboundRow {
        channel_id: channel(),
        bot_id: bot(),
        external_id: external_id.to_string(),
        sender_id: peer(),
        target_kind: TargetKind::Direct,
        target_id: peer(),
        thread_id: None,
        platform_message_id: format!("om_{external_id}"),
        session_id: None,
        received_at,
        outcome: InboundOutcome::Pending,
    }
}

fn outbox(
    part_no: u32,
    turn_id: Option<TurnId>,
    lane: OutboundLane,
    status: OutboundStatus,
    created_at: Timestamp,
) -> ChannelOutboxRow {
    ChannelOutboxRow {
        part_id: PartId::new(),
        channel_id: channel(),
        bot_id: bot(),
        target_kind: TargetKind::Direct,
        target_id: peer(),
        thread_id: None,
        turn_id,
        part_no,
        body: format!("body {part_no}"),
        plain_body: None,
        format: OutboundFormat::Plain,
        status,
        lane,
        attempts: 0,
        next_attempt_at: None,
        platform_message_id: None,
        reply_to: None,
        created_at,
        updated_at: created_at,
    }
}

#[test]
fn migration_0008_creates_seven_tables_and_the_schema_reaches_the_current_version() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(index.schema_version().unwrap(), SCHEMA_VERSION);
    for table in [
        "channel_bindings",
        "channel_pairing",
        "channel_conversations",
        "channel_inbound",
        "channel_outbox",
        "channel_state",
        "channel_reactions",
    ] {
        assert!(table_exists(&index, table), "{table}");
    }
}

#[test]
fn binding_unique_per_channel_bot_peer() {
    let index = SqliteIndex::open_in_memory().unwrap();
    index
        .channel_insert_binding(&binding(BindingId::new(), BindingStatus::Normal))
        .unwrap();
    let second = index.channel_insert_binding(&binding(BindingId::new(), BindingStatus::Normal));
    assert!(second.is_err());
}

#[test]
fn inbound_dedup_key_is_unique() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let first = index
        .channel_inbound_insert(&inbound("evt_1", ts(1_000)))
        .unwrap();
    let second = index
        .channel_inbound_insert(&inbound("evt_1", ts(2_000)))
        .unwrap();
    assert!(first);
    assert!(!second);
}

#[test]
fn outbox_part_order_is_unique_per_turn() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    let first = outbox(
        1,
        Some(turn),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    index
        .channel_outbox_insert_all(std::slice::from_ref(&first))
        .unwrap();
    let mut duplicate = first.clone();
    duplicate.part_id = PartId::new();
    duplicate.body = "duplicate".into();
    assert!(
        index
            .channel_outbox_insert_all(std::slice::from_ref(&duplicate))
            .is_err()
    );

    let first_null = outbox(
        1,
        None,
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    let second_null = outbox(
        1,
        None,
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    index
        .channel_outbox_insert_all(&[first_null, second_null])
        .unwrap();
}

#[test]
fn claim_next_outbox_never_returns_a_later_part_first() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    index
        .channel_outbox_insert_all(&[outbox(
            2,
            Some(turn),
            OutboundLane::Interactive,
            OutboundStatus::Pending,
            ts(1_000),
        )])
        .unwrap();
    index
        .channel_outbox_insert_all(&[outbox(
            1,
            Some(turn),
            OutboundLane::Interactive,
            OutboundStatus::Pending,
            ts(1_000),
        )])
        .unwrap();

    let claimed = index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.part_no, 1);
    assert_eq!(claimed.status, OutboundStatus::Attempting);
    assert_eq!(claimed.attempts, 1);
}

#[test]
fn claim_interactive_before_background() {
    let index = SqliteIndex::open_in_memory().unwrap();
    index
        .channel_outbox_insert_all(&[outbox(
            1,
            None,
            OutboundLane::Background,
            OutboundStatus::Pending,
            ts(1_000),
        )])
        .unwrap();
    index
        .channel_outbox_insert_all(&[outbox(
            1,
            Some(TurnId::new()),
            OutboundLane::Interactive,
            OutboundStatus::Pending,
            ts(2_000),
        )])
        .unwrap();

    let first = index
        .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(first.lane, OutboundLane::Interactive);

    assert!(
        index
            .channel_outbox_claim(&channel(), &bot(), ts(3_000), 1, 1)
            .unwrap()
            .is_none(),
        "a full background slot must not claim another row"
    );

    let second = index
        .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.lane, OutboundLane::Background);
}

#[test]
fn retention_deletes_only_terminal_rows_older_than_seven_days() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let now = 1_000_000;
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(now),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Delivered,
                ts(now),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Failed,
                ts(now),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Abandoned,
                ts(now),
            ),
        ])
        .unwrap();

    let deleted = index
        .channel_outbox_prune(ts(now + 8 * DAY_MS), 2_000)
        .unwrap();
    assert_eq!(deleted, 3);
    assert_eq!(
        index
            .channel_outbox_pending_count(&channel(), &bot())
            .unwrap(),
        1
    );
}

#[test]
fn inbound_retention_keeps_24h_and_ten_thousand() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let now = 1_000_000_000;
    index
        .channel_inbound_insert(&inbound("old", ts(now - 25 * HOUR_MS)))
        .unwrap();
    index
        .channel_inbound_insert(&inbound("fresh", ts(now)))
        .unwrap();
    assert_eq!(
        index
            .channel_inbound_prune(&channel(), ts(now), 10_000)
            .unwrap(),
        1
    );

    for step in 0..4 {
        index
            .channel_inbound_insert(&inbound(&format!("cap_{step}"), ts(now + step + 1)))
            .unwrap();
    }
    let deleted = index.channel_inbound_prune(&channel(), ts(now), 3).unwrap();
    assert_eq!(deleted, 2, "the cap keeps the three newest rows");
    let remaining = index.with_connection(|conn| {
        conn.query_row("SELECT COUNT(*) FROM channel_inbound", [], |row| {
            row.get::<_, i64>(0)
        })
        .unwrap()
    });
    assert_eq!(remaining, 3);
}

#[test]
fn attempting_rows_recover_with_prefix_once() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(1_000),
            ),
            outbox(
                2,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(1_000),
            ),
        ])
        .unwrap();

    let recovered = index.channel_outbox_recover_attempting(ts(2_000)).unwrap();
    assert_eq!(recovered, 2);

    let (prefixes, attempting) = index.with_connection(|conn| {
        let prefixes = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox WHERE turn_id = ?1 AND part_no = 0",
                [turn.to_string()],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let attempting = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox WHERE status = 'attempting'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        (prefixes, attempting)
    });
    assert_eq!(prefixes, 1);
    assert_eq!(attempting, 0);

    let recovered_again = index.channel_outbox_recover_attempting(ts(3_000)).unwrap();
    assert_eq!(recovered_again, 0);
    let prefixes = index.with_connection(|conn| {
        conn.query_row(
            "SELECT COUNT(*) FROM channel_outbox WHERE turn_id = ?1 AND part_no = 0",
            [turn.to_string()],
            |row| row.get::<_, i64>(0),
        )
        .unwrap()
    });
    assert_eq!(prefixes, 1);
}

#[test]
fn recovered_prefix_is_claimed_before_the_original_part() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(1_000),
            ),
            outbox(
                2,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(1_000),
            ),
        ])
        .unwrap();

    index.channel_outbox_recover_attempting(ts(2_000)).unwrap();
    let first = index
        .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(first.part_no, 0);
    assert_eq!(
        first.body,
        rsia_storage::channel::ATTEMPTING_RECOVERY_PREFIX
    );

    assert!(
        index
            .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
            .unwrap()
            .is_none(),
        "the in-flight prefix serializes the turn"
    );
    index
        .channel_outbox_delivered(first.part_id, "om_prefix", ts(3_000))
        .unwrap();
    let second = index
        .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(second.part_no, 1);
}

#[test]
fn claimed_row_keeps_its_own_reply_to() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let first = TurnId::new();
    let second = TurnId::new();
    let mut older = outbox(
        1,
        Some(first),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    older.reply_to = Some("om_older".into());
    let mut newer = outbox(
        1,
        Some(second),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(2_000),
    );
    newer.reply_to = Some("om_newer".into());
    index
        .channel_outbox_insert_all(&[older.clone(), newer])
        .unwrap();

    let claimed = index
        .channel_outbox_claim(&channel(), &bot(), ts(3_000), 0, 1)
        .unwrap()
        .unwrap();
    assert_eq!(claimed.part_id, older.part_id);
    assert_eq!(claimed.reply_to.as_deref(), Some("om_older"));
}

#[test]
fn outbox_cap_deletes_only_the_oldest_terminal_rows() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let now = 1_000_000;
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Delivered,
                ts(now + 100),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Failed,
                ts(now + 200),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Delivered,
                ts(now + 300),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Abandoned,
                ts(now + 400),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(now + 500),
            ),
            outbox(
                1,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(now + 600),
            ),
        ])
        .unwrap();

    let deleted = index.channel_outbox_prune(ts(now), 4).unwrap();
    assert_eq!(deleted, 2);
    let counts = index.with_connection(|conn| {
        let pending = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox WHERE status = 'pending'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let attempting = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox WHERE status = 'attempting'",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        let terminal = conn
            .query_row(
                "SELECT COUNT(*) FROM channel_outbox \
                 WHERE status IN ('delivered', 'failed', 'abandoned')",
                [],
                |row| row.get::<_, i64>(0),
            )
            .unwrap();
        (pending, attempting, terminal)
    });
    assert_eq!(counts, (1, 1, 2));
}

#[test]
fn state_round_trips_and_touches_update_timestamps() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let row = ChannelStateRow {
        channel_id: channel(),
        bot_id: bot(),
        cursor: Some("cursor-1".into()),
        health: ChannelHealth::Healthy,
        phase: Some(ChannelPhase::Listening),
        degraded_reason: None,
        last_inbound_at: None,
        last_outbound_at: None,
        reconnect_attempts: 2,
        app_identity: Some("feishu:cli_1".into()),
        agent_id: None,
        workspace_id: None,
    };
    index.channel_upsert_state(&row).unwrap();
    let stored = index.channel_state(&channel(), &bot()).unwrap().unwrap();
    assert_eq!(stored.health, ChannelHealth::Healthy);
    assert_eq!(stored.phase, Some(ChannelPhase::Listening));
    assert_eq!(stored.reconnect_attempts, 2);

    index
        .channel_touch_inbound(&channel(), &bot(), ts(5_000))
        .unwrap();
    index
        .channel_touch_outbound(&channel(), &bot(), ts(6_000))
        .unwrap();
    let touched = index.channel_state(&channel(), &bot()).unwrap().unwrap();
    assert_eq!(touched.last_inbound_at, Some(ts(5_000)));
    assert_eq!(touched.last_outbound_at, Some(ts(6_000)));

    assert_eq!(index.channel_list_states().unwrap().len(), 1);
}

#[test]
fn conversation_and_binding_reads_resolve_the_peer() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding(BindingId::new(), BindingStatus::Normal);
    index.channel_insert_binding(&binding).unwrap();
    assert_eq!(
        index
            .channel_binding(&channel(), &bot(), TargetKind::Direct, &peer())
            .unwrap()
            .unwrap()
            .binding_id,
        binding.binding_id
    );
    assert_eq!(
        index
            .channel_binding_by_id(binding.binding_id)
            .unwrap()
            .unwrap()
            .target_id,
        peer()
    );

    let session = SessionId::new();
    index
        .channel_upsert_conversation(&rsia_storage::channel::ChannelConversationRow {
            channel_id: channel(),
            bot_id: bot(),
            target_kind: TargetKind::Direct,
            target_id: peer(),
            thread_id: None,
            binding_id: binding.binding_id,
            session_id: session,
            last_turn_id: None,
            updated_at: ts(2_000),
        })
        .unwrap();
    let key = ConversationKey {
        channel_id: channel(),
        bot_id: bot(),
        target_kind: TargetKind::Direct,
        target_id: peer(),
        thread_id: None,
    };
    let stored = index.channel_conversation(&key).unwrap().unwrap();
    assert_eq!(stored.session_id, session);
    assert_eq!(
        index
            .channel_conversation_by_session(session)
            .unwrap()
            .unwrap()
            .target_id,
        peer()
    );
    assert_eq!(
        index
            .channel_conversations_for_bot(&channel(), &bot())
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn claim_skips_a_part_while_an_earlier_part_of_the_same_turn_is_pending() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    let first = outbox(
        1,
        Some(turn),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    let second = outbox(
        2,
        Some(turn),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    index
        .channel_outbox_insert_all(&[first.clone(), second])
        .unwrap();
    index
        .channel_outbox_retry(first.part_id, ts(2_000), ts(1_000))
        .unwrap();

    assert!(
        index
            .channel_outbox_claim(&channel(), &bot(), ts(1_000), 0, 1)
            .unwrap()
            .is_none(),
        "part 2 must wait for part 1"
    );
    let claimed = index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap()
        .expect("part 1 is due");
    assert_eq!(claimed.part_no, 1);
}

#[test]
fn claim_skips_a_part_while_an_earlier_part_of_the_same_turn_is_attempting() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_000),
            ),
            outbox(
                2,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_000),
            ),
        ])
        .unwrap();

    let first = index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap()
        .expect("part 1");
    assert_eq!(first.part_no, 1);
    assert!(
        index
            .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
            .unwrap()
            .is_none(),
        "an in-flight part serializes its turn"
    );
}

#[test]
fn claim_ignores_the_ordering_rule_across_turns() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let old = TurnId::new();
    let new = TurnId::new();
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                Some(old),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_000),
            ),
            outbox(
                2,
                Some(old),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_000),
            ),
            outbox(
                1,
                Some(new),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_001),
            ),
        ])
        .unwrap();

    let first = index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap()
        .expect("a row");
    assert_eq!(first.part_no, 1);
    let next = index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap()
        .expect("the new turn is not blocked");
    assert_eq!(next.turn_id, Some(new));
}

#[test]
fn next_due_reports_the_earliest_future_pending_part() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert_eq!(
        index
            .channel_outbox_next_due(&channel(), &bot(), ts(1_000))
            .unwrap(),
        None
    );
    let first = outbox(
        1,
        Some(TurnId::new()),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    let second = outbox(
        1,
        Some(TurnId::new()),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    index
        .channel_outbox_insert_all(&[first.clone(), second.clone()])
        .unwrap();
    index
        .channel_outbox_retry(first.part_id, ts(3_000), ts(1_000))
        .unwrap();
    index
        .channel_outbox_retry(second.part_id, ts(1_500), ts(1_000))
        .unwrap();

    assert_eq!(
        index
            .channel_outbox_next_due(&channel(), &bot(), ts(1_000))
            .unwrap(),
        Some(ts(1_500))
    );
    assert_eq!(
        index
            .channel_outbox_next_due(&channel(), &bot(), ts(1_500))
            .unwrap(),
        Some(ts(3_000)),
        "only strictly future rows are reported"
    );
}

#[test]
fn conversations_for_target_returns_every_bot_newest_first() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let upsert = |bot_id: &str, target: &PeerId, updated_at: i64| {
        index
            .channel_upsert_conversation(&rsia_storage::channel::ChannelConversationRow {
                channel_id: channel(),
                bot_id: BotId::new(bot_id),
                target_kind: TargetKind::Direct,
                target_id: target.clone(),
                thread_id: None,
                binding_id: BindingId::new(),
                session_id: SessionId::new(),
                last_turn_id: None,
                updated_at: ts(updated_at),
            })
            .unwrap();
    };
    upsert("pa", &peer(), 2_000);
    upsert("pb", &peer(), 3_000);
    upsert("pa", &PeerId::new("ou_bob"), 4_000);

    let rows = index
        .channel_conversations_for_target(&channel(), &peer())
        .unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].bot_id, BotId::new("pb"));
    assert_eq!(rows[1].bot_id, BotId::new("pa"));
    assert_eq!(rows[0].updated_at, ts(3_000));
    assert_eq!(rows[1].updated_at, ts(2_000));
}

#[test]
fn outbox_part_reports_the_stored_format_and_delivery_id() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let mut row = outbox(
        1,
        None,
        OutboundLane::Interactive,
        OutboundStatus::Delivered,
        ts(1_000),
    );
    row.format = OutboundFormat::Card;
    row.platform_message_id = Some("om_card".into());
    let part = row.part_id;
    index
        .channel_outbox_insert_all(std::slice::from_ref(&row))
        .unwrap();

    let facts = index
        .channel_outbox_part(part)
        .unwrap()
        .expect("the row exists");
    assert_eq!(facts.format, OutboundFormat::Card);
    assert_eq!(facts.platform_message_id.as_deref(), Some("om_card"));
    assert!(index.channel_outbox_part(PartId::new()).unwrap().is_none());
}

#[test]
fn outbox_turn_has_unfinished_counts_pending_and_attempting_only() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
    for (part_no, status) in [
        OutboundStatus::Delivered,
        OutboundStatus::Failed,
        OutboundStatus::Abandoned,
    ]
    .into_iter()
    .enumerate()
    {
        index
            .channel_outbox_insert_all(&[outbox(
                u32::try_from(part_no).unwrap() + 1,
                Some(turn),
                OutboundLane::Interactive,
                status,
                ts(1_000),
            )])
            .unwrap();
        assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
    }
    let pending = outbox(
        4,
        Some(turn),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    let part = pending.part_id;
    index.channel_outbox_insert_all(&[pending]).unwrap();
    assert!(index.channel_outbox_turn_has_unfinished(turn).unwrap());
    index
        .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
        .unwrap();
    assert!(index.channel_outbox_turn_has_unfinished(turn).unwrap());
    index
        .channel_outbox_delivered(part, "om_done", ts(3_000))
        .unwrap();
    assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
}

#[test]
fn outbox_turn_has_unfinished_isolates_turn_ids_and_null_turns() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    let other = TurnId::new();
    index
        .channel_outbox_insert_all(&[
            outbox(
                1,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Delivered,
                ts(1_000),
            ),
            outbox(
                1,
                Some(other),
                OutboundLane::Interactive,
                OutboundStatus::Pending,
                ts(1_000),
            ),
            outbox(
                2,
                None,
                OutboundLane::Interactive,
                OutboundStatus::Attempting,
                ts(1_000),
            ),
        ])
        .unwrap();
    assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
    assert!(index.channel_outbox_turn_has_unfinished(other).unwrap());
}

#[test]
fn outbox_turn_has_unfinished_keeps_recovery_prefix_unfinished() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let turn = TurnId::new();
    let prefix = outbox(
        0,
        Some(turn),
        OutboundLane::Interactive,
        OutboundStatus::Pending,
        ts(1_000),
    );
    let part = prefix.part_id;
    index
        .channel_outbox_insert_all(&[
            prefix,
            outbox(
                1,
                Some(turn),
                OutboundLane::Interactive,
                OutboundStatus::Delivered,
                ts(1_000),
            ),
        ])
        .unwrap();
    assert!(index.channel_outbox_turn_has_unfinished(turn).unwrap());
    index
        .channel_outbox_delivered(part, "om_prefix", ts(2_000))
        .unwrap();
    assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
}

#[test]
fn outbox_turn_has_unfinished_follows_real_state_transitions() {
    for status in [
        OutboundStatus::Delivered,
        OutboundStatus::Failed,
        OutboundStatus::Abandoned,
    ] {
        let index = SqliteIndex::open_in_memory().unwrap();
        let turn = TurnId::new();
        let row = outbox(
            1,
            Some(turn),
            OutboundLane::Interactive,
            OutboundStatus::Pending,
            ts(1_000),
        );
        let part = row.part_id;
        index.channel_outbox_insert_all(&[row]).unwrap();
        index
            .channel_outbox_claim(&channel(), &bot(), ts(2_000), 0, 1)
            .unwrap();
        assert!(index.channel_outbox_turn_has_unfinished(turn).unwrap());
        let before = index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT body || ':' || updated_at FROM channel_outbox WHERE part_id = ?1",
                    [part.to_string()],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap();
        for _ in 0..3 {
            assert!(index.channel_outbox_turn_has_unfinished(turn).unwrap());
        }
        let after = index
            .with_connection(|conn| {
                conn.query_row(
                    "SELECT body || ':' || updated_at FROM channel_outbox WHERE part_id = ?1",
                    [part.to_string()],
                    |row| row.get::<_, String>(0),
                )
            })
            .unwrap();
        assert_eq!(after, before);
        match status {
            OutboundStatus::Delivered => index.channel_outbox_delivered(part, "om_done", ts(3_000)),
            OutboundStatus::Failed => index.channel_outbox_failed(part, ts(3_000)),
            OutboundStatus::Abandoned => index.channel_outbox_abandon(part, ts(3_000)),
            _ => unreachable!("terminal status table"),
        }
        .unwrap();
        assert!(!index.channel_outbox_turn_has_unfinished(turn).unwrap());
    }
}
