#![allow(dead_code, unused_imports)]
//! The group repository: frozen scopes, members, the pending backlog, and the
//! outbox anchor (spec 110.2 §3.3).

use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, ConversationKey, GroupToolProfile, MemberRole,
    MemberState, MemoryInjection, PartId, PeerId, SessionId, TargetKind, ThreadId, Timestamp,
    TurnId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::channel::{
    ChannelBindingRow, ChannelMemberRow, ChannelOutboxRow, ChannelPendingMessageRow,
    ChannelSessionScopeRow, OutboundFormat, OutboundLane, OutboundStatus,
};

const START: i64 = 1_793_232_000_000;

fn channel() -> ChannelId {
    ChannelId::new("feishu")
}

fn bot() -> BotId {
    BotId::new("pa")
}

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn binding() -> ChannelBindingRow {
    ChannelBindingRow {
        binding_id: BindingId::new(),
        channel_id: channel(),
        bot_id: bot(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        label: Some("team".to_string()),
        status: BindingStatus::Normal,
        memory_injection: MemoryInjection::On,
        tool_profile: GroupToolProfile::Inherit,
        shared_root: None,
        paired_at: ts(START),
        updated_at: ts(START),
    }
}

fn key(thread: Option<&str>) -> ConversationKey {
    ConversationKey {
        channel_id: channel(),
        bot_id: bot(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        thread_id: thread.map(ThreadId::new),
    }
}

fn scope(
    session: SessionId,
    binding_id: BindingId,
    profile: GroupToolProfile,
) -> ChannelSessionScopeRow {
    ChannelSessionScopeRow {
        session_id: session,
        binding_id,
        key: key(None),
        tool_profile: profile,
        shared_root: None,
        frozen_at: ts(START),
    }
}

fn member(
    binding_id: BindingId,
    peer: &str,
    role: MemberRole,
    state: MemberState,
) -> ChannelMemberRow {
    ChannelMemberRow {
        binding_id,
        peer_id: PeerId::new(peer),
        role,
        state,
        display: None,
        added_at: ts(START),
    }
}

#[test]
fn scope_rows_are_insert_only() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    let session = SessionId::new();

    let first = scope(session, binding.binding_id, GroupToolProfile::Inherit);
    index.channel_insert_session_scope(&first).unwrap();

    let second = scope(session, binding.binding_id, GroupToolProfile::None);
    let error = index.channel_insert_session_scope(&second).unwrap_err();
    assert!(
        matches!(error, rsia_core::StorageError::Database { .. }),
        "{error:?}"
    );

    let stored = index
        .channel_session_scope(session)
        .unwrap()
        .expect("the first scope stays");
    assert_eq!(stored.tool_profile, GroupToolProfile::Inherit);
    assert_eq!(stored.binding_id, binding.binding_id);
    assert_eq!(stored.key, key(None));
    assert_eq!(
        index
            .channel_session_scopes_for_binding(binding.binding_id)
            .unwrap()
            .len(),
        1
    );
}

#[test]
fn owner_is_unique_per_binding() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    let second = index.channel_insert_member(&member(
        binding.binding_id,
        "ou_other",
        MemberRole::Owner,
        MemberState::Active,
    ));
    assert!(second.is_err(), "a second owner is refused");
    let owner = index
        .channel_owner(binding.binding_id)
        .unwrap()
        .expect("the first owner stays");
    assert_eq!(owner.peer_id, PeerId::new("ou_owner"));
}

#[test]
fn transfer_owner_demotes_the_old_row() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_next",
            MemberRole::Member,
            MemberState::Candidate,
        ))
        .unwrap();

    index
        .channel_transfer_owner(binding.binding_id, &PeerId::new("ou_next"))
        .unwrap();

    let owner = index
        .channel_owner(binding.binding_id)
        .unwrap()
        .expect("one owner");
    assert_eq!(owner.peer_id, PeerId::new("ou_next"));
    assert_eq!(owner.state, MemberState::Active);

    let old = index
        .channel_member(binding.binding_id, &PeerId::new("ou_owner"))
        .unwrap()
        .expect("the old owner stays a member");
    assert_eq!(old.role, MemberRole::Member);
    assert_eq!(
        index
            .channel_members(binding.binding_id, ts(i64::MIN))
            .unwrap()
            .iter()
            .filter(|member| member.role == MemberRole::Owner)
            .count(),
        1
    );
}

#[test]
fn cascade_deletes_members_and_scopes() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    index
        .channel_insert_session_scope(&scope(
            SessionId::new(),
            binding.binding_id,
            GroupToolProfile::Inherit,
        ))
        .unwrap();

    index.with_connection(|conn| {
        conn.execute(
            "DELETE FROM channel_bindings WHERE binding_id = ?1",
            [binding.binding_id.to_string()],
        )
        .unwrap();
    });

    assert!(
        index
            .channel_members(binding.binding_id, ts(i64::MIN))
            .unwrap()
            .is_empty()
    );
    assert!(
        index
            .channel_session_scopes_for_binding(binding.binding_id)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn transfer_owner_preserves_added_at() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    let discovered_at = ts(START + 11);
    index
        .channel_insert_member(&ChannelMemberRow {
            binding_id: binding.binding_id,
            peer_id: PeerId::new("ou_next"),
            role: MemberRole::Member,
            state: MemberState::Candidate,
            display: Some("next".to_string()),
            added_at: discovered_at,
        })
        .unwrap();

    index
        .channel_transfer_owner(binding.binding_id, &PeerId::new("ou_next"))
        .unwrap();

    let promoted = index
        .channel_member(binding.binding_id, &PeerId::new("ou_next"))
        .unwrap()
        .expect("the promoted row stays");
    assert_eq!(promoted.role, MemberRole::Owner);
    assert_eq!(promoted.state, MemberState::Active);
    assert_eq!(
        promoted.added_at, discovered_at,
        "promotion keeps the candidate discovery time"
    );
    let old = index
        .channel_member(binding.binding_id, &PeerId::new("ou_owner"))
        .unwrap()
        .expect("the old owner stays");
    assert_eq!(old.role, MemberRole::Member);
    assert_eq!(old.added_at, ts(START));
}

#[test]
fn pending_insert_prunes_the_oldest_beyond_fifty() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();

    for position in 0..51_i64 {
        index
            .channel_pending_insert(
                &ChannelPendingMessageRow {
                    binding_id: binding.binding_id,
                    thread_id: None,
                    platform_message_id: format!("om_{position}"),
                    sender_id: PeerId::new("ou_member"),
                    sender_label: "member".to_string(),
                    body: format!("message {position}"),
                    received_at: ts(START + position),
                },
                50,
            )
            .unwrap();
    }

    let rows = index
        .channel_pending_for(&key(None), binding.binding_id, ts(START + 100), 1_000_000)
        .unwrap();
    assert_eq!(rows.len(), 50);
    assert_eq!(rows[0].platform_message_id, "om_1");
    assert_eq!(rows[49].platform_message_id, "om_50");
    assert!(
        rows.iter().all(|row| row.platform_message_id != "om_0"),
        "the oldest row is pruned"
    );

    index
        .channel_pending_delete(&key(None), binding.binding_id)
        .unwrap();
    assert!(
        index
            .channel_pending_for(&key(None), binding.binding_id, ts(START + 100), 1_000_000)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn outbox_anchor_finds_a_sent_part() {
    let index = SqliteIndex::open_in_memory().unwrap();
    assert!(
        !index
            .channel_outbox_has_message(&channel(), &bot(), "om_sent")
            .unwrap()
    );

    index
        .channel_outbox_insert_all(&[ChannelOutboxRow {
            part_id: PartId::new(),
            channel_id: channel(),
            bot_id: bot(),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group"),
            thread_id: None,
            turn_id: Some(TurnId::new()),
            part_no: 1,
            body: "hello".to_string(),
            plain_body: None,
            format: OutboundFormat::Plain,
            status: OutboundStatus::Delivered,
            lane: OutboundLane::Interactive,
            attempts: 1,
            next_attempt_at: None,
            platform_message_id: Some("om_sent".to_string()),
            reply_to: None,
            created_at: ts(START),
            updated_at: ts(START),
        }])
        .unwrap();

    assert!(
        index
            .channel_outbox_has_message(&channel(), &bot(), "om_sent")
            .unwrap()
    );
}

#[test]
fn candidate_insert_stops_at_the_cap() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    for position in 0..49 {
        assert!(
            index
                .channel_insert_candidate(
                    &member(
                        binding.binding_id,
                        &format!("ou_candidate_{position}"),
                        MemberRole::Member,
                        MemberState::Candidate,
                    ),
                    50,
                    ts(i64::MIN),
                )
                .unwrap()
        );
    }
    assert!(
        index
            .channel_insert_candidate(
                &member(
                    binding.binding_id,
                    "ou_candidate_49",
                    MemberRole::Member,
                    MemberState::Candidate,
                ),
                50,
                ts(i64::MIN),
            )
            .unwrap(),
        "the fiftieth candidate inserts"
    );
    assert!(
        !index
            .channel_insert_candidate(
                &member(
                    binding.binding_id,
                    "ou_candidate_50",
                    MemberRole::Member,
                    MemberState::Candidate,
                ),
                50,
                ts(i64::MIN),
            )
            .unwrap(),
        "the fifty-first candidate is refused"
    );
    assert_eq!(
        index.channel_candidate_count(binding.binding_id).unwrap(),
        50
    );
}

#[test]
fn expired_candidates_neither_block_a_new_one_nor_appear() {
    const DAY: i64 = 24 * 60 * 60 * 1000;
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();

    // Fill the cap with candidates observed at `START`.
    let observed = ts(START);
    for position in 0..50 {
        let mut row = member(
            binding.binding_id,
            &format!("ou_old_{position}"),
            MemberRole::Member,
            MemberState::Candidate,
        );
        row.added_at = observed;
        assert!(index.channel_insert_candidate(&row, 50, observed).unwrap());
    }
    // One day later the cap is still full of live candidates.
    let mut live = member(
        binding.binding_id,
        "ou_live",
        MemberRole::Member,
        MemberState::Candidate,
    );
    live.added_at = ts(START + DAY);
    assert!(
        !index
            .channel_insert_candidate(&live, 50, ts(START - DAY))
            .unwrap(),
        "a live candidate still blocks the cap"
    );

    // Eight days later every candidate older than seven days is gone, so the
    // sweep frees the cap in the same transaction as the insert.
    let now = ts(START + 8 * DAY);
    let mut newest = member(
        binding.binding_id,
        "ou_newest",
        MemberRole::Member,
        MemberState::Candidate,
    );
    newest.added_at = now;
    assert!(
        index
            .channel_insert_candidate(&newest, 50, ts(START + DAY))
            .unwrap(),
        "the expired candidates no longer block a new one"
    );
    assert_eq!(
        index.channel_candidate_count(binding.binding_id).unwrap(),
        1,
        "the sweep deleted every expired candidate"
    );

    // The list read hides a candidate older than its cutoff and keeps a fresh
    // one; an active member is never filtered.
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    let listed = index
        .channel_members(binding.binding_id, ts(START + DAY))
        .unwrap();
    assert_eq!(listed.len(), 2, "the owner and the fresh candidate");
    assert!(
        listed
            .iter()
            .any(|row| row.peer_id == PeerId::new("ou_newest")
                && row.state == MemberState::Candidate)
    );
    assert!(
        !listed
            .iter()
            .any(|row| row.peer_id == PeerId::new("ou_live")),
        "an expired candidate does not appear"
    );
}

#[test]
fn concurrent_candidate_inserts_cannot_exceed_the_cap() {
    let index = std::sync::Arc::new(SqliteIndex::open_in_memory().unwrap());
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    for position in 0..49 {
        index
            .channel_insert_candidate(
                &member(
                    binding.binding_id,
                    &format!("ou_candidate_{position}"),
                    MemberRole::Member,
                    MemberState::Candidate,
                ),
                50,
                ts(i64::MIN),
            )
            .unwrap();
    }

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let mut workers = Vec::new();
    for name in ["ou_race_a", "ou_race_b"] {
        let index = std::sync::Arc::clone(&index);
        let barrier = std::sync::Arc::clone(&barrier);
        let binding_id = binding.binding_id;
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            index
                .channel_insert_candidate(
                    &member(binding_id, name, MemberRole::Member, MemberState::Candidate),
                    50,
                    ts(i64::MIN),
                )
                .unwrap()
        }));
    }
    barrier.wait();
    let inserted: Vec<bool> = workers
        .into_iter()
        .map(|worker| worker.join().unwrap())
        .collect();
    assert_eq!(
        inserted.iter().filter(|inserted| **inserted).count(),
        1,
        "exactly one of the two boundary inserts wins"
    );
    assert_eq!(
        index.channel_candidate_count(binding.binding_id).unwrap(),
        50
    );
}

#[test]
fn delete_unless_owner_refuses_the_owner() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_member",
            MemberRole::Member,
            MemberState::Active,
        ))
        .unwrap();

    assert!(
        !index
            .channel_delete_member_unless_owner(binding.binding_id, &PeerId::new("ou_owner"))
            .unwrap(),
        "the owner is never deleted"
    );
    assert!(
        index
            .channel_member(binding.binding_id, &PeerId::new("ou_owner"))
            .unwrap()
            .is_some()
    );
    assert!(
        index
            .channel_delete_member_unless_owner(binding.binding_id, &PeerId::new("ou_member"))
            .unwrap(),
        "a plain member is deleted"
    );
    assert!(
        index
            .channel_member(binding.binding_id, &PeerId::new("ou_member"))
            .unwrap()
            .is_none()
    );
}

#[test]
fn concurrent_owner_removal_and_transfer_leave_one_owner() {
    let index = std::sync::Arc::new(SqliteIndex::open_in_memory().unwrap());
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_next",
            MemberRole::Member,
            MemberState::Active,
        ))
        .unwrap();

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(3));
    let deleting = {
        let index = std::sync::Arc::clone(&index);
        let barrier = std::sync::Arc::clone(&barrier);
        let binding_id = binding.binding_id;
        std::thread::spawn(move || {
            barrier.wait();
            index
                .channel_delete_member_unless_owner(binding_id, &PeerId::new("ou_owner"))
                .unwrap()
        })
    };
    let transferring = {
        let index = std::sync::Arc::clone(&index);
        let barrier = std::sync::Arc::clone(&barrier);
        let binding_id = binding.binding_id;
        std::thread::spawn(move || {
            barrier.wait();
            index
                .channel_transfer_owner(binding_id, &PeerId::new("ou_next"))
                .unwrap()
        })
    };
    barrier.wait();
    deleting.join().unwrap();
    transferring.join().unwrap();

    let owner = index
        .channel_owner(binding.binding_id)
        .unwrap()
        .expect("an owner always remains");
    assert_eq!(owner.peer_id, PeerId::new("ou_next"));
}

#[test]
fn clearing_identity_data_removes_members_backlog_and_scopes() {
    let index = SqliteIndex::open_in_memory().unwrap();
    let binding = binding();
    index.channel_insert_binding(&binding).unwrap();
    let session = SessionId::new();
    index
        .channel_insert_session_scope(&scope(
            session,
            binding.binding_id,
            GroupToolProfile::Inherit,
        ))
        .unwrap();
    index
        .channel_insert_member(&member(
            binding.binding_id,
            "ou_owner",
            MemberRole::Owner,
            MemberState::Active,
        ))
        .unwrap();
    index
        .channel_pending_insert(
            &ChannelPendingMessageRow {
                binding_id: binding.binding_id,
                thread_id: None,
                platform_message_id: "om_1".to_string(),
                sender_id: PeerId::new("ou_owner"),
                sender_label: "owner".to_string(),
                body: "hello".to_string(),
                received_at: ts(START),
            },
            8,
        )
        .unwrap();

    let (bindings, pairings) = index
        .channel_clear_identity_data(&channel(), &bot())
        .unwrap();
    assert_eq!((bindings, pairings), (1, 0));

    for table in [
        "channel_bindings",
        "channel_members",
        "channel_pending_messages",
        "channel_session_scopes",
    ] {
        let count: i64 = index.with_connection(|conn| {
            conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                row.get(0)
            })
            .unwrap()
        });
        assert_eq!(count, 0, "{table} is empty for the bot");
    }
}
