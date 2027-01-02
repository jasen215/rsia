//! The group-chat acceptance suite (spec 110.2 §7, AC-1..AC-44).
//!
//! Every acceptance criterion is owned by one test. Criteria already proven by
//! a focused suite keep that test as the owner and are named in the table
//! below; the criteria whose only proof is an internal unit test, or that no
//! focused test drives end to end, are implemented here as `ac_<n>_<slug>`.
//!
//! | AC | Test |
//! |---|---|
//! | AC-1 | `channel_group_ingress.rs::unaddressed_member_message_enters_backlog_only`; `channel_acceptance.rs::acceptance_unpaired_duplicate_group_media` (log count) |
//! | AC-2 | `ac_2_group_reply_anchors_on_the_trigger_thread`; `channel_group_ingress.rs::addressed_group_creates_one_turn`; `feishu_http.rs::a_thread_send_replies_inside_the_thread` |
//! | AC-3 | `crates/rsia-channel/tests/rsia_channel_suite/feishu_event.rs::a_post_message_mention_counts` |
//! | AC-4 | `crates/rsia-channel/tests/rsia_channel_suite/feishu_event.rs::at_all_alone_is_not_a_mention_of_the_bot` |
//! | AC-5 | `channel_group_ingress.rs::stranger_mention_records_a_candidate` |
//! | AC-6 | `channel_group_ingress.rs::self_loop_writes_the_dedup_row` |
//! | AC-7 | `channel_group_ingress.rs::two_topics_do_not_share_a_session`; `feishu_adapter.rs::a_topic_group_without_a_thread_falls_back_to_the_root_message` |
//! | AC-8 | `channel_group_prompt.rs::a_group_turn_starts_with_the_sender_prefix_in_the_session_body`; `a_direct_turn_is_unchanged`; `channel_members.rs::label_is_sanitized_to_one_line` |
//! | AC-9 | `channel_group_ingress.rs::the_backlog_survives_enqueue`; `channel_backlog.rs::dequeue_deletes_the_conversations_pending_rows`; `crates/rsia-core/tests/rsia_core_suite/context_group_backlog.rs::backlog_is_rendered_as_a_snapshot_section` |
//! | AC-10 | `ac_10_context_matches_direct` |
//! | AC-11 | `ac_11_tools_match_direct_minus_three`; `channel_group_tools.rs::channel_group_tools_shrink_exactly_for_each_profile` |
//! | AC-12 | `channel_group_ingress.rs::a_non_owner_new_does_not_switch_the_session`; `a_mentioned_command_executes`; `channel_commands.rs::new_switches_the_conversation_session_and_keeps_the_old` |
//! | AC-13 | `channel_group_ingress.rs::unbound_group_mention_writes_pending_without_reply`; `channel_pairing.rs::a_group_binding_is_created_with_its_profile_and_owner_member` |
//! | AC-14 | `channel_pairing.rs::a_group_pending_has_no_code_and_lives_seven_days`; `expired_used_and_wrong_codes_are_rejected` |
//! | AC-15 | `channel_pairing.rs::owner_defaults_to_the_only_direct_binding`; `two_direct_bindings_require_an_explicit_owner`; `an_owner_outside_the_allowed_set_is_validation` |
//! | AC-16 | `channel_members.rs::adding_a_candidate_activates_it_and_keeps_its_display`; `set_role_transfers_the_owner_in_one_transaction`; `removing_the_owner_is_refused` |
//! | AC-17 | `crates/rsia-storage/tests/rsia_storage_suite/channel_migration_0009.rs::upgrading_a_v8_database_preserves_every_channel_row` |
//! | AC-18 | `channel_lifecycle.rs::a_forbidden_send_leaves_the_binding_normal`; `bot_removed_freezes_the_binding_without_deleting_rows`; `a_disbanded_chat_freezes_the_binding` |
//! | AC-19 | `channel_lifecycle.rs::app_id_change_clears_bindings_and_pairings_once`; `changing_app_identity_clears_members_backlog_and_scopes` |
//! | AC-20 | `channel_group_prompt.rs::the_group_runtime_context_hides_absolute_paths`; `a_group_payload_round_trip_keeps_display_paths_in_the_rendered_candidates`; `the_group_runtime_context_adds_the_two_fixed_lines` |
//! | AC-21 | `ac_21_established_topic_continues` |
//! | AC-22 | `ac_22_group_approval_routes_to_owner_dm`; `ac_22_group_approval_hides_target_and_ignores_members`; `ac_22_group_approval_times_out`; `channel_approval.rs::channel_approval_times_out`; `a_channel_turn_freezes_the_300_second_timeout` |
//! | AC-23 | `channel_group_tools.rs::channel_group_tools_shrink_exactly_for_each_profile`; `crates/rsia-core/tests/rsia_core_suite/group_tool_scope.rs::inherit_removes_the_three_group_excluded_ids` |
//! | AC-24 | `channel_group_tools.rs::channel_group_tools_shrink_exactly_for_each_profile`; `channel_group_tools.rs::a_dm_scope_row_does_not_narrow_the_turn` |
//! | AC-25 | `channel_group_prompt.rs::memory_injection_off_removes_only_the_memory_segment` |
//! | AC-26 | `ac_26_default_inherit` |
//! | AC-27 | `channel_group_tools.rs::channel_group_tools_shrink_exactly_for_each_profile`; `crates/rsia-core/tests/rsia_core_suite/group_tool_scope.rs::the_read_only_allow_list_intersects_the_preset_visible_ids` |
//! | AC-28 | `crates/rsia-core/tests/rsia_core_suite/group_tool_scope.rs::read_only_pins_the_shared_root_as_the_only_root`; `crates/rsia-core/tests/rsia_core_suite/fs_paths.rs::parent_traversal_and_absolute_escapes_are_rejected` |
//! | AC-29 | `crates/rsia-core/tests/rsia_core_suite/fs_paths.rs::a_symlink_inside_the_root_is_allowed_and_outside_is_rejected`; `channel_group_tools.rs::escaping_shared_symlink_closes_the_turn` |
//! | AC-30 | `channel_group_tools.rs::channel_group_tools_shrink_exactly_for_each_profile`; `crates/rsia-core/tests/rsia_core_suite/group_tool_scope.rs::none_keeps_no_capabilities_and_no_tools` |
//! | AC-31 | `crates/rsia-core/tests/rsia_core_suite/group_tool_scope.rs::read_only_without_fs_read_degrades_to_zero`; `an_allow_list_outside_the_preset_fails_the_subset_proof`; `a_capability_outside_the_preset_fails_the_subset_proof` |
//! | AC-32 | `channel_group_tools.rs::a_changed_shared_root_closes_the_turn`; `a_frozen_read_only_scope_is_not_widened_by_an_inherit_binding`; `ac_33_narrow_now_widen_on_new` |
//! | AC-33 | `ac_33_narrow_now_widen_on_new` |
//! | AC-34 | `ac_34_hashes_cover_the_scope`; `crates/rsia-core/tests/rsia_core_suite/turn_context_hashes.rs::changing_the_group_profile_changes_both_hashes`; `the_group_tool_hash_sorts_the_allow_and_exclude_sets`; `crates/rsia-core/src/context/turn_context/hashes.rs::tests::the_group_prompt_record_encoding_is_frozen` |
//! | AC-35 | `channel_group_tools.rs::a_group_turn_without_a_frozen_scope_fails_closed`; `a_local_turn_without_a_frozen_scope_is_not_narrowed` |
//! | AC-36 | `channel_group_tools.rs::missing_shared_dir_closes_the_turn`; `escaping_shared_symlink_closes_the_turn` |
//! | AC-37 | `channel_group_audit.rs::every_group_tool_call_logs_profile_tool_sender_turn_and_result`; `a_path_argument_is_logged_as_a_hash_not_a_path`; `a_denied_call_is_logged_as_denied` |
//! | AC-38 | `ac_38_local_attach_keeps_the_scope`; `channel_group_tools.rs::a_read_only_parent_subagent_inherits_the_same_scope` |
//! | AC-39 | `ac_39_member_stop_works` |
//! | AC-40 | `ac_40_session_scope_survives_new` |
//! | AC-41 | `ac_41_stop_keeps_backlog_until_the_next_turn`; `ac_41_new_keeps_backlog_until_the_next_turn`; `ac_41_new_while_a_turn_runs_keeps_dispatching`; `ac_41_a_vanished_conversation_still_releases_the_queue`; `channel_backlog.rs::a_turn_dropped_before_dequeue_retains_its_pending_rows` |
//! | AC-42 | `crates/rsia-storage/tests/rsia_storage_suite/channel_session_origin.rs::import_restores_origin_from_the_header_after_the_row_is_deleted` |
//! | AC-43 | `channel_group_ingress.rs::identity_unknown_is_audited_separately` |
//! | AC-44 | `channel_group_queues.rs::two_topics_share_two_binding_slots_and_round_robin`; `a_released_slot_goes_to_the_longest_waiting_conversation`; `a_turn_waiting_sixty_seconds_gets_one_queued_notice` |

#![cfg(unix)]

// The suite binary compiles the shared fixtures whole; each test file
// uses a subset.
use crate::support;

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use rsia_channel::IngestOutcome;
use rsia_core::EventStore;
use rsia_daemon::channel::approval::EXPIRED_BODY;
use rsia_daemon::channel::commands::short_session;
use rsia_daemon::turn_context::{TurnStart, TurnStartOptions};
use rsia_extension::{SegmentKind, ToolCall, ToolId};
use rsia_protocol::{
    BindingId, BindingStatus, BotId, ChannelId, ClientId, ContentBlock, ConversationKey,
    GroupToolProfile, MemoryInjection, PeerId, SessionEvent, SessionId, TargetKind, ThreadId,
    Timestamp, ToolCallId, TurnId,
};
use rsia_storage::channel::{ChannelBindingRow, ChannelSessionScopeRow};
use rsia_storage::registry::{CreateSession, Registry};
use rsia_testkit::ScriptedTurn;
use rusqlite::OptionalExtension as _;
use serde_json::json;
use support::channel_fixture::{ChannelFixture, bot, event};
use support::channel_ingress::IngressHarness;
use support::method_fixture::Fixture;
use support::method_fixture::NO_MODEL_CONFIG;

const START: i64 = 1_793_232_000_000;

fn text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".to_string()],
        delay: None,
    }
}

fn turns(count: usize) -> Vec<ScriptedTurn> {
    (0..count).map(|_| text_turn()).collect()
}

fn hang_turn() -> ScriptedTurn {
    ScriptedTurn::TextThenHang {
        chunks: vec!["thinking".to_string()],
    }
}

fn accepted(outcome: IngestOutcome) -> SessionId {
    match outcome {
        IngestOutcome::Accepted { session_id, .. } => session_id,
        other => panic!("expected an accepted turn, got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Fixture helpers.
// ---------------------------------------------------------------------------

fn primary_root(fixture: &Fixture) -> PathBuf {
    fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace")
        .primary_root
}

fn make_shared(fixture: &Fixture) {
    fs::create_dir_all(primary_root(fixture).join("shared")).expect("the shared directory");
}

fn insert_binding(
    fixture: &Fixture,
    target: &str,
    profile: GroupToolProfile,
    shared: Option<&str>,
    memory: MemoryInjection,
) -> BindingId {
    let binding = ChannelBindingRow {
        binding_id: BindingId::new(),
        channel_id: ChannelId::new("feishu"),
        bot_id: BotId::new("pa"),
        target_kind: TargetKind::Group,
        target_id: PeerId::new(target),
        label: None,
        status: BindingStatus::Normal,
        memory_injection: memory,
        tool_profile: profile,
        shared_root: shared.map(str::to_string),
        paired_at: Timestamp::from_millis(START),
        updated_at: Timestamp::from_millis(START),
    };
    fixture
        .index
        .channel_insert_binding(&binding)
        .expect("binding");
    binding.binding_id
}

fn insert_scope(
    fixture: &Fixture,
    session: SessionId,
    binding: BindingId,
    target: &str,
    profile: GroupToolProfile,
    shared: Option<&str>,
) {
    fixture
        .index
        .channel_insert_session_scope(&ChannelSessionScopeRow {
            session_id: session,
            binding_id: binding,
            key: ConversationKey {
                channel_id: ChannelId::new("feishu"),
                bot_id: BotId::new("pa"),
                target_kind: TargetKind::Group,
                target_id: PeerId::new(target),
                thread_id: None::<ThreadId>,
            },
            tool_profile: profile,
            shared_root: shared.map(str::to_string),
            frozen_at: Timestamp::from_millis(START),
        })
        .expect("scope");
}

fn new_session(fixture: &Fixture, origin: &str) -> SessionId {
    fixture
        .registry
        .create_session(CreateSession {
            agent_id: fixture.agent.clone(),
            workspace_id: Some(fixture.workspace.clone()),
            cwd: None,
            workspace_generation: None,
            client_id: ClientId::new(),
            preset_id: None,
            preset_generation: None,
            idempotency_key: None,
            parent_session_id: None,
            delegation_depth: 0,
            origin: origin.into(),

            security_profile: None,
        })
        .expect("session")
        .session_id
}

fn group_session(
    fixture: &Fixture,
    target: &str,
    profile: GroupToolProfile,
    shared: Option<&str>,
    memory: MemoryInjection,
) -> SessionId {
    let session = new_session(fixture, "channel-group");
    let binding = insert_binding(fixture, target, profile, shared, memory);
    insert_scope(fixture, session, binding, target, profile, shared);
    session
}

fn start(fixture: &Fixture, session: SessionId, group_origin: bool) -> TurnStart {
    fixture
        .runtime
        .context
        .start_with_options(
            session,
            TurnId::new(),
            TurnStartOptions {
                group_origin,
                ..TurnStartOptions::default()
            },
        )
        .expect("the turn starts")
}

fn tool_ids(started: &TurnStart) -> Vec<String> {
    started
        .build
        .frozen
        .tools
        .iter()
        .map(|spec| spec.id.as_str().to_string())
        .collect()
}

fn segment(started: &TurnStart, kind: SegmentKind) -> Option<String> {
    started
        .build
        .built
        .segments
        .iter()
        .find(|segment| segment.kind == kind)
        .map(|segment| segment.content.clone())
}

fn expected_inherit_tools(fixture: &Fixture) -> Vec<String> {
    let direct = start(fixture, fixture.session, false);
    let mut ids = tool_ids(&direct);
    drop(direct);
    ids.retain(|id| id != "memory.write" && id != "session.search" && id != "git.push");
    ids
}

fn write_skill(fixture: &Fixture, name: &str) {
    let dir = fixture.paths.skills.join(name);
    fs::create_dir_all(&dir).expect("skill directory");
    fs::write(
        dir.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: \"fixture skill\"\n---\nbody\n"),
    )
    .expect("skill file");
}

fn append_instruction(fixture: &Fixture, text: &str) {
    let workspace = fixture
        .registry
        .get_workspace(fixture.workspace.clone())
        .expect("the fixture workspace");
    let instruction = workspace.roots[0].path.join("AGENTS.md");
    let mut body = fs::read_to_string(&instruction).unwrap_or_default();
    if !body.is_empty() {
        body.push('\n');
    }
    body.push_str(text);
    fs::write(&instruction, body).expect("instruction body");
}

fn write_memory(fixture: &Fixture, text: &str) {
    let memory = fixture.paths.workspace_memory(fixture.workspace.clone());
    fs::create_dir_all(memory.parent().expect("memory directory")).expect("workspace directory");
    fs::write(memory, text).expect("memory file");
}

// ---------------------------------------------------------------------------
// Ingress helpers.
// ---------------------------------------------------------------------------

/// Bind the fixture group as `read_only` on `shared`, add `alice` as its Owner.
fn owner_group(harness: &IngressHarness) -> BindingId {
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");
    binding
}

async fn ingest_addressed(harness: &IngressHarness, text: &str, external_id: &str) -> SessionId {
    accepted(
        harness
            .ingest(harness.group_text_event("pa", "oc_group", "alice", text, external_id, None))
            .await
            .expect("the event is admitted"),
    )
}

async fn ingest_quiet(
    harness: &IngressHarness,
    text: &str,
    external_id: &str,
    thread: Option<&str>,
) -> IngestOutcome {
    let mut event = harness.group_text_event("pa", "oc_group", "alice", text, external_id, thread);
    event.mentions_bot = false;
    // The backlog TTL is measured against the live clock, so the row must be
    // stamped now rather than at the fixture's fixed `START`.
    event.received_at = harness.fixture.runtime.clock.now();
    harness.ingest(event).await.expect("the event is decided")
}

async fn command(harness: &IngressHarness, text: &str, external_id: &str) -> Option<SessionId> {
    command_in(harness, text, external_id, None).await
}

async fn command_in(
    harness: &IngressHarness,
    text: &str,
    external_id: &str,
    thread: Option<&str>,
) -> Option<SessionId> {
    match harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", text, external_id, thread))
        .await
        .expect("the command is decided")
    {
        IngestOutcome::Command { session_id } => session_id,
        other => panic!("expected a command, got {other:?}"),
    }
}

/// Wait until the turn an ingest started has closed its session gate.
async fn wait_turn_closed(harness: &IngressHarness, session: SessionId) {
    harness
        .wait_until("the ingested turn ends", || {
            harness
                .fixture
                .store
                .read_from(session, 0, 4096)
                .expect("read the session log")
                .iter()
                .any(|event| matches!(event.event, SessionEvent::TurnEnd { .. }))
        })
        .await;
}

/// Wait until the turn's first model call has been built.
///
/// The provider call consumes one scripted turn before it starts streaming, so
/// a `/stop` issued before this point can leave the script unpopped.
async fn wait_for_context_built(harness: &IngressHarness, session: SessionId) {
    harness
        .wait_until("the first model call builds", || {
            harness
                .fixture
                .store
                .read_from(session, 0, 4096)
                .expect("read the session log")
                .iter()
                .any(|event| matches!(event.event, SessionEvent::ContextBuilt { .. }))
        })
        .await;
}

/// Every text block the scripted provider was asked to complete.
fn provider_texts(harness: &IngressHarness) -> Vec<String> {
    harness
        .fixture
        .scripted
        .as_ref()
        .expect("the fixture serves a scripted provider")
        .calls()
        .into_iter()
        .flat_map(|call| call.messages)
        .flat_map(|message| message.content)
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text),
            _ => None,
        })
        .collect()
}

fn backlog_was_injected(harness: &IngressHarness) -> bool {
    provider_texts(harness).iter().any(|text| {
        text.contains("[group chat context (unaddressed, context only)]")
            && text.contains("Alice: what time do we leave tomorrow?")
    })
}

/// How many of `binding`'s pending rows are inside the 30-minute TTL at `minutes`.
fn pending_at(
    harness: &IngressHarness,
    key: &ConversationKey,
    binding: BindingId,
    minutes: i64,
) -> usize {
    let now = harness.fixture.runtime.clock.now().as_millis() + minutes * 60 * 1000;
    harness
        .index()
        .channel_pending_for(key, binding, Timestamp::from_millis(now), 30 * 60 * 1000)
        .expect("read the pending rows")
        .len()
}

/// A `Normal` inherit group whose Owner is `alice`.
fn inherit_group(harness: &IngressHarness) -> BindingId {
    let binding = insert_binding(
        &harness.fixture,
        "oc_group",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");
    binding
}

/// One scripted turn that asks to write `name`, then a closing text turn.
fn write_turns(name: &str) -> Vec<ScriptedTurn> {
    vec![
        ScriptedTurn::ToolCalls(vec![ToolCall::new(
            ToolCallId::new(),
            ToolId::new("fs_write").expect("a static tool id"),
            json!({ "path": name, "content": "approved\n", "force_write": true }),
        )]),
        text_turn(),
    ]
}

fn write_target(harness: &IngressHarness, name: &str) -> PathBuf {
    let path = primary_root(&harness.fixture).join(name);
    fs::write(&path, "before\n").expect("the approval target");
    path
}

/// The newest approval prompt's `(target_kind, target_id, body)`.
fn last_approval_prompt(harness: &IngressHarness) -> Option<(String, String, String)> {
    harness
        .index()
        .with_connection(|conn| {
            conn.query_row(
                "SELECT target_kind, target_id, body FROM channel_outbox \
                 WHERE body LIKE '%/approve %' ORDER BY created_at DESC, rowid DESC LIMIT 1",
                [],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
        })
        .expect("read the approval prompt")
}

fn approve_token(body: &str) -> String {
    body.split("/approve ")
        .nth(1)
        .and_then(|rest| rest.split_whitespace().next())
        .expect("the prompt names a token")
        .to_string()
}

async fn answer_as(
    harness: &IngressHarness,
    peer: &str,
    command_text: &str,
    external_id: &str,
) -> IngestOutcome {
    harness
        .ingest(harness.group_text_event("pa", "oc_group", peer, command_text, external_id, None))
        .await
        .expect("the approval command is decided")
}

// ---------------------------------------------------------------------------
// AC-2: the group reply anchors on the triggering message and thread.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_2_group_reply_anchors_on_the_trigger_thread() {
    let fixture = ChannelFixture::new(vec![bot("pa")], vec![text_turn()]);
    let key = fixture
        .bots()
        .into_iter()
        .next()
        .expect("one fixture bot")
        .key;
    let binding = BindingId::new();
    fixture
        .base
        .index
        .channel_insert_binding(&ChannelBindingRow {
            binding_id: binding,
            channel_id: key.channel_id.clone(),
            bot_id: key.bot_id.clone(),
            target_kind: TargetKind::Group,
            target_id: PeerId::new("oc_group"),
            label: None,
            status: BindingStatus::Normal,
            memory_injection: MemoryInjection::On,
            tool_profile: GroupToolProfile::Inherit,
            shared_root: None,
            paired_at: Timestamp::from_millis(START),
            updated_at: Timestamp::from_millis(START),
        })
        .expect("the group binding");
    fixture
        .base
        .index
        .channel_activate_member(
            binding,
            &PeerId::new("alice"),
            Some("Alice"),
            Timestamp::from_millis(START),
        )
        .expect("the active member");

    let mut trigger = event(&fixture, &key, "alice", Some("hi"), false, "evt-anchor");
    trigger.mentions_bot = true;
    trigger.target_id = PeerId::new("oc_group");
    trigger.thread_id = Some(ThreadId::new("th_1"));
    trigger.platform_message_id = "om_trigger".to_string();
    let outcome = fixture
        .ingest(&key, trigger)
        .await
        .expect("the group message is admitted");
    assert!(
        matches!(outcome, IngestOutcome::Accepted { .. }),
        "{outcome:?}"
    );

    fixture
        .wait_until("the reply rows", || fixture.outbox_rows() >= 1)
        .await;
    let (reply_to, thread, kind) = fixture
        .base
        .index
        .with_connection(|conn| {
            conn.query_row(
                "SELECT reply_to, thread_id, target_kind FROM channel_outbox \
                 ORDER BY created_at, part_no LIMIT 1",
                [],
                |row| {
                    Ok((
                        row.get::<_, Option<String>>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, String>(2)?,
                    ))
                },
            )
        })
        .expect("the reply row");
    assert_eq!(kind, "group");
    assert_eq!(reply_to.as_deref(), Some("om_trigger"));
    assert_eq!(thread, "th_1", "the topic key is kept for reply_in_thread");
    // `crates/rsia-channel/tests/rsia_channel_suite/feishu_http.rs::a_thread_send_replies_inside_the_thread`
    // maps this non-empty thread plus the reply anchor to `reply_in_thread = true`.
}

// ---------------------------------------------------------------------------
// AC-10: the group context is the DM context.
// ---------------------------------------------------------------------------

#[test]
fn ac_10_context_matches_direct() {
    let fixture = Fixture::new(Vec::new());
    write_skill(&fixture, "group-skill");
    append_instruction(&fixture, "instruction body marker");
    write_memory(&fixture, "- memory fact marker\n");

    let session = group_session(
        &fixture,
        "oc_context",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );

    let group = start(&fixture, session, true);
    let direct = start(&fixture, fixture.session, false);

    for kind in [
        SegmentKind::AgentInstructions,
        SegmentKind::PresetInstructions,
        SegmentKind::SkillCatalog,
        SegmentKind::WorkspaceMemory,
        SegmentKind::UserMemory,
    ] {
        assert_eq!(
            segment(&group, kind),
            segment(&direct, kind),
            "the group and direct turns share the {kind:?} source"
        );
    }

    let catalog = segment(&group, SegmentKind::SkillCatalog).expect("a skill catalog");
    assert!(catalog.contains("group-skill"), "{catalog}");
    let memory = segment(&group, SegmentKind::WorkspaceMemory).expect("workspace memory");
    assert!(memory.contains("memory fact marker"), "{memory}");
    let instructions = segment(&group, SegmentKind::AgentInstructions).expect("agent instructions");
    assert!(
        instructions.contains("instruction body marker"),
        "{instructions}"
    );
}

// ---------------------------------------------------------------------------
// AC-11 / AC-26: the inherit tool table and its default.
// ---------------------------------------------------------------------------

#[test]
fn ac_11_tools_match_direct_minus_three() {
    let fixture = Fixture::new(Vec::new());
    let session = group_session(
        &fixture,
        "oc_tools",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );

    let group = start(&fixture, session, true);
    let group_ids = tool_ids(&group);
    drop(group);
    let direct = start(&fixture, fixture.session, false);
    let direct_ids = tool_ids(&direct);
    drop(direct);

    assert!(
        !group_ids.iter().any(|id| id == "memory.write"),
        "memory.write is removed from every group profile: {group_ids:?}"
    );
    assert!(
        !group_ids.iter().any(|id| id == "session.search"),
        "session.search is removed from every group profile: {group_ids:?}"
    );
    assert!(
        !group_ids.iter().any(|id| id == "git.push"),
        "git.push is removed from every group profile: {group_ids:?}"
    );

    let removed: Vec<&String> = direct_ids
        .iter()
        .filter(|id| !group_ids.contains(id))
        .collect();
    assert!(
        removed.iter().all(|id| id.as_str() == "memory.write"
            || id.as_str() == "session.search"
            || id.as_str() == "git.push"),
        "the group removes only the three explicit ids: {removed:?}"
    );
    let mut expected = direct_ids;
    expected.retain(|id| id != "memory.write" && id != "session.search" && id != "git.push");
    assert_eq!(group_ids, expected, "everything else is the DM set");
}

#[tokio::test]
async fn ac_26_default_inherit() {
    let harness = IngressHarness::new(turns(2));
    let binding = insert_binding(
        &harness.fixture,
        "oc_group",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );
    harness.add_member(binding, "alice", Some("Alice"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let session = ingest_addressed(&harness, "hi", "evt-default").await;
    wait_turn_closed(&harness, session).await;
    assert_eq!(
        harness.scope_row(session),
        Some(("inherit".to_string(), None)),
        "a new group binding freezes inherit by default"
    );

    let expected = expected_inherit_tools(&harness.fixture);
    let group = start(&harness.fixture, session, true);
    assert_eq!(tool_ids(&group), expected, "the group turn runs inherit");
    drop(group);

    // `/new` keeps the group origin and the inherit posture.
    let new_session = command(&harness, "/new", "evt-default-new")
        .await
        .expect("/new creates a session");
    assert_ne!(session, new_session);
    assert_eq!(
        harness.session_origin(new_session).as_deref(),
        Some("channel-group")
    );
    assert_eq!(
        harness.scope_row(new_session),
        Some(("inherit".to_string(), None)),
        "the new session freezes the live profile"
    );
    let new_group = start(&harness.fixture, new_session, true);
    assert_eq!(tool_ids(&new_group), expected, "inherit survives /new");
}

// ---------------------------------------------------------------------------
// AC-21: an established topic continues without a mention.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_21_established_topic_continues() {
    let harness = IngressHarness::new(turns(4));
    let binding = owner_group(&harness);

    // The first addressed message opens the topic's session.
    let first = accepted(
        harness
            .ingest(harness.group_text_event(
                "pa",
                "oc_group",
                "alice",
                "start",
                "evt-topic-1",
                Some("th_1"),
            ))
            .await
            .expect("the first message is admitted"),
    );

    // The same topic now continues without a mention.
    let quiet = ingest_quiet(&harness, "keep talking", "evt-topic-2", Some("th_1")).await;
    let continued = accepted(quiet);
    assert_eq!(continued, first, "the topic continues in its own session");

    // `/help` alone does not establish a topic.
    let help = harness
        .ingest(harness.group_text_event(
            "pa",
            "oc_group",
            "alice",
            "/help",
            "evt-topic-help",
            Some("th_help"),
        ))
        .await
        .expect("/help is decided");
    assert_eq!(help, IngestOutcome::Command { session_id: None });
    assert!(
        harness
            .conversation_for(&harness.group_key("pa", "oc_group", Some("th_help")))
            .is_none(),
        "/help writes no conversation row"
    );
    let quiet_after_help =
        ingest_quiet(&harness, "anyone here", "evt-topic-help-2", Some("th_help")).await;
    assert_eq!(
        quiet_after_help,
        IngestOutcome::Rejected(rsia_channel::RejectReason::NotAddressed),
        "a topic that only saw /help is not established"
    );
    assert_eq!(
        harness.pending_count(binding, Some("th_help")),
        1,
        "the unaddressed message only enters the backlog"
    );

    // `/new` in the established topic keeps the continuation rule.
    let new_session = command_in(&harness, "/new", "evt-topic-new", Some("th_1"))
        .await
        .expect("/new creates a session");
    assert_ne!(first, new_session);
    let quiet_after_new = ingest_quiet(
        &harness,
        "continue after the new session",
        "evt-topic-3",
        Some("th_1"),
    )
    .await;
    assert_eq!(
        accepted(quiet_after_new),
        new_session,
        "the topic still continues after /new"
    );

    // Unbinding closes the old topic: no turn, no new pending request.
    harness
        .index()
        .channel_set_binding_status(
            binding,
            BindingStatus::Deleted,
            Timestamp::from_millis(START),
        )
        .expect("unbind the group");
    let pending_before = harness.group_pending_count("pa");
    let quiet_after_unbind =
        ingest_quiet(&harness, "still there", "evt-topic-4", Some("th_1")).await;
    assert_eq!(
        quiet_after_unbind,
        IngestOutcome::Rejected(rsia_channel::RejectReason::NotAddressed),
        "an unbound topic is not an established conversation"
    );
    assert_eq!(
        harness.group_pending_count("pa"),
        pending_before,
        "an unaddressed message writes no group pending"
    );
}

// ---------------------------------------------------------------------------
// AC-22: a real group turn routes its approval to the Owner.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_22_group_approval_routes_to_owner_dm() {
    let name = "group-dm.txt";
    let harness = IngressHarness::new(write_turns(name));
    let target = write_target(&harness, name);
    let _binding = inherit_group(&harness);
    harness.bind("pa", "alice");
    harness.bind("pa", "bob");

    let session = ingest_addressed(&harness, "write file", "evt-22-dm").await;
    harness
        .wait_until("the Owner DM prompt", || {
            last_approval_prompt(&harness).is_some()
        })
        .await;
    let (kind, target_id, body) = last_approval_prompt(&harness).expect("a prompt");
    assert_eq!(kind, "direct", "the Owner DM is preferred: {body}");
    assert_eq!(target_id, "alice");
    assert!(body.contains("Your approval is required"), "{body}");
    let token = approve_token(&body);

    // Another peer's DM cannot answer a token sent to the Owner's DM.
    let outsider = harness
        .ingest(harness.text_event(
            "pa",
            "bob",
            &format!("/approve {token}"),
            "evt-22-dm-outsider",
        ))
        .await
        .expect("the outsider command is decided");
    assert_eq!(
        outsider,
        IngestOutcome::Command { session_id: None },
        "the outsider's DM owns no pending approval"
    );
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body == "This approval has expired"),
        "an unrelated DM learns nothing about the token"
    );
    assert_eq!(
        fs::read_to_string(&target).expect("the target is readable"),
        "before\n",
        "the outsider did not execute the tool"
    );

    // The Owner answers in the same DM the prompt was delivered to. The token
    // belongs to the group session, not the DM's own conversation session.
    let answer = harness
        .ingest(harness.text_event(
            "pa",
            "alice",
            &format!("/approve {token}"),
            "evt-22-dm-approve",
        ))
        .await
        .expect("the Owner's DM command is decided");
    assert_eq!(
        answer,
        IngestOutcome::Command {
            session_id: Some(session)
        }
    );
    harness
        .wait_until("the approved write", || {
            fs::read_to_string(&target).is_ok_and(|text| text == "approved\n")
        })
        .await;
    assert!(
        harness.outbox_bodies().iter().any(|body| body == "Allowed"),
        "the decision is reported back"
    );
}

#[tokio::test]
async fn ac_22_group_approval_hides_target_and_ignores_members() {
    let name = "group-hidden.txt";
    let harness = IngressHarness::new(write_turns(name));
    let target = write_target(&harness, name);
    let binding = inherit_group(&harness);
    harness.add_member(binding, "bob", Some("Bob"));

    let session = ingest_addressed(&harness, "write file", "evt-22-group").await;
    harness
        .wait_until("the in-group prompt", || {
            last_approval_prompt(&harness).is_some()
        })
        .await;
    let (kind, target_id, body) = last_approval_prompt(&harness).expect("a prompt");
    assert_eq!(kind, "group");
    assert_eq!(target_id, "oc_group");
    assert!(body.contains("Owner approval required"), "{body}");
    assert!(body.contains("write_file"), "the action is shown: {body}");
    assert!(!body.contains(name), "the target is hidden: {body}");
    let root = primary_root(&harness.fixture);
    assert!(
        !body.contains(root.to_string_lossy().as_ref()),
        "no absolute path: {body}"
    );
    let token = approve_token(&body);

    let member = answer_as(
        &harness,
        "bob",
        &format!("/approve {token}"),
        "evt-22-member",
    )
    .await;
    assert_eq!(
        member,
        IngestOutcome::Command {
            session_id: Some(session)
        },
        "a member's approval is a command, not a turn"
    );
    assert!(
        harness
            .outbox_bodies()
            .iter()
            .any(|body| body == "Only the Owner can handle approvals in a group"),
        "the member gets the fixed hint"
    );
    assert_eq!(
        fs::read_to_string(&target).expect("the target is readable"),
        "before\n",
        "the member's answer did not execute the tool"
    );
    assert!(
        harness.approval.resolve_token(session, &token).is_some(),
        "the approval stays pending"
    );

    let owner = answer_as(
        &harness,
        "alice",
        &format!("/approve {token}"),
        "evt-22-owner",
    )
    .await;
    assert_eq!(
        owner,
        IngestOutcome::Command {
            session_id: Some(session)
        }
    );
    harness
        .wait_until("the approved write", || {
            fs::read_to_string(&target).is_ok_and(|text| text == "approved\n")
        })
        .await;
    assert!(
        harness.approval.resolve_token(session, &token).is_none(),
        "the owner's answer consumed the token"
    );
}

#[tokio::test(start_paused = true)]
async fn ac_22_group_approval_times_out() {
    let name = "group-timeout.txt";
    let harness = IngressHarness::new(write_turns(name));
    let target = write_target(&harness, name);
    let _binding = inherit_group(&harness);

    let session = ingest_addressed(&harness, "write file", "evt-22-timeout").await;
    harness
        .wait_until("the in-group prompt", || {
            last_approval_prompt(&harness).is_some()
        })
        .await;
    assert_eq!(
        harness.fixture.runtime.context.approval_timeout_ms(session),
        300_000,
        "a channel turn freezes the bot's 300-second default"
    );
    let token = approve_token(&last_approval_prompt(&harness).expect("a prompt").2);

    // Let the request future register its deadline future, then jump time.
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    tokio::time::advance(std::time::Duration::from_secs(301)).await;
    harness
        .wait_until("the timeout denial", || {
            harness
                .outbox_bodies()
                .iter()
                .any(|body| body == EXPIRED_BODY)
        })
        .await;
    assert_eq!(
        fs::read_to_string(&target).expect("the target is readable"),
        "before\n",
        "the timeout did not execute the tool"
    );
    assert!(
        harness.approval.resolve_token(session, &token).is_none(),
        "the timeout consumed the token"
    );
}

// ---------------------------------------------------------------------------
// AC-41: a dropped turn does not erase the pending backlog.
// ---------------------------------------------------------------------------

/// Every outbox row's `(body, reply_to, thread_id)`.
fn outbox_anchors(fixture: &ChannelFixture) -> Vec<(String, Option<String>, String)> {
    fixture
        .base
        .index
        .with_connection(|conn| {
            let mut statement = conn.prepare(
                "SELECT body, reply_to, thread_id FROM channel_outbox \
                 ORDER BY created_at, part_no",
            )?;
            let rows = statement.query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, String>(2)?,
                ))
            })?;
            rows.collect::<Result<Vec<_>, _>>()
        })
        .expect("read the outbox rows")
}

/// A group-topic event from `alice` that mentions the bot.
fn topic_event(
    fixture: &ChannelFixture,
    key: &rsia_daemon::channel::settings::BotKey,
    text: &str,
    external_id: &str,
) -> rsia_channel::InboundEvent {
    let mut event = event(fixture, key, "alice", Some(text), false, external_id);
    event.mentions_bot = true;
    event.target_id = PeerId::new("oc_group");
    event.thread_id = Some(ThreadId::new("th_1"));
    event
}

/// AC-41, the dangerous case: `/new` while a turn runs and another message is
/// queued behind it.
///
/// The finished turn resolves its conversation from the append-only scope row,
/// so its reply is still delivered, the queue slot is released by turn id, and
/// the conversation keeps dispatching. Each reply anchors on its own trigger.
#[tokio::test]
async fn ac_41_new_while_a_turn_runs_keeps_dispatching() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![
            ScriptedTurn::Text {
                chunks: vec!["first".to_string(), " reply".to_string()],
                delay: Some(Duration::from_secs(1)),
            },
            ScriptedTurn::Text {
                chunks: vec!["queued".to_string(), " reply".to_string()],
                delay: None,
            },
            ScriptedTurn::Text {
                chunks: vec!["third".to_string(), " reply".to_string()],
                delay: None,
            },
        ],
    );
    let key = fixture
        .bots()
        .into_iter()
        .next()
        .expect("one fixture bot")
        .key;
    let binding = insert_binding(
        &fixture.base,
        "oc_group",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );
    fixture
        .base
        .index
        .channel_activate_member(
            binding,
            &PeerId::new("alice"),
            Some("Alice"),
            Timestamp::from_millis(START),
        )
        .expect("the active member");
    fixture
        .base
        .index
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let topic = ConversationKey {
        channel_id: key.channel_id.clone(),
        bot_id: key.bot_id.clone(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        thread_id: Some(ThreadId::new("th_1")),
    };

    let trigger = topic_event(&fixture, &key, "run", "evt-run");
    let old_session = accepted(
        fixture
            .ingest(&key, trigger)
            .await
            .expect("the first message is admitted"),
    );
    fixture
        .wait_until("the first turn runs", || {
            fixture.service.queues().running(&topic).is_some()
        })
        .await;

    // A second message waits behind the running turn, in the same topic.
    accepted(
        fixture
            .ingest(&key, topic_event(&fixture, &key, "queued", "evt-queued"))
            .await
            .expect("the queued message is admitted"),
    );
    assert_eq!(fixture.service.queues().pending(&topic), 1);

    // `/new` moves the conversation pointer while the first turn still runs.
    let new_session = match fixture
        .ingest(&key, topic_event(&fixture, &key, "/new", "evt-new"))
        .await
        .expect("the command is decided")
    {
        IngestOutcome::Command { session_id } => session_id.expect("/new returns its session"),
        other => panic!("expected a command, got {other:?}"),
    };
    assert_ne!(new_session, old_session);

    // Both turn replies arrive even though the pointer already moved, and each
    // anchors on the message that triggered its turn.
    fixture
        .wait_until("both turn replies", || {
            let bodies: Vec<String> = outbox_anchors(&fixture)
                .into_iter()
                .map(|(body, _, _)| body)
                .collect();
            bodies.iter().any(|body| body == "first reply")
                && bodies.iter().any(|body| body == "queued reply")
        })
        .await;
    let rows = outbox_anchors(&fixture);
    let reply = |prefix: &str| {
        rows.iter()
            .find(|(text, _, _)| text.starts_with(prefix))
            .cloned()
            .unwrap_or_else(|| panic!("the {prefix} row"))
    };
    let (_, first_anchor, first_thread) = reply("first reply");
    assert_eq!(first_anchor.as_deref(), Some("om_evt-run"));
    assert_eq!(first_thread, "th_1");
    let (_, queued_anchor, _) = reply("queued reply");
    assert_eq!(
        queued_anchor.as_deref(),
        Some("om_evt-queued"),
        "the queued turn anchors on its own trigger, not the session's last inbound"
    );
    let (_, command_anchor, _) = reply("Switched to a new session");
    assert_eq!(command_anchor.as_deref(), Some("om_evt-new"));

    // The queue slot was released by turn id, so the conversation is idle and
    // the dispatcher can take the next message.
    fixture
        .wait_until("the queue is idle again", || {
            fixture.service.queues().running(&topic).is_none()
                && fixture.service.queues().pending(&topic) == 0
        })
        .await;

    let third_session = accepted(
        fixture
            .ingest(&key, topic_event(&fixture, &key, "after", "evt-after"))
            .await
            .expect("the next message is admitted"),
    );
    assert_eq!(
        third_session, new_session,
        "the conversation keeps dispatching in its new session"
    );
    fixture
        .wait_until("the third turn replies", || {
            outbox_anchors(&fixture)
                .iter()
                .any(|(body, _, _)| body == "third reply")
        })
        .await;
}

/// AC-41, the last wedge path: the conversation pointer and the frozen scope
/// row are both gone when the turn ends (a binding hard delete mid-turn).
///
/// No reply can be addressed, but the queue still owns the turn id, so its slot
/// is released and the item queued behind it dispatches instead of parking the
/// conversation forever.
#[tokio::test]
async fn ac_41_a_vanished_conversation_still_releases_the_queue() {
    let fixture = ChannelFixture::new(
        vec![bot("pa")],
        vec![
            ScriptedTurn::Text {
                chunks: vec!["first".to_string(), " reply".to_string()],
                delay: Some(Duration::from_secs(1)),
            },
            ScriptedTurn::Text {
                chunks: vec!["second".to_string(), " reply".to_string()],
                delay: Some(Duration::from_millis(200)),
            },
        ],
    );
    let key = fixture
        .bots()
        .into_iter()
        .next()
        .expect("one fixture bot")
        .key;
    let binding = insert_binding(
        &fixture.base,
        "oc_group",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );
    fixture
        .base
        .index
        .channel_activate_member(
            binding,
            &PeerId::new("alice"),
            Some("Alice"),
            Timestamp::from_millis(START),
        )
        .expect("the active member");
    fixture
        .base
        .index
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");

    let topic = ConversationKey {
        channel_id: key.channel_id.clone(),
        bot_id: key.bot_id.clone(),
        target_kind: TargetKind::Group,
        target_id: PeerId::new("oc_group"),
        thread_id: Some(ThreadId::new("th_1")),
    };

    let first_turn = match fixture
        .ingest(&key, topic_event(&fixture, &key, "run", "evt-gone-1"))
        .await
        .expect("the first message is admitted")
    {
        IngestOutcome::Accepted { turn_id, .. } => turn_id,
        other => panic!("expected an accepted turn, got {other:?}"),
    };
    fixture
        .wait_until("the first turn runs", || {
            fixture.service.queues().running(&topic) == Some(first_turn)
        })
        .await;

    let second_turn = match fixture
        .ingest(&key, topic_event(&fixture, &key, "queued", "evt-gone-2"))
        .await
        .expect("the queued message is admitted")
    {
        IngestOutcome::Accepted { turn_id, .. } => turn_id,
        other => panic!("expected an accepted turn, got {other:?}"),
    };
    assert_eq!(fixture.service.queues().pending(&topic), 1);

    // Remove both rows the fan-out resolves a conversation from.
    fixture
        .base
        .index
        .with_connection(|conn| {
            conn.execute("DELETE FROM channel_session_scopes", [])?;
            conn.execute("DELETE FROM channel_conversations", [])?;
            Ok::<(), rusqlite::Error>(())
        })
        .expect("the frozen rows are removable");

    fixture
        .wait_until("the queued item dispatches after the release", || {
            fixture.service.queues().running(&topic) == Some(second_turn)
        })
        .await;
    fixture
        .wait_until("the conversation is idle again", || {
            fixture.service.queues().running(&topic).is_none()
                && fixture.service.queues().pending(&topic) == 0
        })
        .await;
    assert!(
        !outbox_anchors(&fixture)
            .iter()
            .any(|(body, _, _)| body == "second reply"),
        "no reply could be addressed once the conversation rows were gone"
    );
}

#[tokio::test]
async fn ac_41_stop_keeps_backlog_until_the_next_turn() {
    let harness = IngressHarness::new(vec![hang_turn(), text_turn()]);
    make_shared(&harness.fixture);
    let binding = owner_group(&harness);
    let key = harness.group_key("pa", "oc_group", None);

    let first = ingest_addressed(&harness, "work", "evt-41-stop-work").await;
    harness
        .wait_until("the in-flight turn", || {
            harness.service.queues().running(&key).is_some()
        })
        .await;
    let running = harness
        .service
        .queues()
        .running(&key)
        .expect("the running turn");
    wait_for_context_built(&harness, first).await;
    tokio::task::yield_now().await;

    let quiet = ingest_quiet(
        &harness,
        "what time do we leave tomorrow?",
        "evt-41-quiet",
        None,
    )
    .await;
    assert_eq!(
        quiet,
        IngestOutcome::Rejected(rsia_channel::RejectReason::NotAddressed)
    );
    assert_eq!(harness.pending_count(binding, None), 1);

    let stopped = command(&harness, "/stop", "evt-41-stop").await;
    assert_eq!(stopped, Some(first), "/stop names the running session");
    wait_turn_closed(&harness, first).await;
    assert_eq!(
        harness.pending_count(binding, None),
        1,
        "/stop does not discard the backlog"
    );
    assert_eq!(pending_at(&harness, &key, binding, 29), 1, "inside the TTL");
    assert_eq!(pending_at(&harness, &key, binding, 31), 0, "expired at 31m");

    // The fixture has no channel event loop, so release the canceled turn's
    // queue slot by hand. `/new` then gives the next turn a fresh session, so
    // the test does not depend on how quickly the canceled turn's gate drops.
    harness.service.queues().finished(&key, running);
    harness
        .wait_until("the queue slot is released", || {
            harness.service.queues().running(&key).is_none()
        })
        .await;
    let new_session = command(&harness, "/new", "evt-41-stop-new")
        .await
        .expect("/new creates a session");
    assert_ne!(new_session, first);
    let later = ingest_addressed(&harness, "later", "evt-41-later").await;
    assert_eq!(later, new_session, "the next turn runs in the new session");
    harness
        .wait_until("the backlog is injected", || backlog_was_injected(&harness))
        .await;
    assert_eq!(
        harness.pending_count(binding, None),
        0,
        "dequeue deletes the rows after freezing them"
    );
}

#[tokio::test]
async fn ac_41_new_keeps_backlog_until_the_next_turn() {
    let harness = IngressHarness::new(vec![text_turn()]);
    make_shared(&harness.fixture);
    let binding = owner_group(&harness);
    let key = harness.group_key("pa", "oc_group", None);

    let quiet = ingest_quiet(
        &harness,
        "what time do we leave tomorrow?",
        "evt-41-quiet-new",
        None,
    )
    .await;
    assert_eq!(
        quiet,
        IngestOutcome::Rejected(rsia_channel::RejectReason::NotAddressed)
    );
    assert_eq!(harness.pending_count(binding, None), 1);
    assert_eq!(
        pending_at(&harness, &key, binding, 0),
        1,
        "the row is inside the TTL at ingest"
    );

    let new_session = command(&harness, "/new", "evt-41-new")
        .await
        .expect("/new creates a session");
    assert_eq!(
        harness.pending_count(binding, None),
        1,
        "/new does not discard the backlog"
    );
    assert_eq!(pending_at(&harness, &key, binding, 29), 1, "inside the TTL");
    assert_eq!(pending_at(&harness, &key, binding, 31), 0, "expired at 31m");

    let later = ingest_addressed(&harness, "later", "evt-41-later").await;
    assert_eq!(
        later, new_session,
        "the new conversation runs the next turn"
    );
    harness
        .wait_until("the backlog is injected", || backlog_was_injected(&harness))
        .await;
    assert_eq!(
        harness.pending_count(binding, None),
        0,
        "the later turn freezes and deletes the rows"
    );
}

// ---------------------------------------------------------------------------
// AC-33 / AC-40: narrowing is immediate, widening waits for a new session.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_33_narrow_now_widen_on_new() {
    let harness = IngressHarness::new(turns(2));
    make_shared(&harness.fixture);
    let binding = owner_group(&harness);

    let old = ingest_addressed(&harness, "hi", "evt-33-1").await;
    wait_turn_closed(&harness, old).await;
    assert_eq!(
        harness.scope_row(old),
        Some(("read_only".to_string(), Some("shared".to_string())))
    );

    let read_only = start(&harness.fixture, old, true);
    assert_eq!(tool_ids(&read_only), ["fs.list", "fs.read"]);
    drop(read_only);

    // Narrowing the binding applies to the very next turn.
    harness
        .index()
        .channel_set_binding_tools(
            binding,
            GroupToolProfile::None,
            None,
            Timestamp::from_millis(START),
        )
        .expect("narrow to none");
    let narrowed = start(&harness.fixture, old, true);
    assert!(
        tool_ids(&narrowed).is_empty(),
        "none narrows the running session immediately"
    );
    drop(narrowed);

    // Widening back does not enlarge the existing session.
    harness
        .index()
        .channel_set_binding_tools(
            binding,
            GroupToolProfile::Inherit,
            None,
            Timestamp::from_millis(START),
        )
        .expect("widen to inherit");
    let still_frozen = start(&harness.fixture, old, true);
    assert_eq!(
        tool_ids(&still_frozen),
        ["fs.list", "fs.read"],
        "the frozen read_only row wins over the wider binding"
    );
    drop(still_frozen);

    // `/new` uses the new profile.
    let new_session = command(&harness, "/new", "evt-33-new")
        .await
        .expect("/new creates a session");
    assert_eq!(
        harness.scope_row(new_session),
        Some(("inherit".to_string(), None))
    );
    let widened = start(&harness.fixture, new_session, true);
    assert_eq!(
        tool_ids(&widened),
        expected_inherit_tools(&harness.fixture),
        "/new widens to inherit"
    );
    drop(widened);

    // The old session keeps its frozen row.
    let old_again = start(&harness.fixture, old, true);
    assert_eq!(
        tool_ids(&old_again),
        ["fs.list", "fs.read"],
        "the old session never widens"
    );
}

#[tokio::test]
async fn ac_40_session_scope_survives_new() {
    let harness = IngressHarness::new(turns(2));
    make_shared(&harness.fixture);
    let binding = owner_group(&harness);

    let session_a = ingest_addressed(&harness, "hi", "evt-40-1").await;
    wait_turn_closed(&harness, session_a).await;
    assert_eq!(
        harness.scope_row(session_a),
        Some(("read_only".to_string(), Some("shared".to_string())))
    );

    harness
        .index()
        .channel_set_binding_tools(
            binding,
            GroupToolProfile::Inherit,
            None,
            Timestamp::from_millis(START),
        )
        .expect("widen the binding");
    let session_b = command(&harness, "/new", "evt-40-new")
        .await
        .expect("/new creates a session");
    assert_eq!(
        harness.scope_row(session_b),
        Some(("inherit".to_string(), None)),
        "the new session records the wider profile"
    );

    let new_turn = start(&harness.fixture, session_b, true);
    assert_eq!(
        tool_ids(&new_turn),
        expected_inherit_tools(&harness.fixture)
    );
    drop(new_turn);

    let old_turn = start(&harness.fixture, session_a, true);
    assert_eq!(
        tool_ids(&old_turn),
        ["fs.list", "fs.read"],
        "a turn on the old session_id still uses its frozen row"
    );
}

// ---------------------------------------------------------------------------
// AC-34: both hashes cover the frozen scope.
// ---------------------------------------------------------------------------

#[test]
fn ac_34_hashes_cover_the_scope() {
    let fixture = Fixture::new(Vec::new());
    let session = new_session(&fixture, "channel-group");
    let binding = insert_binding(
        &fixture,
        "oc_hashes",
        GroupToolProfile::Inherit,
        None,
        MemoryInjection::On,
    );
    insert_scope(
        &fixture,
        session,
        binding,
        "oc_hashes",
        GroupToolProfile::Inherit,
        None,
    );

    let group = start(&fixture, session, true);
    let group_tool_hash = group.build.context.tool_policy_hash().clone();
    let group_prompt_hash = group.build.context.prompt_inputs_hash().clone();
    drop(group);

    let direct = start(&fixture, fixture.session, false);
    assert_ne!(
        direct.build.context.tool_policy_hash(),
        &group_tool_hash,
        "a group tool set hashes differently from the direct preset"
    );
    assert_ne!(
        direct.build.context.prompt_inputs_hash(),
        &group_prompt_hash,
        "the frozen group record enters the prompt hash"
    );
    drop(direct);

    // Changing the frozen profile changes both hashes on the next turn.
    fixture
        .index
        .channel_set_binding_tools(
            binding,
            GroupToolProfile::None,
            None,
            Timestamp::from_millis(START),
        )
        .expect("narrow the binding");
    let narrowed = start(&fixture, session, true);
    assert_ne!(
        narrowed.build.context.tool_policy_hash(),
        &group_tool_hash,
        "the narrower tool set changes the tool hash"
    );
    assert_ne!(
        narrowed.build.context.prompt_inputs_hash(),
        &group_prompt_hash,
        "the narrower scope changes the prompt hash"
    );
}

// ---------------------------------------------------------------------------
// AC-38: a local attach reads the same frozen scope.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_38_local_attach_keeps_the_scope() {
    let harness = IngressHarness::new(turns(2));
    make_shared(&harness.fixture);
    let binding = owner_group(&harness);

    let session = ingest_addressed(&harness, "hi", "evt-38-1").await;
    wait_turn_closed(&harness, session).await;

    let local = start(&harness.fixture, session, false);
    assert_eq!(
        tool_ids(&local),
        ["fs.list", "fs.read"],
        "a local attach keeps the read_only scope"
    );
    drop(local);

    // Widen the binding and start a new session; the old one stays read-only
    // even when a local client attaches to it.
    harness
        .index()
        .channel_set_binding_tools(
            binding,
            GroupToolProfile::Inherit,
            None,
            Timestamp::from_millis(START),
        )
        .expect("widen the binding");
    let _new_session = command(&harness, "/new", "evt-38-new")
        .await
        .expect("/new creates a session");

    let attached_again = start(&harness.fixture, session, false);
    assert_eq!(
        tool_ids(&attached_again),
        ["fs.list", "fs.read"],
        "attaching back to the old session never widens it"
    );
}

// ---------------------------------------------------------------------------
// AC-39: any active member may stop the conversation.
// ---------------------------------------------------------------------------

#[tokio::test]
async fn ac_39_member_stop_works() {
    let harness = IngressHarness::new(vec![hang_turn()]);
    let binding = owner_group(&harness);
    harness.add_member(binding, "bob", Some("Bob"));

    let session = ingest_addressed(&harness, "work", "evt-39-1").await;
    harness
        .wait_until("the turn is active", || {
            harness.fixture.runtime.active.active(session).is_some()
        })
        .await;

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/stop", "evt-39-stop", None))
        .await
        .expect("/stop is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Command {
            session_id: Some(session)
        },
        "a member's /stop is a command, not a turn"
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Stopped")
    );
    harness
        .wait_until("the turn ends", || {
            harness.fixture.runtime.active.active(session).is_none()
        })
        .await;

    // The same member still cannot switch the session.
    let new = harness
        .ingest(harness.group_text_event("pa", "oc_group", "bob", "/new", "evt-39-new", None))
        .await
        .expect("/new is decided");
    assert_eq!(
        new,
        IngestOutcome::Command {
            session_id: Some(session)
        },
        "a member's /new changes nothing"
    );
    assert_eq!(
        harness
            .conversation_for(&harness.group_key("pa", "oc_group", None))
            .expect("the conversation exists")
            .session_id,
        session
    );
}

#[tokio::test]
async fn ac_new_reports_the_model_to_the_group_owner_only() {
    let harness = IngressHarness::new(Vec::new());
    let binding = harness.bind_group("pa", "oc_group", BindingStatus::Normal);
    harness.add_member(binding, "alice", Some("Alice"));
    harness.add_member(binding, "bob", Some("Bob"));
    harness
        .index()
        .channel_transfer_owner(binding, &PeerId::new("alice"))
        .expect("transfer the owner");
    std::fs::write(
        harness.fixture.paths.root.join("config.toml"),
        NO_MODEL_CONFIG,
    )
    .expect("the model-less deployment");
    let sessions_before = harness.all_sessions().len();

    let outcome = harness
        .ingest(harness.group_text_event("pa", "oc_group", "alice", "/new", "evt-owner-new", None))
        .await
        .expect("/new is decided");
    let IngestOutcome::Command {
        session_id: Some(session),
    } = outcome
    else {
        panic!("the owner's /new did not create a session: {outcome:?}");
    };
    let short = short_session(session);
    assert_eq!(
        harness.outbox_bodies(),
        vec![format!("Switched to a new session {short}")]
    );
    let text = harness
        .wait_for_log("channel.command.model_info_failed")
        .await;
    assert!(text.contains("reason=NotFound"), "{text}");
    let logged = harness
        .log_text()
        .matches("channel.command.model_info_failed")
        .count();

    let outcome = harness
        .ingest(harness.group_text_event(
            "pa",
            "oc_group",
            "bob",
            "/new",
            "evt-non-owner-new",
            None,
        ))
        .await
        .expect("/new is decided");
    assert_eq!(
        outcome,
        IngestOutcome::Command {
            session_id: Some(session)
        }
    );
    assert_eq!(
        harness.outbox_bodies().last().map(String::as_str),
        Some("Only the Owner can run this command in a group")
    );
    assert_eq!(
        harness
            .log_text()
            .matches("channel.command.model_info_failed")
            .count(),
        logged,
        "a non-Owner command resolves no model"
    );
    assert_eq!(
        harness.all_sessions().len(),
        sessions_before + 1,
        "only the Owner's /new created a session"
    );
}
