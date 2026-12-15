#![allow(dead_code, unused_imports)]
//! Long-session replay for append-only history (spec 35.1 AC-9, AC-10).
//!
//! The committed regression is synthetic: a goal followed by 120 turns of
//! `continue` traffic. The real 87.2 session is never committed; its replay is
//! an opt-in test selected with `RSIA_REPLAY_SESSION`.
//!
//! `replay_fidelity`: this test rebuilds requests and event state from the
//! log only. It never calls a provider, and the provider's own cache reuse is
//! not asserted here (AC-11 is the manual live check).

use std::collections::BTreeMap;
use std::fs;

use rsia_core::config::ReasoningFormat;
use rsia_core::context::prefix::{PrefixChangeReason, PrefixRequest, PrefixState, PrefixTracker};
use rsia_core::context::turn_context::history_entries;
use rsia_core::context::wire::map_messages;
use rsia_core::context::{
    BudgetInput, ContextBudget, HistoryEntry, HistoryPolicy, build_budgeted_context,
};
use rsia_core::surface::project;
use rsia_extension::{BudgetClass, Segment, SegmentKind};
use rsia_protocol::{
    AgentId, ContentBlock, Event, EventId, MessageId, MessageRole, MessageSource, PresetId,
    SessionEvent, SessionHeader, SessionId, SessionMessage, Timestamp, TurnId, WorkspaceId,
};

const SYNTHETIC_GOAL: &str = "SYNTHETIC_GOAL_MARKER";

fn timestamp(seq: u64) -> Timestamp {
    Timestamp::from_millis(seq as i64)
}

fn message(role: MessageRole, text: &str, seq: u64) -> SessionMessage {
    SessionMessage::new(
        MessageId::new(),
        role,
        vec![ContentBlock::Text { text: text.into() }],
        MessageSource {
            producer: "synthetic".into(),
            form: None,
        },
        None,
        false,
        timestamp(seq),
    )
    .expect("the synthetic message is valid")
}

fn event(session_id: SessionId, seq: u64, event: SessionEvent) -> Event {
    Event::new(
        EventId::new(),
        session_id,
        seq,
        event,
        None,
        None,
        timestamp(seq),
    )
    .expect("the synthetic event is valid")
}

fn context_built(turn_id: TurnId, seq: u64) -> SessionEvent {
    SessionEvent::ContextBuilt {
        turn_id,
        model_call_index: 0,
        context_hash: format!("context-{seq}"),
        system_prompt_hash: "system".into(),
        snapshot_hash: None,
        tokens_estimated: 10,
        segments: Vec::new(),
        truncated: Vec::new(),
        tool_table_tokens: None,
        truncated_total: None,
        deduped: Vec::new(),
        skill_skipped: Vec::new(),
        model_context_window: None,
        model_input_limit: None,
        model_output_reservation: None,
        model_window_source: None,
        model_input_source: None,
        model_limit_source: None,
        estimate_ratio: None,
        estimate_factor: None,
        fallback: None,
        observed_above_window: None,
        catalog_status: None,
        model_capability_vision_source: None,
        history_first_seq: None,
        history_last_seq: None,
        history_entry_count: None,
        history_wire_message_count: None,
        history_prefix_hash: None,
        prefix_state: None,
    }
}

/// A goal followed by 120 turns of follow-up traffic.
fn synthetic_events() -> Vec<Event> {
    let session_id = SessionId::parse("01JCE7Y8Z6QK4M2N8V3T5B9X1B").expect("session id");
    let mut events = Vec::new();
    events.push(event(
        session_id,
        1,
        SessionEvent::Header(SessionHeader {
            id: session_id,
            format_version: 2,
            created_at: timestamp(1),
            cwd: Some("/work".into()),
            parent_session_id: None,
            delegation_depth: 0,
            origin: "registry".into(),
            agent_id: Some(AgentId::parse("agent-a").expect("agent")),
            workspace_id: Some(WorkspaceId::parse("workspace-a").expect("workspace")),
            workspace_generation: Some(0),
            preset_id: Some(PresetId::parse("01ARZ3NDEKTSV4RRFFQ69G5FAX").expect("preset")),
            preset_generation: Some(1),
            security_profile: None,
        }),
    ));
    events.push(event(
        session_id,
        2,
        SessionEvent::Message(message(
            MessageRole::User,
            &format!("{SYNTHETIC_GOAL}: keep this request"),
            2,
        )),
    ));
    let mut seq = 3;
    for turn in 0..120 {
        events.push(event(
            session_id,
            seq,
            SessionEvent::Message(message(MessageRole::User, &format!("continue {turn}"), seq)),
        ));
        seq += 1;
        events.push(event(
            session_id,
            seq,
            SessionEvent::Message(message(MessageRole::Assistant, "answer", seq)),
        ));
        seq += 1;
        events.push(event(session_id, seq, context_built(TurnId::new(), seq)));
        seq += 1;
    }
    events
}

fn parse_events(text: &str) -> Vec<Event> {
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("the fixture line is a valid event"))
        .collect()
}

fn goal_message_id(all: &[Event], marker: &str) -> rsia_protocol::MessageId {
    all.iter()
        .find_map(|event| {
            match &event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::User
                    && message.content.iter().any(|block| {
                        matches!(block, ContentBlock::Text { text } if text.contains(marker))
                    }) =>
            {
                Some(message.id)
            }
            _ => None,
        }
        })
        .expect("the original goal message is in the replay")
}

fn build_for(events_so_far: &[Event]) -> (Vec<HistoryEntry>, rsia_core::context::BuiltContext) {
    let surface = project(events_so_far).expect("the prefix of the log projects");
    let history = history_entries(events_so_far, &surface).expect("history resolves");
    let request = Box::leak(Box::new(rsia_extension::ContextRequest::new(
        events_so_far[0].session_id,
        TurnId::new(),
        PresetId::new(),
        0,
        WorkspaceId::parse("workspace-a").unwrap(),
        "/tmp",
    )));
    let built = build_budgeted_context(BudgetInput {
        request,
        segments: vec![
            Segment::new(
                SegmentKind::SafetyPreamble,
                "s",
                "safe",
                0,
                BudgetClass::Fixed,
                true,
            ),
            Segment::new(
                SegmentKind::BasePrompt,
                "b",
                "base",
                0,
                BudgetClass::Fixed,
                true,
            ),
        ],
        deduped: Vec::new(),
        history: &history,
        history_policy: HistoryPolicy::AppendOnly,
        history_pin: None,
        tool_table_json: "[]",
        tools: &[],
        tool_count: 0,
        budget: ContextBudget::default(),
        context_window: 1_000_000,
        call_input_limit: 981_808,
        model_max_output_tokens: 8_192,
        reserved_output_tokens: 0,
        system_prompt_hash: "replay",
        truncated_total_prior: 0,
    })
    .expect("the replay request fits the 1M window");
    (history, built)
}

fn assert_goal_retained(all: &[Event], marker: &str, minimum_builds: usize) {
    let goal_id = goal_message_id(all, marker);
    let goal_seq = all
        .iter()
        .find(|event| {
            matches!(
                &event.event,
                SessionEvent::Message(message) if message.id == goal_id
            )
        })
        .expect("the goal message has a seq")
        .seq;
    let mut checked = 0usize;
    for event in all {
        if !matches!(&event.event, SessionEvent::ContextBuilt { .. }) || event.seq <= goal_seq {
            continue;
        }
        let prefix = &all[..=all
            .iter()
            .position(|candidate| candidate.seq == event.seq)
            .expect("the log is indexed")];
        let (_, built) = build_for(prefix);
        assert!(
            built
                .outbound_history
                .iter()
                .any(|message| message.id == goal_id),
            "the goal is missing from the replay at seq {}",
            event.seq
        );
        checked += 1;
    }
    assert!(
        checked >= minimum_builds,
        "the replay exercised only {checked} calls"
    );
}

fn assert_adjacent_prefixes(all: &[Event]) {
    let tracker = PrefixTracker::detached();
    let mut previous: Option<(u64, Vec<HistoryEntry>)> = None;
    let mut observed = false;
    for event in all {
        if !matches!(&event.event, SessionEvent::ContextBuilt { .. }) {
            continue;
        }
        let prefix = &all[..=all
            .iter()
            .position(|candidate| candidate.seq == event.seq)
            .expect("the log is indexed")];
        let (history, _) = build_for(prefix);
        if history.is_empty() {
            continue;
        }
        if let Some((previous_seq, previous_history)) = previous.as_ref() {
            let compacted = all.iter().any(|candidate| {
                candidate.seq > *previous_seq
                    && candidate.seq < event.seq
                    && matches!(&candidate.event, SessionEvent::Compaction { .. })
            });
            if compacted {
                tracker.reset();
                previous = Some((event.seq, history));
                continue;
            }
            let wire = map_messages(
                &history
                    .iter()
                    .map(|entry| entry.message.clone())
                    .collect::<Vec<_>>(),
                ReasoningFormat::OpenRouter,
                &BTreeMap::new(),
            );
            let observation = tracker.observe(PrefixRequest {
                route: "replay",
                system_prompt_hash: "replay",
                tool_policy_hash: "replay",
                wire_messages: &wire,
                history_wire_messages: &wire,
                first_seq: history.first().map_or(0, |entry| entry.seq),
                last_seq: history.last().map_or(0, |entry| entry.seq),
                history_entry_count: history.len(),
                now_ms: event.seq,
                explicit_reason: PrefixChangeReason::Unknown,
            });
            assert!(
                history.last().map_or(0, |entry| entry.seq)
                    >= previous_history.last().map_or(0, |entry| entry.seq),
                "the replay history must grow at seq {}",
                event.seq
            );
            if observed {
                assert_eq!(
                    observation.history.state,
                    PrefixState::Extended,
                    "the replayed history at seq {} was not a prefix",
                    event.seq
                );
            }
            observed = true;
            assert_ne!(observation.history.prefix_hash, [0u8; 32]);
        }
        previous = Some((event.seq, history));
    }
}

#[test]
fn a_long_synthetic_session_keeps_the_original_goal() {
    let all = synthetic_events();
    assert_goal_retained(&all, SYNTHETIC_GOAL, 100);
}

#[test]
fn synthetic_adjacent_histories_are_prefixes() {
    let all = synthetic_events();
    assert_adjacent_prefixes(&all);
}

#[test]
#[ignore = "requires RSIA_REPLAY_SESSION pointing at a local 87.2 event log"]
fn the_real_87_2_session_keeps_the_original_goal_when_requested() {
    let path = std::env::var("RSIA_REPLAY_SESSION")
        .expect("set RSIA_REPLAY_SESSION to a local 87.2 events JSONL");
    let text = fs::read_to_string(path).expect("the replay log is readable");
    let all = parse_events(&text);
    assert_goal_retained(&all, "p87.2-subagent-execution.md", 100);
    assert_adjacent_prefixes(&all);
}
