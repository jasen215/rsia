#![allow(dead_code, unused_imports)]
//! The 87.2 acceptance table (spec §4, AC-1, AC-4, AC-6, AC-8, AC-9, AC-12,
//! plus the no-budget case).
//!
//! Tests for the remaining ACs live with their task: AC-2 in
//! `rsia-core/tests/rsia_core_suite/task_tools.rs`, AC-3/18 in `subagent_job.rs`, AC-5/10/11/14/
//! 20/21/22 in `subagent_delegate.rs` and `subagent_recovery.rs`, AC-7/16 in
//! `task_tools.rs`, AC-13 in `subagent_completion.rs`, AC-15 in
//! `subagent_delegate.rs` and `subagent_lease.rs`, AC-17 in
//! `rsia-storage/tests/rsia_storage_suite/subagent_session.rs`, AC-19 in `subagent_compaction.rs`
//! and `subagent_context.rs`.
//!
//! Every test here drives the real method layer: `turn.start` runs the real
//! tooling, `task.delegate` runs the real supervisor, and each child is a real
//! session with its own log, context row, turn, and archive.

#![cfg(unix)]

use crate::support;

use std::collections::BTreeSet;
use std::sync::Arc;

use rsia_core::context::turn_context::TurnContextStore as _;
use rsia_core::turn::SessionMeter;
use rsia_protocol::{SessionEvent, SessionId, TaskId, UlidId};
use rsia_storage::SqliteTurnContextStore;
use rsia_storage::registry::Registry;
use support::delegating::{
    DelegatingProvider, Plan, args, delegations, finish_turn, read_log, start_turn, tool_result,
    total_sessions, turn_tokens,
};
use support::method_fixture::Fixture;

fn provider(plan: Plan) -> Arc<DelegatingProvider> {
    DelegatingProvider::new(plan)
}

fn child_of(fixture: &Fixture) -> SessionId {
    let child: SessionId =
        serde_json::from_value(delegations(fixture)[0]["child_session_id"].clone())
            .expect("a child session id");
    child
}

fn tool_ids(fixture: &Fixture, session: SessionId) -> Vec<String> {
    let store = SqliteTurnContextStore::new(fixture.paths.clone(), Arc::clone(&fixture.index));
    let stored = store
        .latest(session)
        .expect("the context store reads")
        .expect("the session has a stored context");
    stored
        .frozen
        .tools
        .iter()
        .map(|spec| spec.id.as_str().to_owned())
        .collect()
}

#[tokio::test]
async fn a_delegation_creates_one_child_with_its_own_log_and_parent_link() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:hello"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(
        total_sessions(&fixture),
        2,
        "the parent and exactly one child"
    );
    let child = child_of(&fixture);

    // The parent row names the child's parent; the child row names the reverse.
    let row = fixture.registry.get_session(child).expect("the child row");
    assert_eq!(row.parent_session_id, Some(fixture.session));
    let parent_row = fixture
        .registry
        .get_session(fixture.session)
        .expect("the parent row");
    assert_eq!(parent_row.parent_session_id, None);

    // The child has its own log: a header carrying the parentage, its task
    // envelope, and one turn. The parent log carries none of the child's turns.
    let events = read_log(&fixture, child);
    let SessionEvent::Header(header) = &events[0].event else {
        panic!("a session log starts with its header");
    };
    assert_eq!(header.id, child);
    assert_eq!(header.parent_session_id, Some(fixture.session));
    assert_eq!(header.delegation_depth, 1);
    assert!(
        events
            .iter()
            .any(|event| matches!(event.event, SessionEvent::TurnStart { .. })),
        "the child runs its own turn"
    );
    let parent_headers: Vec<SessionId> = read_log(&fixture, fixture.session)
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Header(header) => Some(header.id),
            _ => None,
        })
        .collect();
    assert_eq!(
        parent_headers,
        vec![fixture.session],
        "the parent log has only its own header"
    );

    // The delegation event names the same task and child, and the parent's
    // result points at the child body instead of copying it.
    let delegated = delegations(&fixture);
    assert_eq!(delegated.len(), 1);
    assert_eq!(
        serde_json::from_value::<TaskId>(delegated[0]["task_id"].clone()).expect("a task id"),
        TaskId::from_ulid(child.into_inner())
    );
    assert_eq!(tool_result(&fixture, call)["summary"], "hello");
}

#[tokio::test]
async fn the_child_tools_are_a_parent_subset_with_complete_and_no_delegate() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:hello"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;
    let child = child_of(&fixture);

    let parent: BTreeSet<String> = tool_ids(&fixture, fixture.session).into_iter().collect();
    let child_tools = tool_ids(&fixture, child);
    let child_set: BTreeSet<String> = child_tools.iter().cloned().collect();

    assert!(parent.contains("task.delegate"));
    assert!(parent.contains("memory.write"));
    assert!(!parent.contains("task.complete"));
    assert!(child_set.contains("task.complete"));
    assert!(!child_set.contains("task.delegate"));
    assert!(
        !child_set.contains("memory.write"),
        "agent memory is parent-only (spec 128 §3.5)"
    );

    // The child set is exactly the parent set minus the two parent-only tools,
    // plus the child's own `task.complete`.
    let child_rest: BTreeSet<String> = child_set
        .iter()
        .filter(|id| id.as_str() != "task.complete")
        .cloned()
        .collect();
    let parent_without_delegate: BTreeSet<String> = parent
        .iter()
        .filter(|id| {
            !matches!(id.as_str(), "task.delegate" | "memory.write")
                && !rsia_core::tools::goal::GOAL_TOOL_IDS.contains(&id.as_str())
        })
        .cloned()
        .collect();
    assert_eq!(
        child_rest, parent_without_delegate,
        "the child set is the parent set minus the delegate"
    );

    // The recorded delegation grant is exactly that subset, so the gate and the
    // child context agree.
    let recorded: BTreeSet<String> = delegations(&fixture)[0]["tools"]
        .as_array()
        .expect("a tool list")
        .iter()
        .map(|tool| tool.as_str().expect("a tool id").to_owned())
        .collect();
    assert_eq!(recorded, child_rest);
}

#[tokio::test]
async fn an_always_policy_keeps_the_approval_tools_visible_to_the_child() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:no file written"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_preset_approval("always");
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;
    let child = child_of(&fixture);

    let child_tools = tool_ids(&fixture, child);
    assert!(
        child_tools.iter().any(|id| id == "fs.write"),
        "an approval-required write tool stays visible: {child_tools:?}"
    );
    assert!(
        child_tools.iter().any(|id| id == "shell.exec"),
        "an approval-required shell tool stays visible: {child_tools:?}"
    );
}

#[tokio::test]
async fn parent_usage_includes_child_usage_without_reservations() {
    let alpha = rsia_protocol::ToolCallId::new();
    let beta = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(alpha, args("ok:alpha")), (beta, args("ok:beta"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_agent_session_budget(100, 100);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, alpha)["status"], "completed");
    assert_eq!(tool_result(&fixture, beta)["status"], "completed");

    let delegated = delegations(&fixture);
    assert_eq!(delegated.len(), 2, "both delegations complete");
    let children: Vec<SessionId> = delegated
        .iter()
        .map(|payload| {
            serde_json::from_value::<SessionId>(payload["child_session_id"].clone())
                .expect("a child session id")
        })
        .collect();

    // The parent's Session meter folds its own turn and each direct child.
    let parent_usage = fixture.runtime.session_meter.usage(fixture.session).budget;
    let (parent_in, parent_out) = turn_tokens(&fixture, fixture.session);
    let mut child_in = 0;
    let mut child_out = 0;
    for child in &children {
        let (tin, tout) = turn_tokens(&fixture, *child);
        assert!(tin > 0 && tout > 0, "the child turn recorded usage");
        child_in += tin;
        child_out += tout;
    }
    assert_eq!(parent_in, 26, "the parent turn made two 13/7 calls");
    assert!(child_in > 0);
    assert_eq!(
        parent_usage.tokens_in,
        parent_in + child_in,
        "the parent folds its children's input tokens"
    );
    assert_eq!(
        parent_usage.tokens_out,
        parent_out + child_out,
        "the parent folds its children's output tokens"
    );
}

#[tokio::test]
async fn a_committed_child_exhausts_the_parent_before_its_next_model_call() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:child"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_agent_session_budget(14, 0);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, call)["status"], "completed");
    assert_eq!(turn_tokens(&fixture, fixture.session).0, 13);
    let total = fixture.runtime.session_meter.usage(fixture.session);
    assert!(total.budget.tokens_in >= 14);
    assert!(
        read_log(&fixture, fixture.session)
            .iter()
            .any(|event| matches!(
                event.event,
                SessionEvent::TurnEnd {
                    reason: rsia_protocol::TurnEndReason::BudgetExceeded,
                    ..
                }
            ))
    );
}

#[tokio::test]
async fn a_completed_result_equals_the_parent_tool_result() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:the answer"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;
    let child = child_of(&fixture);

    let (child_seq, child_payload) = read_log(&fixture, child)
        .into_iter()
        .find_map(|event| match &event.event {
            SessionEvent::Custom { kind, payload, .. }
                if kind == rsia_protocol::TASK_RESULT_KIND =>
            {
                Some((event.seq, payload.clone()))
            }
            _ => None,
        })
        .expect("the child records its result");
    let child_envelope = &child_payload["result"];
    let parent_tool = tool_result(&fixture, call);
    assert_eq!(child_envelope, &parent_tool, "one envelope, two readers");
    assert_eq!(parent_tool["status"], "completed");
    assert_eq!(parent_tool["summary"], "the answer");

    // The parent's durable result event points at that child body.
    let parent_event = &fixture
        .events()
        .into_iter()
        .find_map(|event| match event.event {
            SessionEvent::Custom { kind, payload, .. }
                if kind == rsia_protocol::TASK_RESULT_KIND =>
            {
                Some(payload)
            }
            _ => None,
        })
        .expect("the parent records the result pointer");
    assert!(parent_event.get("result").is_none());
    assert_eq!(parent_event["result_seq"], child_seq);
}

#[tokio::test]
async fn a_failed_child_does_not_stop_the_parent_turn() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("fail:could not finish"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    let finished = finish_turn(&mut fixture).await;

    assert_eq!(
        finished["payload"]["reason"], "completed",
        "a failed child is just a failed tool result"
    );
    let body = tool_result(&fixture, call);
    assert_eq!(body["status"], "failed");
    assert_eq!(body["summary"], "could not finish");
    assert_eq!(body["reason"], "failed");

    // The parent's second model call still ran and produced its closing text.
    let texts: Vec<String> = read_log(&fixture, fixture.session)
        .into_iter()
        .filter_map(|event| match event.event {
            SessionEvent::Message(message)
                if message.role == rsia_protocol::MessageRole::Assistant =>
            {
                Some(support::delegating::text_of(&message))
            }
            _ => None,
        })
        .collect();
    assert!(
        texts.iter().any(|text| text == "parent done"),
        "the parent kept its turn: {texts:?}"
    );
}

#[tokio::test]
async fn a_completed_child_is_archived_and_hidden_from_the_default_list() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:hello"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;
    let child = child_of(&fixture);

    assert_eq!(
        fixture
            .registry
            .get_session(child)
            .expect("the child row")
            .status,
        rsia_core::domain::SessionStatus::Archived
    );
    assert!(
        fixture
            .registry
            .active_child_sessions()
            .expect("active children")
            .is_empty()
    );

    let default = fixture
        .registry
        .list_sessions(fixture.agent.clone(), false, None, 100)
        .expect("default list");
    assert_eq!(default.items.len(), 1, "only the parent is listed");
    assert_eq!(default.items[0].session_id, fixture.session);

    let all = fixture
        .registry
        .list_sessions(fixture.agent.clone(), true, None, 100)
        .expect("archived list");
    assert!(all.items.iter().any(|session| session.session_id == child));
}

#[tokio::test]
async fn a_delegation_runs_with_no_per_task_budget() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:unbounded"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, call)["status"], "completed");
    let delegated = delegations(&fixture);
    assert_eq!(delegated.len(), 1);
    assert!(delegated[0].get("budget").is_none());
}

#[tokio::test]
async fn a_child_takes_its_budget_and_round_limit_from_the_agent() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("write:a.txt"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_agent_budget("tokens_in: 100\n  tokens_out: 100");
    fixture.set_agent_max_tool_rounds(0);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, call)["status"], "completed");
    let child = child_of(&fixture);
    let store = SqliteTurnContextStore::new(fixture.paths.clone(), Arc::clone(&fixture.index));
    let stored = store
        .latest(child)
        .expect("the context store reads")
        .expect("the child has a stored context");
    assert_eq!(stored.context.budget_limits().tokens_in, 100);
    assert_eq!(stored.context.budget_limits().tokens_out, 100);
    assert_eq!(
        stored.context.budget_limits().wall_time_ms,
        7_200_000,
        "the child takes the default wall limit"
    );
}

#[tokio::test]
async fn ac3_a_delegated_child_runs_the_parent_danger_profile() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = provider(vec![(call, args("ok:done"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    fixture.set_agent_security_profile("workspace-write", "danger-full-access");
    fixture.set_session_security_profile("danger-full-access");
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;
    let child = child_of(&fixture);
    let store = SqliteTurnContextStore::new(fixture.paths.clone(), Arc::clone(&fixture.index));
    let stored = store
        .latest(child)
        .expect("the context store reads")
        .expect("the child has a stored context");
    assert_eq!(stored.context.permission_preset(), "danger-full-access");
    assert_eq!(
        stored.context.sandbox_mode(),
        rsia_protocol::SandboxMode::DangerFullAccess
    );
}
