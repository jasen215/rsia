#![allow(dead_code, unused_imports)]
//! 87.2 parent delegation: `task.delegate` dispatch, concurrency, limits, and
//! the three lease/write cases (spec 87.2 §3.1, §3.3, §3.6, §3.7; AC-10,
//! AC-11, AC-15, AC-20, AC-21, AC-22).
//!
//! Every test drives the real method layer: `turn.start` spawns `run_turn` with
//! the real tooling, `task.delegate` runs the real supervisor, and each child is
//! a real session running one real turn through `run_job`.

#![cfg(unix)]

use crate::support;

use std::sync::Arc;
use std::time::{Duration, Instant};

use rsia_core::tools::fs::WriteLease as _;
use rsia_daemon::{ConfigApplyRequest, Handler, RequestMeta};
use rsia_extension::{ToolCall, ToolId};
use rsia_protocol::{
    MessageRole, PresetId, SessionEvent, SessionId, TASK_DELEGATED_KIND, TASK_RESULT_KIND, TaskId,
    UlidId,
};
use rsia_provider::secret::SecretSource;
use rsia_testkit::ScriptedTurn;
use serde_json::json;
use support::delegating::{
    DelegatingProvider, Plan, args, delegations, finish_turn, parent_results, read_log, results,
    start_turn, tool_result, tool_results, total_sessions, workspace_root, write_call,
};
use support::method_fixture::{CONFIG, Fixture};

#[tokio::test]
async fn parallel_delegations_return_results_by_call_id() {
    let slow = args("slow:alpha");
    let other = args("slow:beta");
    let alpha = rsia_protocol::ToolCallId::new();
    let beta = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(alpha, slow), (beta, other)]);
    let handle = Arc::clone(&provider);
    let mut fixture = Fixture::new_with_any_provider(provider);

    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, alpha)["summary"], "alpha");
    assert_eq!(tool_result(&fixture, beta)["summary"], "beta");
    let delegated = delegations(&fixture);
    assert_eq!(delegated.len(), 2);
    for payload in &delegated {
        assert_eq!(payload["remaining_depth"], 0);
        let tools = payload["tools"].as_array().expect("a tool list");
        assert!(tools.iter().any(|tool| tool == "fs.write"));
        assert!(!tools.iter().any(|tool| tool == "task.delegate"));
        let child: SessionId = serde_json::from_value(payload["child_session_id"].clone())
            .expect("a child session id");
        assert_eq!(results(&fixture, child).len(), 1);
    }
    assert!(
        handle.max_live() >= 2,
        "the two slow children overlapped: {} live",
        handle.max_live()
    );
    // The parent log stores the pointer to the child body, never a second copy
    // of the envelope (spec 87.2 §3.8).
    let parent = parent_results(&fixture);
    assert_eq!(parent.len(), 2);
    for payload in &parent {
        assert!(
            payload.get("result").is_none(),
            "the parent task.result carries no envelope: {payload}"
        );
        assert!(
            payload["result_seq"].as_u64().is_some_and(|seq| seq > 0),
            "the parent names the child result seq: {payload}"
        );
    }
}

#[tokio::test]
async fn a_replayed_tool_call_does_not_create_a_second_child() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("ok:one")), (call, args("ok:one"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(
        delegations(&fixture).len(),
        1,
        "one child and one task.delegated event"
    );
    assert_eq!(total_sessions(&fixture), 2, "the parent and one child");
    assert_eq!(tool_result(&fixture, call)["summary"], "one");
}

#[tokio::test]
async fn a_failed_setup_returns_the_same_error_to_a_duplicate_call() {
    // The secret disappears inside the parent's first call, so every child
    // fails *after* `resolve_credential` suspends. That is the window in which
    // the duplicate waiter parks on the shared job state.
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("ok:dup")), (call, args("ok:dup"))]);
    let fixture_provider = Arc::clone(&provider) as Arc<dyn rsia_extension::Provider>;
    let mut fixture = Fixture::new_with_any_provider_and_secret(fixture_provider, "keychain:test");
    let source = SecretSource::Keychain {
        provider_id: "test".to_owned(),
    };
    fixture.insert_secret(source.clone(), "test-secret");
    let secrets = Arc::clone(&fixture.secrets);
    provider.on_first_parent(move || {
        let _ = secrets.delete(&source);
    });

    start_turn(&fixture).await;
    tokio::time::timeout(Duration::from_secs(10), finish_turn(&mut fixture))
        .await
        .expect("a duplicate failed setup must not hang the turn");

    let bodies = tool_results(&fixture, call);
    assert_eq!(bodies.len(), 2, "both calls received a result");
    for body in &bodies {
        assert_eq!(body["error"]["code"], "internal");
    }
    // The losing attempt never reached child creation.
    assert_eq!(delegations(&fixture).len(), 1);
    assert_eq!(total_sessions(&fixture), 2);
}

#[tokio::test]
async fn a_delegation_whose_parent_provider_left_the_publication_fails_before_the_child_turn() {
    // The parent's route is frozen by `turn.start`, then the parent's first
    // model call republishes the deployment with a different provider id. The
    // agent row survives, so the delegation is created and recorded, but the
    // supervisor cannot resolve the frozen id from the published set: the
    // child is archived without ever starting a turn.
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("ok:gone"))]);
    let mut fixture =
        Fixture::new_with_any_provider(Arc::clone(&provider) as Arc<dyn rsia_extension::Provider>);
    let config = Arc::clone(&fixture.config);
    let republished = CONFIG
        .replace(
            "default_provider = \"test\"",
            "default_provider = \"other\"",
        )
        .replace("provider_id = \"test\"", "provider_id = \"other\"");
    provider.on_first_parent(move || {
        config
            .apply(ConfigApplyRequest {
                generation: None,
                dry_run: false,
                content: Some(republished.clone()),
                expected_version: None,
            })
            .expect("the replacement deployment publishes");
    });

    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    let body = tool_result(&fixture, call);
    assert_eq!(body["error"]["code"], "internal");
    assert_eq!(
        delegations(&fixture).len(),
        1,
        "the delegation is recorded before provider lookup"
    );
    assert_eq!(
        total_sessions(&fixture),
        2,
        "the child session is created and archived without a turn"
    );

    let child: SessionId =
        serde_json::from_value(delegations(&fixture)[0]["child_session_id"].clone())
            .expect("a child session id");
    assert!(
        read_log(&fixture, child)
            .iter()
            .all(|event| !matches!(event.event, SessionEvent::TurnStart { .. })),
        "the child never starts a turn"
    );
}

#[tokio::test]
async fn delegations_beyond_the_concurrency_limit_wait() {
    let plan: Plan = (0..6)
        .map(|index| {
            (
                rsia_protocol::ToolCallId::new(),
                args(&format!("slow:{index}")),
            )
        })
        .collect();
    let calls: Vec<rsia_protocol::ToolCallId> = plan.iter().map(|(call, _)| *call).collect();
    let provider = DelegatingProvider::new(plan);
    let handle = Arc::clone(&provider);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    for call in calls {
        assert_eq!(tool_result(&fixture, call)["status"], "completed");
    }
    assert_eq!(delegations(&fixture).len(), 6);
    assert!(
        handle.max_live() <= 4,
        "the permit ceiling holds: {} live children",
        handle.max_live()
    );
    assert!(
        handle.max_live() >= 2,
        "children actually overlapped: {} live",
        handle.max_live()
    );
}

#[tokio::test]
async fn a_bad_preset_is_rejected_before_creation() {
    let mut bad_preset = args("ok:preset");
    bad_preset.preset_id = Some(PresetId::new());
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, bad_preset)]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, call)["error"]["code"], "forbidden");
    assert_eq!(total_sessions(&fixture), 1, "no child was created");
    assert!(delegations(&fixture).is_empty());
}

#[tokio::test]
async fn removed_delegation_parameters_are_rejected_before_creation() {
    let fields = [
        ("budget", json!({ "tokens": 1, "wall_time_ms": 1 })),
        ("deadline", json!(1_760_000_000_000_i64)),
        ("tools", json!(["fs.write"])),
        ("max_turns", json!(2)),
    ];
    let mut calls = Vec::new();
    for (field, value) in fields {
        let mut call_args =
            json!({ "objective": "ok:removed", "acceptance": ["the task is reported"] });
        call_args[field] = value;
        calls.push(ToolCall::new(
            rsia_protocol::ToolCallId::new(),
            ToolId::new("task_delegate").expect("task_delegate wire name"),
            call_args,
        ));
    }
    let call_ids: Vec<rsia_protocol::ToolCallId> = calls.iter().map(|call| call.id).collect();
    let mut fixture = Fixture::new(vec![
        ScriptedTurn::ToolCalls(calls),
        ScriptedTurn::Text {
            chunks: vec!["parent done".into()],
            delay: None,
        },
    ]);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    for call in call_ids {
        assert_eq!(
            tool_result(&fixture, call)["error"]["code"],
            "invalid_params"
        );
    }
    assert_eq!(total_sessions(&fixture), 1, "no child was created");
    assert!(delegations(&fixture).is_empty(), "no delegated event");
}

#[tokio::test]
async fn a_second_child_of_one_parent_writes_without_busy() {
    let first = rsia_protocol::ToolCallId::new();
    let second = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![
        (first, args("write:a.txt")),
        (second, args("write:b.txt")),
    ]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    let root = workspace_root(&fixture);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, first)["status"], "completed");
    assert_eq!(tool_result(&fixture, second)["status"], "completed");
    assert!(root.join("a.txt").exists());
    assert!(root.join("b.txt").exists());
}

#[tokio::test]
async fn the_same_file_from_two_children_yields_stale_read_for_the_second() {
    let first = rsia_protocol::ToolCallId::new();
    let second = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![
        (first, args("write:shared.txt")),
        (second, args("slow-write:shared.txt")),
    ]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    assert_eq!(tool_result(&fixture, first)["status"], "completed");
    let second_result = tool_result(&fixture, second);
    assert_eq!(second_result["status"], "blocked");
    assert_eq!(second_result["reason"], "stale_read");
}

#[tokio::test]
async fn a_third_party_sees_busy_for_the_whole_parent_turn() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("write-slow:held.txt"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    let root = workspace_root(&fixture);
    let other = fixture.add_session();

    start_turn(&fixture).await;
    // The child acquires the delegation root's lease before it sleeps.
    // The full `just ci` run executes thousands of tests in parallel, so the
    // child's first write can exceed five seconds from scheduler load alone.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !root.join("held.txt").exists() {
        assert!(Instant::now() < deadline, "the child never wrote");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let busy = fixture
        .leases
        .acquire(fixture.workspace.clone(), None, other);
    assert!(
        matches!(busy, Err(rsia_core::tools::fs::LeaseError::Busy { holder_session_id, .. }) if holder_session_id == Some(fixture.session)),
        "the whole parent turn holds the lease: {busy:?}"
    );

    finish_turn(&mut fixture).await;
    // The handler releases the root lease after every child archived.
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if fixture
            .leases
            .acquire(fixture.workspace.clone(), None, other)
            .is_ok()
        {
            break;
        }
        assert!(Instant::now() < deadline, "the lease was never released");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        fixture.leases.release_session(other).expect("release"),
        1,
        "acquire is idempotent, so the loop left one row"
    );
}

#[tokio::test]
async fn cancelling_the_parent_cancels_and_archives_children() {
    let call = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(call, args("hang"))]);
    let mut fixture = Fixture::new_with_any_provider(provider);
    let turn = start_turn(&fixture).await;

    // The child exists before the cancel, so this exercises the propagation
    // path rather than a cancel that arrives before delegation.
    let deadline = Instant::now() + Duration::from_secs(5);
    let child = loop {
        let active = fixture
            .registry
            .active_child_sessions()
            .expect("active children");
        if let Some(child) = active.first() {
            break *child;
        }
        assert!(Instant::now() < deadline, "no child started");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };

    fixture
        .cancel_handler()
        .handle(
            json!({ "turn_id": turn }),
            &RequestMeta::default(),
            &fixture.conn(),
        )
        .await
        .expect("turn.cancel is served");
    let finished = finish_turn(&mut fixture).await;
    assert_eq!(finished["payload"]["reason"], "cancelled");

    // The full `just ci` run executes thousands of tests in parallel; the
    // child's cancellation path can exceed five seconds from scheduler load
    // alone. The assertion still requires the archive, only the wait grows.
    let deadline = Instant::now() + Duration::from_secs(20);
    while !fixture
        .registry
        .active_child_sessions()
        .expect("active children")
        .is_empty()
    {
        assert!(Instant::now() < deadline, "the child never archived");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let child_results = results(&fixture, child);
    assert_eq!(child_results.len(), 1);
    assert_eq!(child_results[0]["status"], "blocked");
    assert_eq!(child_results[0]["result"]["reason"], "cancelled");
    let parent_results = fixture
        .events()
        .into_iter()
        .filter(|event| {
            matches!(&event.event, SessionEvent::Custom { kind, .. } if kind == TASK_RESULT_KIND)
        })
        .count();
    let delegated = delegations(&fixture);
    assert_eq!(
        parent_results,
        delegated.len(),
        "one parent result per delegation"
    );
    let task: TaskId = serde_json::from_value(delegated[0]["task_id"].clone())
        .expect("every delegation carries its task id");
    assert_eq!(task, TaskId::from_ulid(child.into_inner()));
}

#[tokio::test]
async fn a_serial_write_settles_before_a_delegation_in_the_same_batch() {
    let delegate_id = rsia_protocol::ToolCallId::new();
    let provider = DelegatingProvider::new(vec![(delegate_id, args("check"))]);
    let write = write_call("ordering.txt");
    let write_id = write.id;
    let mut fixture =
        Fixture::new_with_any_provider(Arc::clone(&provider) as Arc<dyn rsia_extension::Provider>);
    let root = workspace_root(&fixture);
    provider.watch_file(root.join("ordering.txt"));
    provider.with_prefix(vec![write]);
    start_turn(&fixture).await;
    finish_turn(&mut fixture).await;

    // The child runs after the write is durable, so it observes the file.
    assert_eq!(tool_result(&fixture, delegate_id)["status"], "completed");
    assert_eq!(tool_result(&fixture, delegate_id)["summary"], "present");
    assert!(root.join("ordering.txt").exists());

    // The deterministic form of the same fact: the write's tool result is in
    // the parent log before the delegation event its dispatch appends.
    let events = support::delegating::read_log(&fixture, fixture.session);
    let write_seq = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message)
                if message.role == MessageRole::Tool && message.tool_call_id == Some(write_id) =>
            {
                Some(event.seq)
            }
            _ => None,
        })
        .expect("the write is paired in the parent log");
    let delegated_seq = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Custom { kind, .. } if kind == TASK_DELEGATED_KIND => Some(event.seq),
            _ => None,
        })
        .expect("the delegation is recorded");
    assert!(
        write_seq < delegated_seq,
        "the write settled ({write_seq}) before the delegate dispatched ({delegated_seq})"
    );
}
