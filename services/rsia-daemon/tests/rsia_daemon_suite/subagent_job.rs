#![allow(dead_code, unused_imports)]
//! 87.2 one child turn (spec 87.2 §3.1, §3.5; AC-3, AC-8, AC-9, AC-12, AC-18).
//!
//! Every test drives the real `run_job` over a real data root: the parent and
//! child sessions, the child's frozen context and tooling, the turn loop, the
//! child log, and the archive row.

#![cfg(unix)]

use crate::support;

use std::sync::Arc;

use rsia_core::EventStore;
use rsia_core::delegation::{ResultEnvelope, TaskBudget, TaskEnvelope, TaskStatus};
use rsia_core::domain::{ResolvedWorkspace, SessionBinding};
use rsia_core::tools::policy::GroupToolScope;
use rsia_daemon::subagent::{JobOutcome, JobPlan, run_job};
use rsia_daemon::turn::GroupAuditFacts;
use rsia_extension::{CancelToken, Capability, Provider, ToolCall, ToolId};
use rsia_protocol::{
    BlobRef, ClientId, ContentBlock, GroupToolProfile, PeerId, SessionEvent, SessionId, TaskId,
    ToolCallId, TurnContextId, TurnId,
};
use rsia_storage::registry::{CreateSubagentSession, Registry};
use rsia_testkit::ScriptedTurn;
use support::method_fixture::Fixture;

/// The tool arguments for one result, with the absent fields the schema would
/// otherwise reject left out.
fn complete_args(envelope: &ResultEnvelope) -> serde_json::Value {
    let mut value = serde_json::to_value(envelope).expect("serialize the result");
    if value.get("reason").is_some_and(serde_json::Value::is_null) {
        value.as_object_mut().expect("an object").remove("reason");
    }
    value
}

/// One `task.complete` call carrying a completed result.
fn task_complete_call(summary: &str) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        // The scripted provider sends the tool's wire name, which the turn
        // resolves to the `task.complete` id.
        ToolId::new("task_complete").expect("task_complete wire name"),
        complete_args(&ResultEnvelope {
            status: TaskStatus::Completed,
            summary: summary.to_owned(),
            artifacts: Vec::new(),
            evidence: vec![rsia_core::delegation::Evidence {
                kind: rsia_core::delegation::EvidenceKind::Output,
                detail: "the child ran".to_owned(),
            }],
            open_questions: Vec::new(),
            budget_used: TaskBudget::default(),
            reason: None,
        }),
    )
}

/// A `task.complete` call whose result fails the completion contract, so no
/// result is stored and the call still consumes one dispatch-budget charge.
fn invalid_complete_call() -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("task_complete").expect("task_complete wire name"),
        complete_args(&ResultEnvelope {
            status: TaskStatus::Completed,
            summary: "not a valid result".to_owned(),
            artifacts: Vec::new(),
            evidence: Vec::new(),
            open_questions: Vec::new(),
            budget_used: TaskBudget::default(),
            reason: None,
        }),
    )
}

/// A job fixture: the real [`Fixture`] plus the child and the plan inputs.
struct JobFixture {
    fixture: Fixture,
    child: SessionId,
    envelope: TaskEnvelope,
    tool_ids: Vec<ToolId>,
    provider: Arc<dyn Provider>,
    binding: SessionBinding,
    generation: ResolvedWorkspace,
    cancel: CancelToken,
    group_scope: Option<GroupToolScope>,
    group_audit: Option<GroupAuditFacts>,
}

impl Fixture {
    /// A job whose scripted child turn completes the task.
    async fn job(objective: &str) -> JobFixture {
        Self::job_with_turn(
            objective,
            ScriptedTurn::ToolCalls(vec![task_complete_call("Summarize result")]),
        )
        .await
    }

    /// A job whose child turn is the given script.
    async fn job_with_turn(objective: &str, turn: ScriptedTurn) -> JobFixture {
        Self::make_job(objective, vec![turn])
    }

    /// A job whose child turn makes one call that stores no result and then a
    /// second that the agent's turn budget refuses.
    async fn job_with_budget(objective: &str) -> JobFixture {
        let job = Self::make_job(
            objective,
            vec![ScriptedTurn::ToolCalls(vec![
                invalid_complete_call(),
                task_complete_call("after budget"),
            ])],
        );
        job.fixture.set_agent_budget("tool_calls: 1");
        job
    }

    fn make_job(objective: &str, turns: Vec<ScriptedTurn>) -> JobFixture {
        let fixture = Fixture::new(turns);
        let parent = fixture
            .registry
            .get_session(fixture.session)
            .expect("parent");
        let child = fixture
            .registry
            .create_subagent_session(CreateSubagentSession {
                parent_session_id: fixture.session,
                agent_id: parent.agent_id,
                workspace_id: parent.workspace_id,
                workspace_generation: parent.workspace_generation,
                cwd: None,
                client_id: ClientId::new(),
                preset_id: parent.preset_id,
            })
            .expect("child session")
            .session_id;
        let binding = fixture
            .registry
            .session_binding(child)
            .expect("child binding");
        let generation = fixture
            .registry
            .resolve_workspace_generation(
                binding.workspace_id.clone(),
                binding.workspace_generation,
            )
            .expect("child workspace generation");
        let provider: Arc<dyn Provider> = fixture
            .scripted
            .clone()
            .expect("the fixture registers its scripted provider");
        let envelope = TaskEnvelope::from_args(rsia_core::delegation::TaskDelegateArgs {
            objective: objective.to_owned(),
            inputs: Vec::new(),
            constraints: Vec::new(),
            acceptance: vec!["the task is reported".to_owned()],
            preset_id: None,
        })
        .expect("a valid envelope");

        JobFixture {
            fixture,
            child,
            envelope,
            tool_ids: Vec::new(),
            provider,
            binding,
            generation,
            cancel: CancelToken::new(),
            group_scope: None,
            group_audit: None,
        }
    }
}

impl JobFixture {
    fn plan(&self) -> JobPlan {
        let published = self
            .fixture
            .runtime
            .config
            .publication()
            .2
            .values()
            .next()
            .cloned()
            .expect("the fixture publishes one provider");
        JobPlan {
            task_id: TaskId::new(),
            child_session_id: self.child,
            parent_session_id: self.fixture.session,
            parent_turn_id: TurnId::new(),
            parent_turn_context_id: TurnContextId::new(),
            envelope: self.envelope.clone(),
            tool_ids: self.tool_ids.clone(),
            provider: Arc::clone(&self.provider),
            credential: None,
            provider_config: Arc::clone(&published.config),
            model: published
                .config
                .models
                .first()
                .expect("the provider lists a model")
                .model
                .clone(),
            binding: self.binding.clone(),
            generation: self.generation.clone(),
            root_session: self.fixture.session,
            approval_anchor: 1,
            parent_tool_policy_hash: BlobRef::parse(&"0".repeat(64)).expect("a blob"),
            inherited_group_scope: self.group_scope.clone(),
            inherited_group_audit: self.group_audit.clone(),
            parent_security_profile: None,
            parent_approval_key: None,
            parent_local_operator: true,
            parent_cancel: self.cancel.clone(),
        }
    }

    /// Run the job against the fixture runtime.
    async fn run(&self) -> JobOutcome {
        run_job(Arc::clone(&self.fixture.runtime), self.plan()).await
    }

    /// Every event on the child log, in order, including the header.
    fn child_events(&self) -> Vec<rsia_protocol::Event> {
        let mut events = Vec::new();
        let mut from = 0;
        loop {
            let page = self
                .fixture
                .store
                .read_from(self.child, from, 4096)
                .expect("read the child log");
            if page.is_empty() {
                return events;
            }
            from = page
                .last()
                .map_or(from, |event| event.seq.saturating_add(1));
            events.extend(page);
        }
    }

    /// The child's `sessions` row.
    fn child_row(&self) -> rsia_core::domain::Session {
        self.fixture
            .registry
            .get_session(self.child)
            .expect("child row")
    }

    /// The token the job watches, so a test can cancel the parent.
    fn cancel_handle(&self) -> CancelToken {
        self.cancel.clone()
    }
}

#[tokio::test]
async fn a_parent_route_missing_from_the_publication_fails_before_a_child_turn() {
    let job = Fixture::job("Summarize").await;
    let mut plan = job.plan();
    let mut config = (*plan.provider_config).clone();
    config.provider_id = "gone".into();
    plan.provider_config = Arc::new(config);

    let outcome = run_job(Arc::clone(&job.fixture.runtime), plan).await;
    assert_eq!(outcome.envelope.status, TaskStatus::Blocked);
    assert_eq!(outcome.envelope.reason.as_deref(), Some("start_failed"));
    let log = job
        .child_events()
        .iter()
        .map(|event| serde_json::to_string(event).expect("event json"))
        .collect::<String>();
    assert!(!log.contains("\"turn.start\""), "{log}");
}

#[tokio::test]
async fn a_job_runs_one_child_turn_and_archives_the_child() {
    let fixture = Fixture::job("Summarize").await;
    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Completed);
    let events = fixture.child_events();
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(&e.event, SessionEvent::TurnStart { .. }))
            .count(),
        1
    );
    assert_eq!(
        events
            .iter()
            .filter(|e| matches!(&e.event, SessionEvent::TurnEnd { .. }))
            .count(),
        1
    );
    assert_eq!(
        fixture.child_row().status,
        rsia_core::domain::SessionStatus::Archived
    );
}

#[tokio::test]
async fn the_child_log_starts_with_the_rendered_task_envelope() {
    let fixture = Fixture::job("Summarize").await;
    fixture.run().await;
    let events = fixture.child_events();
    let SessionEvent::Message(message) = &events[1].event else {
        panic!("second event is a message")
    };
    let text = match &message.content[0] {
        ContentBlock::Text { text } => text,
        other => panic!("{other:?}"),
    };
    assert!(text.starts_with("# Delegated task"));
    assert!(text.contains("## Objective\nSummarize"));
}

#[tokio::test]
async fn a_completed_job_writes_task_result_to_the_child_log() {
    let fixture = Fixture::job("Summarize").await;
    let outcome = fixture.run().await;
    let events = fixture.child_events();
    let result = events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Custom {
                kind,
                payload,
                display,
            } if kind == rsia_protocol::TASK_RESULT_KIND => {
                assert!(!display);
                Some(payload.clone())
            }
            _ => None,
        })
        .expect("task.result");
    assert_eq!(result["status"], "completed");
    assert_eq!(result["result"]["summary"], outcome.envelope.summary);
}

/// A stop covers delegated work: no child turn starts, and the parent sees a
/// blocked delegation instead of an empty success.
#[tokio::test]
async fn a_global_estop_blocks_a_new_child_turn() {
    let fixture = Fixture::job("Summarize").await;
    fixture
        .fixture
        .index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO runtime_security_state (\"key\", value_json) VALUES (?1, ?2)",
                rusqlite::params![
                    "estop",
                    r#"{"engaged":true,"scope":"global","reason":"operator","engaged_at":1793232000000}"#
                ],
            )
        })
        .expect("engage the estop");

    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Blocked);
    assert_eq!(outcome.envelope.reason.as_deref(), Some("start_failed"));

    let starts = fixture
        .child_events()
        .iter()
        .filter(|event| matches!(&event.event, SessionEvent::TurnStart { .. }))
        .count();
    assert_eq!(starts, 0, "a stopped daemon starts no child turn");

    fixture.fixture.runtime.log.flush();
    let log = std::fs::read_to_string(fixture.fixture.paths.logs.join("daemon.log"))
        .expect("the daemon log");
    assert!(
        log.contains(&format!("subagent.estop_blocked session={}", fixture.child)),
        "the refusal names the child: {log}"
    );
}

#[tokio::test]
async fn a_job_without_completion_synthesizes_failed_and_keeps_the_last_text() {
    let fixture = Fixture::job_with_turn(
        "Summarize",
        ScriptedTurn::Text {
            chunks: vec!["partial work done".into()],
            delay: None,
        },
    )
    .await;
    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Failed);
    assert_eq!(outcome.envelope.reason.as_deref(), Some("no result"));
    assert!(outcome.envelope.summary.contains("partial work done"));
    outcome.envelope.validate().expect("a valid envelope");
}

#[tokio::test]
async fn a_budget_exhausted_job_synthesizes_blocked() {
    let fixture = Fixture::job_with_budget("Summarize").await;
    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Blocked);
    assert_eq!(outcome.envelope.reason.as_deref(), Some("budget_exceeded"));
    assert!(
        !outcome.envelope.summary.trim().is_empty(),
        "a synthesized summary is never empty"
    );
    outcome.envelope.validate().expect("a valid envelope");
}

#[tokio::test]
async fn a_child_with_zero_round_limit_runs_more_than_eight_batches() {
    let mut turns: Vec<ScriptedTurn> = (0..9)
        .map(|_| ScriptedTurn::ToolCalls(vec![invalid_complete_call()]))
        .collect();
    turns.push(ScriptedTurn::ToolCalls(vec![task_complete_call(
        "after nine",
    )]));
    let fixture = Fixture::make_job("Summarize", turns);
    fixture.fixture.set_agent_max_tool_rounds(0);

    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Completed);
    assert_eq!(outcome.envelope.summary, "after nine");
}

#[tokio::test]
async fn a_second_completion_is_rejected_but_the_job_keeps_the_first() {
    let fixture = Fixture::job_with_turn(
        "Summarize",
        ScriptedTurn::ToolCalls(vec![
            task_complete_call("first"),
            task_complete_call("second"),
        ]),
    )
    .await;
    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.summary, "first");
}

#[tokio::test]
async fn a_parent_cancel_produces_a_blocked_result_and_archives() {
    let fixture = Fixture::job_with_turn(
        "Summarize",
        ScriptedTurn::TextThenHang {
            chunks: vec!["working".into()],
        },
    )
    .await;
    let cancel = fixture.cancel_handle();
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        cancel.cancel();
    });
    let outcome = fixture.run().await;
    assert_eq!(outcome.envelope.status, TaskStatus::Blocked);
    assert_eq!(outcome.envelope.reason.as_deref(), Some("cancelled"));
    outcome.envelope.validate().expect("a valid envelope");
    assert_eq!(
        fixture.child_row().status,
        rsia_core::domain::SessionStatus::Archived
    );
}

#[tokio::test]
async fn a_group_child_audits_the_human_who_delegated() {
    let result = ResultEnvelope {
        status: TaskStatus::Completed,
        summary: "listed the workspace".to_owned(),
        artifacts: Vec::new(),
        evidence: Vec::new(),
        open_questions: Vec::new(),
        budget_used: TaskBudget::default(),
        reason: None,
    };
    let mut job = Fixture::job_with_turn(
        "List the workspace",
        ScriptedTurn::ToolCalls(vec![
            ToolCall::new(
                ToolCallId::new(),
                ToolId::new("fs_list").expect("a static wire name"),
                serde_json::json!({ "path": "." }),
            ),
            task_complete_call_with(&result),
        ]),
    )
    .await;
    job.tool_ids = vec![
        ToolId::new("fs.read").expect("a static tool id"),
        ToolId::new("fs.list").expect("a static tool id"),
    ];
    let roots = job.generation.roots.clone();
    job.group_scope = Some(GroupToolScope::read_only(
        &[Capability::FsRead],
        roots,
        None,
    ));
    job.group_audit = Some(GroupAuditFacts {
        profile: GroupToolProfile::ReadOnly,
        sender: Some(PeerId::new("ou_human")),
        turn_id: TurnId::new(),
    });
    job.tool_ids
        .push(ToolId::new("task.complete").expect("a static tool id"));

    job.run().await;

    job.fixture.runtime.log.flush();
    let text = std::fs::read_to_string(job.fixture.runtime.log.path()).expect("the log");
    let line = text
        .lines()
        .find(|line| line.contains("channel.tool "))
        .expect("the child tool call is audited");
    assert!(line.contains("profile=read_only"), "{line}");
    assert!(line.contains("tool=fs.list"), "{line}");
    assert!(line.contains("sender_hash="), "{line}");
    assert!(line.contains("result=ok"), "{line}");
    assert!(!line.contains("ou_human"), "never the raw peer id: {line}");
}

/// A `task.complete` call carrying `envelope`.
fn task_complete_call_with(envelope: &ResultEnvelope) -> ToolCall {
    ToolCall::new(
        ToolCallId::new(),
        ToolId::new("task_complete").expect("task_complete wire name"),
        complete_args(envelope),
    )
}
