#![allow(dead_code, unused_imports)]
//! The subagent compaction pin (spec 87.2 §3.2; 87.1 §3.4 rule 13, AC-19).
//!
//! A child's first user message is its TaskEnvelope. Folding it into a summary
//! would let a long task lose its objective and acceptance criteria, so the
//! daemon pins it for `PromptRole::Subagent` and the boundary selector never
//! cuts past it.

use crate::support;

use rsia_core::context::turn_context::TurnContextInput;
use rsia_core::delegation::{TaskDelegateArgs, TaskEnvelope};
use rsia_core::tools::builtin::builtin_tool_specs;
use rsia_daemon::turn::CompactionOutcome;
use rsia_protocol::{
    ContentBlock, MessageRole, PromptRole, SessionEvent, SessionMessage, TurnEndReason,
};
use rsia_testkit::ScriptedTurn;
use support::turn_fixture::{TurnFixture, default_input};

/// The rendered envelope a child's first user message carries.
fn envelope_text() -> String {
    let args: TaskDelegateArgs = serde_json::from_value(serde_json::json!({
        "objective": "Summarize the workspace",
        "acceptance": ["A summary is returned"],
    }))
    .expect("the delegation arguments are valid");
    TaskEnvelope::from_args(args)
        .expect("the envelope is valid")
        .render()
}

/// A fixture input for a child turn.
fn subagent_input() -> TurnContextInput {
    let mut input = default_input();
    input.prompt_role = PromptRole::Subagent;
    input.tools = builtin_tool_specs();
    input
}

/// A scripted turn that closes the loop normally.
fn one_text_turn() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    }
}

/// History large enough to clear the rule policy's 10% trigger and to exceed
/// the 100k-token turn budget, so the history planner must drop groups.
fn truncated_history(fx: &TurnFixture) {
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(60_000));
    fx.append_message(MessageRole::User, "the latest question marker");
}

/// The number of history entries the budget dropped across every build.
fn history_dropped(events: &[rsia_protocol::Event]) -> u64 {
    events
        .iter()
        .filter_map(|event| match &event.event {
            SessionEvent::ContextBuilt { truncated, .. } => Some(truncated),
            _ => None,
        })
        .flatten()
        .filter(|record| record.kind == "history")
        .map(|record| record.dropped)
        .sum()
}

/// Every text block of every request message, concatenated.
fn request_text(messages: &[SessionMessage]) -> String {
    messages
        .iter()
        .flat_map(|message| message.content.iter())
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The first user message: the child's TaskEnvelope.
fn first_user_id(events: &[rsia_protocol::Event]) -> rsia_protocol::EventId {
    events
        .iter()
        .find_map(|event| match &event.event {
            SessionEvent::Message(message) if message.role == MessageRole::User => Some(event.id),
            _ => None,
        })
        .expect("the log starts with a user message")
}

#[tokio::test]
async fn the_pin_refuses_to_fold_the_envelope() {
    let fx = TurnFixture::new_with_input(subagent_input(), vec![one_text_turn()], &envelope_text())
        .with_compaction_rule_only();
    truncated_history(&fx);

    // The same history compacts for a parent; a subagent may not cut past its
    // TaskEnvelope at all, so the safe answer is a no-op.
    let outcome = fx
        .compact(rsia_core::context::compaction::Trigger::Threshold)
        .await
        .expect("a refused boundary is a safe no-op");
    assert_eq!(
        outcome,
        CompactionOutcome::Skipped(rsia_core::context::compaction::CompactionError::NoSafeBoundary),
        "no boundary may shadow the pinned envelope"
    );

    let events = fx.events();
    assert!(
        !events
            .iter()
            .any(|event| matches!(event.event, SessionEvent::Compaction { .. })),
        "a refused boundary writes no Compaction"
    );
}

#[tokio::test]
async fn a_parent_turn_with_the_same_history_still_compacts() {
    // The role is the only difference: a parent's first user message is not a
    // TaskEnvelope, so the same log folds normally.
    let mut fx = TurnFixture::new(vec![one_text_turn()], "the oldest user text marker")
        .with_compaction_rule_only();
    // A compactable history: over the 10% trigger but inside the 100k budget,
    // so the folded prefix actually saves tokens for a parent.
    fx.append_message(MessageRole::Assistant, &"filler ".repeat(10_000));
    fx.append_message(MessageRole::User, "the latest question marker");
    fx.advance(vec![], "hello");

    let outcome = fx
        .compact(rsia_core::context::compaction::Trigger::Threshold)
        .await
        .expect("the parent compacts");
    assert!(
        matches!(outcome, CompactionOutcome::Written(_)),
        "a parent boundary is not pinned: {outcome:?}"
    );
}

#[tokio::test]
async fn a_subagent_turn_request_still_carries_the_envelope_after_compaction() {
    let envelope = envelope_text();
    assert!(envelope.contains("## Objective"), "{envelope}");
    assert!(envelope.contains("## Acceptance criteria"), "{envelope}");

    let mut fx = TurnFixture::new_with_input(subagent_input(), vec![one_text_turn()], &envelope)
        .with_compaction_rule_only();
    truncated_history(&fx);
    let next = fx.advance(vec![], "hello");
    let fx = fx.with_context_budget_total(50_000);

    let outcome = fx.run(next).await.expect("the turn closes");
    assert_eq!(outcome.reason, TurnEndReason::Completed);

    let calls = fx.provider.calls();
    let main = calls.last().expect("the main call ran");
    let text = request_text(&main.messages);
    let events = fx.events();
    assert!(
        history_dropped(&events) > 0,
        "the history budget must actually drop entries for the pin to matter"
    );
    assert!(
        text.contains("## Objective") && text.contains("Summarize the workspace"),
        "the truncated request keeps the objective"
    );
    assert!(
        text.contains("## Acceptance criteria") && text.contains("A summary is returned"),
        "the truncated request keeps the acceptance criteria"
    );

    // Nothing the turn wrote may shadow the envelope.
    let envelope_id = first_user_id(&events);
    for event in &events {
        if let SessionEvent::Compaction {
            shadowed_event_ids, ..
        } = &event.event
        {
            assert!(
                !shadowed_event_ids.contains(&envelope_id),
                "a written compaction must never shadow the TaskEnvelope"
            );
        }
    }
}
