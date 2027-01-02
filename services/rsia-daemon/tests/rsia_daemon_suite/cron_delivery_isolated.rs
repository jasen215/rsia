//! Isolated cron delivery (spec 130 §4.2, Task 10).
//!
//! An isolated fire runs the prompt in a fresh child session, returns the
//! child's final assistant text to the creating session as a `cron` producer
//! message, archives the child, and settles the run on the execution axis. An
//! empty reply appends nothing; an overrunning child is cancelled and archived.

#![allow(dead_code)]

use crate::support;

use std::time::Duration;

use rsia_core::cron::{CRON_ISOLATED_EXCLUDED_IDS, CRON_ISOLATED_EXCLUDED_PREFIXES};
use rsia_protocol::{ContentBlock, CronDeliveryState, CronExecution, MessageRole, SessionMessage};
use rsia_storage::registry::Registry;
use rsia_testkit::ScriptedTurn;
use support::cron::CronHarness;

fn text_of(message: &SessionMessage) -> String {
    message
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect()
}

fn repeat(turn: ScriptedTurn, count: usize) -> Vec<ScriptedTurn> {
    std::iter::repeat_n(turn, count).collect()
}

#[tokio::test]
async fn a_reply_returns_to_the_parent_under_a_fresh_client() {
    let harness = CronHarness::with_real_turns().await;
    let parent = harness.session();
    let parent_client = harness.session_row(parent).client_id;
    let job = harness
        .create_isolated_job("summarise the inbox")
        .await
        .expect("the isolated job is created");
    let before = harness.messages(parent).len();

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.error, None);
    assert!(run.turn_id.is_some(), "the child turn is recorded");
    assert!(run.message_id.is_some(), "the parent message is recorded");

    let appended = harness.messages_after(parent, before);
    assert_eq!(appended.len(), 1, "one reply is appended");
    let reply = &appended[0];
    assert_eq!(reply.role, MessageRole::Assistant);
    assert_eq!(text_of(reply), "ok");
    assert_eq!(reply.source.producer, "cron");
    assert_eq!(
        run.message_id,
        Some(reply.id),
        "the run names the appended message"
    );

    let children = harness.children_of(parent);
    assert_eq!(children.len(), 1, "one child session");
    let child = children[0];
    let child_row = harness.session_row(child);
    assert_eq!(child_row.status, rsia_core::domain::SessionStatus::Archived);
    assert_ne!(child_row.client_id, parent_client, "a fresh client");
    assert_eq!(child_row.parent_session_id, Some(parent));
}

#[tokio::test]
async fn an_empty_reply_appends_nothing_to_the_parent() {
    let empty = ScriptedTurn::Text {
        chunks: Vec::new(),
        delay: None,
    };
    let harness = CronHarness::with_real_turn_script(vec![empty; 16]).await;
    let parent = harness.session();
    let job = harness
        .create_isolated_job("nothing to say")
        .await
        .expect("the isolated job is created");
    let before = harness.messages(parent).len();

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    // Spec 38.1: an empty visible answer is not a success. The turn spends its
    // two empty continuations and closes `failed + provider_empty_completion`,
    // so delivery still succeeds while the execution reports the failure.
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(
        run.error.as_deref(),
        Some("provider_empty_completion"),
        "the execution error carries a cause"
    );
    assert_eq!(run.message_id, None);
    assert_eq!(
        harness.messages(parent).len(),
        before,
        "an empty reply is not appended"
    );
    harness
        .wait_for_log_contains(&format!("cron.isolated_empty_output job={}", job.id))
        .await;
    harness
        .wait_for_log_contains("code=provider_empty_completion")
        .await;
    let children = harness.children_of(parent);
    assert_eq!(children.len(), 1);
    assert_eq!(
        harness.session_row(children[0]).status,
        rsia_core::domain::SessionStatus::Archived
    );
}

#[tokio::test]
async fn an_isolated_turn_excludes_the_cron_channel_and_approval_tools() {
    let harness = CronHarness::with_real_turns().await;
    let job = harness
        .create_isolated_job("summarise the inbox")
        .await
        .expect("the isolated job is created");

    harness.tick_until_run(job.id).await;

    let ids = harness.visible_tool_ids_for_child();
    assert!(ids.iter().any(|id| id == "fs.read"), "{ids:?}");
    for excluded in CRON_ISOLATED_EXCLUDED_IDS {
        assert!(
            !ids.iter().any(|id| id == excluded),
            "{excluded} in {ids:?}"
        );
    }
    for prefix in CRON_ISOLATED_EXCLUDED_PREFIXES {
        assert!(
            !ids.iter().any(|id| id.starts_with(prefix)),
            "{prefix} in {ids:?}"
        );
    }
}

#[tokio::test]
async fn an_isolated_reply_is_capped_at_2048_bytes_in_the_run() {
    let full = format!("{}é", "a".repeat(2047));
    let harness = CronHarness::with_real_turn_script(repeat(
        ScriptedTurn::Text {
            chunks: vec![full.clone()],
            delay: None,
        },
        16,
    ))
    .await;
    let parent = harness.session();
    let job = harness
        .create_isolated_job("long reply")
        .await
        .expect("the isolated job is created");

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    let excerpt = run.output_excerpt.expect("the run records an excerpt");
    assert!(excerpt.len() <= 2048, "{}", excerpt.len());
    assert_eq!(
        excerpt,
        "a".repeat(2047),
        "the straddling character is dropped"
    );
    assert!(full.starts_with(&excerpt));
    let reply = harness.last_cron_message(parent).expect("the parent reply");
    assert_eq!(text_of(&reply), full, "the parent holds the full reply");
}

#[tokio::test]
async fn a_failed_child_turn_still_delivers_its_reply() {
    let harness = CronHarness::with_real_turn_script(repeat(
        ScriptedTurn::TextThenError {
            chunks: vec!["partial reply".into()],
            error: rsia_extension::ProviderError::InternalError,
        },
        16,
    ))
    .await;
    let parent = harness.session();
    let job = harness
        .create_isolated_job("fail after text")
        .await
        .expect("the isolated job is created");

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("internal_error"));
    let reply = harness.last_cron_message(parent).expect("the parent reply");
    assert_eq!(text_of(&reply), "partial reply");
}

#[tokio::test]
async fn an_isolated_turn_that_needs_approval_is_denied_instead_of_hanging() {
    use rsia_extension::{ToolCall, ToolId};
    use rsia_protocol::ToolCallId;
    use serde_json::json;

    let target = "approval.txt";
    let call = ToolCall::new(
        ToolCallId::new(),
        ToolId::new("fs_write").expect("a non-empty tool id"),
        json!({ "path": target, "content": "forced\n", "force_write": true }),
    );
    let mut script = vec![ScriptedTurn::ToolCalls(vec![call])];
    script.extend(repeat(
        ScriptedTurn::TextThenError {
            chunks: vec!["handled".into()],
            error: rsia_extension::ProviderError::InternalError,
        },
        15,
    ));
    let harness = CronHarness::with_real_turn_script(script).await;
    harness.set_preset_approval("never");
    harness.register_parent_approver();
    std::fs::write(harness.write_target(target), "before\n").expect("force_write target");
    let parent = harness.session();
    let job = harness
        .create_isolated_job("force a write")
        .await
        .expect("the isolated job is created");

    tokio::time::timeout(Duration::from_secs(20), harness.tick_until_run(job.id))
        .await
        .expect("the denied turn does not hang");

    let child = harness.child_session_for(job.id).await;
    let tool = harness
        .messages(child)
        .into_iter()
        .find(|message| message.role == MessageRole::Tool)
        .expect("the denied call is journaled");
    assert!(tool.is_error);
    let result = text_of(&tool);
    assert!(result.contains("approval_denied"), "{result}");
    assert!(result.contains("no_approver"), "{result}");

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("internal_error"));
    let reply = harness.last_cron_message(parent).expect("the parent reply");
    assert_eq!(text_of(&reply), "handled");
}

#[tokio::test]
async fn an_overrunning_child_is_cancelled_archived_and_recorded() {
    let hang = ScriptedTurn::TextThenHang {
        chunks: vec!["partial".into()],
    };
    let done = ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    };
    let mut script = vec![hang];
    script.extend(vec![done; 15]);
    let harness = CronHarness::with_real_turn_script(script).await;
    let parent = harness.session();
    let job = harness
        .create_isolated_job("hold forever")
        .await
        .expect("the isolated job is created");
    let before = harness.messages(parent).len();
    let delivery = harness.delivery.real().expect("the real sink");
    delivery.set_run_timeout(Duration::from_millis(100));

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("cron_timeout"));
    let children = harness.children_of(parent);
    assert_eq!(children.len(), 1);
    let child = children[0];
    assert_eq!(
        harness.session_row(child).status,
        rsia_core::domain::SessionStatus::Archived
    );
    assert_eq!(
        harness.active_turn_of(child),
        None,
        "the overrunning turn is cancelled"
    );
    assert_eq!(
        harness.messages(parent).len(),
        before,
        "no reply is appended"
    );
}

#[tokio::test]
async fn an_archived_parent_is_refused() {
    let harness = CronHarness::with_real_turns().await;
    let parent = harness.session();
    let job = harness
        .create_isolated_job("parent is gone")
        .await
        .expect("the isolated job is created");
    harness
        .registry
        .archive_session(parent)
        .expect("the parent is archived");

    harness.tick_until_run(job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.error.as_deref(), Some("session_unavailable"));
    assert!(harness.children_of(parent).is_empty());
}
