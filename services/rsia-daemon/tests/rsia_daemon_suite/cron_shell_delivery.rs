//! Shell job execution and delivery through the service (spec 130.1 §4).
//!
//! Every test creates the job through `CronService::create` and fires it
//! through `CronService::tick`, so the run passes `run_claimed`/`finish_run`
//! and the archive write is the production path. The shell executor is a fake
//! that records the request and returns a scripted outcome, so no sandbox is
//! needed.

#![allow(dead_code)]

use crate::support;

use rsia_daemon::CronPrincipal;
use rsia_protocol::{
    BotId, ChannelId, CronDelivery, CronDeliveryState, CronExecution, CronJobId,
    CronShellOutputFormat, Timestamp,
};
use support::cron::{CronHarness, shell_outcome};

async fn fire(harness: &CronHarness, job_id: CronJobId) {
    let at = harness.next_run_at(job_id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    harness.cron.wait_for_runs().await;
}

#[tokio::test]
async fn a_successful_run_writes_the_archive_and_records_the_output() {
    let harness = CronHarness::with_shell();
    harness
        .shell_executor
        .set_outcome(shell_outcome(0, "hello\n", ""));
    let job = harness
        .create_shell("echo hello", None)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    assert_eq!(
        harness.shell_executor.commands(),
        vec![("echo hello".to_owned(), 300)]
    );
    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.delivery, Some(CronDeliveryState::NotRequired));
    assert_eq!(run.error, None);
    assert!(
        run.output_excerpt
            .as_deref()
            .unwrap_or_default()
            .contains("hello"),
        "the excerpt carries stdout: {:?}",
        run.output_excerpt
    );
    let archive = std::fs::read_to_string(harness.archive.path_for(job.id, run.id))
        .expect("the run archive exists");
    assert!(archive.contains("status=0"), "{archive}");
    assert!(archive.contains("hello"), "{archive}");
    assert!(archive.contains("timed_out=false"), "{archive}");
    assert!(archive.contains("truncated=false"), "{archive}");
}

#[tokio::test]
async fn default_delivery_is_none_for_a_shell_job() {
    let harness = CronHarness::with_shell();
    let job = harness
        .create_shell("true", None)
        .await
        .expect("the shell job is created");

    assert_eq!(job.delivery, CronDelivery::None);
}

#[tokio::test]
async fn raw_output_on_success_keeps_only_stdout() {
    let harness = CronHarness::with_shell();
    harness
        .shell_executor
        .set_outcome(shell_outcome(0, "hello\n", "warning\n"));
    let job = harness
        .create_shell_with("echo hello", CronShellOutputFormat::Raw, 30)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Ok));
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert_eq!(excerpt, "hello\n");
    assert!(!excerpt.contains("warning"));
}

#[tokio::test]
async fn raw_output_on_failure_falls_back_to_wrapped() {
    let harness = CronHarness::with_shell();
    harness
        .shell_executor
        .set_outcome(shell_outcome(2, "partial\n", "boom\n"));
    let job = harness
        .create_shell_with("false", CronShellOutputFormat::Raw, 30)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("exit_code_2"));
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert!(excerpt.contains("status=2"), "{excerpt}");
    assert!(excerpt.contains("partial"), "{excerpt}");
    assert!(excerpt.contains("boom"), "{excerpt}");
}

#[tokio::test]
async fn wrapped_output_on_failure_reports_the_exit_code() {
    let harness = CronHarness::with_shell();
    harness
        .shell_executor
        .set_outcome(shell_outcome(7, "", "no\n"));
    let job = harness
        .create_shell("false", None)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("exit_code_7"));
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert!(excerpt.starts_with("status=7\n"), "{excerpt}");
    assert!(excerpt.contains("stderr:\nno"), "{excerpt}");
}

#[tokio::test]
async fn a_timeout_is_reported_as_cron_shell_timeout() {
    let harness = CronHarness::with_shell();
    let mut outcome = shell_outcome(0, "", "");
    outcome.status = None;
    outcome.timed_out = true;
    outcome.error = Some("cron_shell_timeout".to_owned());
    harness.shell_executor.set_outcome(outcome);
    let job = harness
        .create_shell("sleep 999", None)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("cron_shell_timeout"));
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert!(excerpt.contains("status=124"), "{excerpt}");
}

#[tokio::test]
async fn five_failed_runs_pause_the_job() {
    let harness = CronHarness::with_shell();
    harness
        .shell_executor
        .set_outcome(shell_outcome(1, "", "nope\n"));
    let job = harness
        .create_shell("false", None)
        .await
        .expect("the shell job is created");

    for _ in 0..5 {
        fire(&harness, job.id).await;
    }

    let stored = harness
        .index
        .cron_job(job.id)
        .expect("the job table reads")
        .expect("the job exists");
    assert_eq!(
        stored.status,
        rsia_protocol::CronJobStatus::Paused,
        "the p130 failure threshold applies to shell jobs too"
    );
    assert_eq!(stored.consecutive_failures, 5);
}

#[tokio::test]
async fn a_silent_channel_run_is_skipped() {
    let harness = CronHarness::with_channel().await;
    harness.shell_executor.set_outcome(shell_outcome(0, "", ""));
    let job = harness
        .create_shell(
            "true",
            Some(CronDelivery::Channel {
                channel: ChannelId::new("telegram"),
                bot_id: Some(BotId::new("pa")),
                chat_id: "peer_1".into(),
            }),
        )
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.delivery, Some(CronDeliveryState::Skipped));
    assert_eq!(run.output_excerpt, None);
    assert!(harness.outbox_bot_ids().is_empty());
}

#[tokio::test]
async fn channel_output_is_enqueued() {
    let harness = CronHarness::with_channel().await;
    harness
        .shell_executor
        .set_outcome(shell_outcome(0, "disk 90%\n", ""));
    let job = harness
        .create_shell(
            "df -h",
            Some(CronDelivery::Channel {
                channel: ChannelId::new("telegram"),
                bot_id: Some(BotId::new("pa")),
                chat_id: "peer_1".into(),
            }),
        )
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(
        run.delivery,
        Some(CronDeliveryState::Delivered),
        "delivery error: {:?}",
        run.error
    );
    assert_eq!(
        harness.outbox_bot_ids(),
        vec![rsia_protocol::BotId::new("pa")]
    );
}

#[tokio::test]
async fn a_denied_sandbox_records_sandbox_denied_not_an_exit_code() {
    let harness = CronHarness::with_shell();
    let mut outcome = shell_outcome(0, "", "");
    outcome.status = None;
    outcome.denied = true;
    outcome.error = Some("sandbox_denied".to_owned());
    harness.shell_executor.set_outcome(outcome);
    let job = harness
        .create_shell("echo ok", None)
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.error.as_deref(), Some("sandbox_denied"));
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert!(excerpt.contains("sandbox_denied"), "{excerpt}");
    assert!(!excerpt.contains("exit_code"), "{excerpt}");
}

#[tokio::test]
async fn channel_delivery_truncates_at_the_configured_cap() {
    let harness = CronHarness::with_channel().await;
    harness.apply_config(|cron| cron.shell.max_output_bytes = 64);
    harness
        .shell_executor
        .set_outcome(shell_outcome(0, &"a".repeat(1_000), ""));
    let job = harness
        .create_shell(
            "yes a",
            Some(CronDelivery::Channel {
                channel: ChannelId::new("telegram"),
                bot_id: Some(BotId::new("pa")),
                chat_id: "peer_1".into(),
            }),
        )
        .await
        .expect("the shell job is created");

    fire(&harness, job.id).await;

    let run = harness.last_run(job.id);
    assert_eq!(
        run.delivery,
        Some(CronDeliveryState::Delivered),
        "delivery error: {:?}",
        run.error
    );
    let excerpt = run.output_excerpt.expect("the run has an excerpt");
    assert!(excerpt.contains("[truncated]"), "{excerpt}");
}

#[tokio::test]
async fn a_shell_job_rejects_session_delivery() {
    let harness = CronHarness::with_shell();
    let error = harness
        .create_shell("true", Some(CronDelivery::Session))
        .await
        .expect_err("session delivery is invalid for a shell job");

    assert_eq!(error.code, rsia_protocol::ErrorCode::InvalidParams);
    assert_eq!(
        error
            .details
            .as_ref()
            .and_then(|details| details.get("field")),
        Some(&serde_json::json!("delivery"))
    );
}

#[tokio::test]
async fn deleting_a_job_removes_its_archive() {
    let harness = CronHarness::with_shell();
    let job = harness
        .create_shell("echo bye", None)
        .await
        .expect("the shell job is created");
    fire(&harness, job.id).await;
    let run = harness.last_run(job.id);
    let archive = harness.archive.path_for(job.id, run.id);
    assert!(archive.exists());

    harness
        .cron
        .delete(&CronPrincipal::Operator, job.id)
        .await
        .expect("the job deletes");

    assert!(!archive.exists(), "the archive is removed with the job");
}

#[tokio::test]
async fn estop_cancels_a_running_shell_and_marks_delivery_unknown() {
    let harness = CronHarness::with_shell();
    harness.shell_executor.block_next();
    let job = harness
        .create_shell("sleep 100", None)
        .await
        .expect("the shell job is created");

    let at = harness.next_run_at(job.id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    for _ in 0..1_000 {
        if !harness.shell_executor.commands().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(harness.shell_executor.commands().len(), 1);

    harness.engage_estop();
    harness.cron.tick(Timestamp::from_millis(at + 1_000)).await;
    harness.shell_executor.release();
    harness.cron.wait_for_runs().await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Interrupted));
    assert_eq!(run.delivery, Some(CronDeliveryState::Unknown));
    assert_eq!(run.error.as_deref(), Some("cancelled"));
}

#[tokio::test]
async fn a_shell_job_is_listed_by_kind() {
    let harness = CronHarness::with_shell();
    let shell = harness
        .create_shell("true", None)
        .await
        .expect("the shell job is created");
    let agent = harness
        .create_session_job("ping")
        .await
        .expect("the agent job is created");

    let shells = harness
        .list_by_kind(rsia_protocol::CronPayloadKind::Shell)
        .await
        .expect("the shell jobs list")
        .items;
    assert_eq!(shells.len(), 1);
    assert_eq!(shells[0].id, shell.id);
    assert_eq!(
        shells[0].payload_kind,
        rsia_protocol::CronPayloadKind::Shell
    );
    let agents = harness
        .list_by_kind(rsia_protocol::CronPayloadKind::Agent)
        .await
        .expect("the agent jobs list")
        .items;
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0].id, agent.id);
}
