//! Shell job lifecycle: lanes, claim TTL, estop, and recovery (spec 130.1 §4).
//!
//! A shell run must not occupy its session lane, must be cancellable by estop,
//! and must not be retried after a crash. The executor is the harness fake, so
//! each test controls exactly when the run settles.

#![allow(dead_code)]

use crate::support;

use std::time::Duration;

use rsia_core::cron::shell::SHELL_MAX_TIMEOUT_SECONDS;
use rsia_daemon::{CLAIM_TTL_SECONDS, claim_ttl_seconds};
use rsia_protocol::{CronDeliveryState, CronExecution, CronJobId, CronPayload, Timestamp};
use support::cron::{CronHarness, FakeDelivery, shell_outcome};

fn shell_payload(timeout_seconds: u32) -> CronPayload {
    CronPayload::Shell {
        command: "true".into(),
        output_format: None,
        timeout_seconds: Some(timeout_seconds),
    }
}

async fn wait_settled(harness: &CronHarness, job_id: CronJobId) {
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(run) = harness.runs(job_id).first()
                && run.finished_at.is_some()
            {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("the shell run settles");
}

#[test]
fn the_shell_timeout_never_exceeds_the_claim_ttl() {
    assert_eq!(claim_ttl_seconds(&shell_payload(30)), 3_660);
    assert_eq!(claim_ttl_seconds(&shell_payload(3_600)), 3_660);
    assert!(
        u64::from(SHELL_MAX_TIMEOUT_SECONDS) + 60
            <= u64::try_from(CLAIM_TTL_SECONDS).expect("the TTL is positive")
    );
}

#[tokio::test]
async fn a_shell_job_runs_beside_a_blocked_agent_job_in_the_same_session() {
    let harness = CronHarness::with_config(30_000, 4, FakeDelivery::blocking());
    harness.install_shell_sink();
    harness
        .shell_executor
        .set_outcome(shell_outcome(0, "ok\n", ""));
    let agent = harness
        .create_every(60)
        .await
        .expect("the agent job exists");
    let shell = harness
        .create_shell("echo ok", None)
        .await
        .expect("the shell job exists");

    let at = harness.next_run_at(shell.id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    wait_settled(&harness, shell.id).await;

    let agent_run = harness.last_run(agent.id);
    assert!(
        agent_run.finished_at.is_none(),
        "the blocked agent delivery still holds its run"
    );
    assert_eq!(
        harness.last_run(shell.id).execution,
        Some(CronExecution::Ok),
        "the shell run does not wait behind the session lane"
    );

    harness.delivery.release_all();
    harness.cron.wait_for_runs().await;
}

#[tokio::test]
async fn estop_does_not_count_a_cancelled_shell_as_a_failure() {
    let harness = CronHarness::with_shell();
    harness.shell_executor.block_next();
    let job = harness
        .create_shell("sleep 999", None)
        .await
        .expect("the shell job exists");

    let at = harness.next_run_at(job.id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    for _ in 0..1_000 {
        if !harness.shell_executor.commands().is_empty() {
            break;
        }
        tokio::task::yield_now().await;
    }

    harness.engage_estop();
    harness.cron.tick(Timestamp::from_millis(at + 1_000)).await;
    harness.shell_executor.release();
    harness.cron.wait_for_runs().await;

    let run = harness.last_run(job.id);
    assert_eq!(run.execution, Some(CronExecution::Interrupted));
    assert_eq!(run.delivery, Some(CronDeliveryState::Unknown));
    let stored = harness
        .index
        .cron_job(job.id)
        .expect("the job table reads")
        .expect("the job exists");
    assert_eq!(
        stored.consecutive_failures, 0,
        "a cancellation is not a job failure"
    );
}

#[tokio::test]
async fn an_interrupted_shell_run_is_not_retried() {
    let harness = CronHarness::with_shell();
    let job = harness
        .create_shell("echo ok", None)
        .await
        .expect("the shell job exists");
    let next = harness.next_run_at(job.id).as_millis();
    harness.claim_without_finish(job.id, next);

    harness.recover_at(next + 4_000_000).await;

    let runs = harness.runs(job.id);
    assert_eq!(runs.len(), 1, "recovery must not add a retry run");
    assert_eq!(runs[0].execution, Some(CronExecution::Interrupted));
    assert_eq!(runs[0].delivery, Some(CronDeliveryState::Unknown));
}

#[tokio::test]
async fn an_in_flight_shell_run_is_visible_to_the_power_signal() {
    let harness = CronHarness::with_config(30_000, 4, FakeDelivery::immediate());
    harness.install_shell_sink();
    harness.shell_executor.block_next();
    let shell = harness
        .create_shell("echo ok", None)
        .await
        .expect("the shell job exists");
    assert_eq!(harness.cron.shell_runs_in_flight(), 0);

    let at = harness.next_run_at(shell.id).as_millis();
    harness.clock.set(at);
    harness.cron.tick(Timestamp::from_millis(at)).await;
    harness.wait_for_shell_start().await;
    assert_eq!(harness.cron.shell_runs_in_flight(), 1);

    harness.shell_executor.release();
    wait_settled(&harness, shell.id).await;
    assert_eq!(harness.cron.shell_runs_in_flight(), 0);
}
