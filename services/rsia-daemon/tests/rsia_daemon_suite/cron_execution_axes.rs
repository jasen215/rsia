#![allow(dead_code, unused_imports)]
//! Execution-axis settlement from turn-end notices: the announcer pump, the
//! failure streak and auto-pause, idempotent settlement, and the async force
//! marker.

use crate::support;

use std::time::Duration;

use rsia_core::turn::Clock;
use rsia_daemon::{CronPrincipal, CronRunObserver, CronUpdate};
use rsia_protocol::{CronDeliveryState, CronExecution, CronJobStatus, TurnEndReason};
use rsia_testkit::ScriptedTurn;

use support::cron::{CronHarness, CronRunFor, FakeDelivery};

#[tokio::test]
async fn a_completed_turn_settles_execution_ok_with_delivery_delivered() {
    let h = CronHarness::with_real_turns().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    h.wait_for_turn(job.id).await;

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(run.turn_id, Some(h.last_turn_id()));
}

#[tokio::test]
async fn a_failed_turn_settles_execution_error_and_keeps_delivery_delivered() {
    let h = CronHarness::with_real_turns_failing().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    h.wait_for_turn(job.id).await;

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(
        run.error.as_deref(),
        Some("internal_error"),
        "the announcer's provider error code must reach the run"
    );
    let stored = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(stored.consecutive_failures, 1);
}

#[tokio::test]
async fn five_consecutive_failures_pause_the_job_and_resume_resets() {
    let h = CronHarness::with_real_turns_failing().await;
    let job = h.create_session_job("ping").await.unwrap();
    for _ in 0..5 {
        h.tick_until_run(job.id).await;
    }

    let paused = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(paused.status, CronJobStatus::Paused);
    assert_eq!(paused.consecutive_failures, 5);
    assert!(
        h.status_at(h.clock.now().as_millis())
            .await
            .bad_rows
            .is_empty()
    );

    let resumed = h
        .cron
        .update(
            &CronPrincipal::Operator,
            CronUpdate {
                id: job.id,
                expected_revision: paused.revision,
                title: None,
                payload: None,
                rule: None,
                delivery: None,
                status: Some(CronJobStatus::Active),
            },
        )
        .await
        .expect("resume");
    assert_eq!(resumed.cron.status, CronJobStatus::Active);
    assert_eq!(resumed.cron.consecutive_failures, 0);
}

#[tokio::test]
async fn finishing_the_same_run_twice_counts_once() {
    // A held delivery leaves the run unsettled, so both notices reach the
    // observer instead of racing the inline settlement.
    let h = CronHarness::with_config(30_000, 1, FakeDelivery::blocking());
    let job = h.create_every(60).await.unwrap();
    h.tick_claim_at(60_000).await;
    h.finish_by_observer(job.id, TurnEndReason::Failed).await;
    h.finish_by_observer(job.id, TurnEndReason::Failed).await;

    let stored = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(stored.consecutive_failures, 1);
    let records = h.wait_for_fire_records(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(
        records.len().max(h.fire_records().len()),
        1,
        "the duplicate settlement must not log a second cron.fire"
    );
}

#[tokio::test]
async fn a_late_force_failure_keeps_the_schedule_and_status() {
    let h = CronHarness::with_real_turns_holding().await;
    let job = h.create_session_job("ping").await.unwrap();
    let before = h.index.cron_job(job.id).unwrap().expect("the job");
    h.cron
        .force_run(&CronPrincipal::Operator, job.id)
        .await
        .expect("force starts");
    let run_id = h.last_run_id(job.id);
    let turn_id = h.wait_for_run_turn_id(job.id).await;

    h.cron
        .finish_execution(
            run_id,
            support::cron::turn_end_notice(h.session(), turn_id, TurnEndReason::Failed),
        )
        .await
        .expect("the force run settles");

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.execution, Some(CronExecution::Error));
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
    let after = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(after.status, before.status);
    assert_eq!(after.next_run_at, before.next_run_at);
    assert_eq!(
        after.consecutive_failures, 0,
        "a forced failure must not move the streak"
    );
    assert_eq!(after.last_error, None);
}

#[tokio::test]
async fn forced_failures_do_not_move_the_streak_or_pause_the_job() {
    let h = CronHarness::with_real_turns_failing().await;
    let job = h.create_session_job("ping").await.unwrap();

    for settled in 1..=5 {
        // A force run is keyed by its occurrence, so each probe needs its own.
        h.set_clock(i64::try_from(settled).expect("a small loop index") * 1_000);
        h.cron
            .force_run(&CronPrincipal::Operator, job.id)
            .await
            .expect("force starts");
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let runs = h.runs(job.id);
                let job = h.index.cron_job(job.id).unwrap().expect("the job");
                if runs.len() == settled
                    && runs.iter().all(|run| run.finished_at.is_some())
                    && job.claimed_at.is_none()
                {
                    return;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("each force run settles");
    }

    let stored = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(
        stored.consecutive_failures, 0,
        "five forced failures moved the streak"
    );
    assert_eq!(stored.status, CronJobStatus::Active);
    assert_eq!(stored.last_error, None);

    // The next scheduled failure starts from the stored value, not from zero.
    h.tick_until_run(job.id).await;
    let stored = h.index.cron_job(job.id).unwrap().expect("the job");
    assert_eq!(stored.consecutive_failures, 1);
    assert_eq!(stored.last_error.as_deref(), Some("internal_error"));
    assert_eq!(stored.status, CronJobStatus::Active);
}

#[tokio::test]
async fn an_ok_execution_keeps_a_failed_delivery() {
    let h = CronHarness::with_real_turns_holding().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.cron
        .force_run(&CronPrincipal::Operator, job.id)
        .await
        .expect("force starts");
    let run_id = h.last_run_id(job.id);
    let turn_id = h.wait_for_run_turn_id(job.id).await;
    h.index
        .cron_set_delivery(run_id, CronDeliveryState::Failed, Some(turn_id), None)
        .expect("the delivery axis is rewritten");

    h.cron
        .finish_execution(
            run_id,
            support::cron::turn_end_notice(h.session(), turn_id, TurnEndReason::Completed),
        )
        .await
        .expect("the run settles");

    let run = h.index.cron_run_for(job.id).unwrap().expect("a run");
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(run.error.as_deref(), Some("delivery_failed"));
    let stored = h.index.cron_job(job.id).unwrap().expect("the job");
    // The run keeps both axes, but a forced probe does not move the job's
    // failure streak or its last_error.
    assert_eq!(stored.consecutive_failures, 0);
    assert_eq!(stored.last_error, None);
}

#[tokio::test]
async fn an_async_session_fire_logs_exactly_one_record() {
    let h = CronHarness::with_real_turns().await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    h.wait_for_turn(job.id).await;

    let records = h.wait_for_fire_records(1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    let records = records.len().max(h.fire_records().len());
    assert_eq!(records, 1, "one fire must produce one cron.fire record");
    let line = h.fire_records().into_iter().next().expect("a record");
    assert!(line.contains("execution=ok"), "{line}");
}

#[tokio::test]
async fn a_gone_waiter_falls_back_to_the_run_map() {
    let slow = ScriptedTurn::Text {
        chunks: vec!["slow".into(), "er".into()],
        delay: Some(Duration::from_secs(2)),
    };
    let h = CronHarness::with_real_turn_script(vec![slow; 8]).await;
    let job = h.create_session_job("ping").await.unwrap();
    h.tick_at(job.next_run_at.as_millis()).await;
    let turn_id = h.wait_for_run_turn_id(job.id).await;

    let receiver = h.cron.wait_for_end(h.session(), turn_id);
    drop(receiver);

    let run = h.wait_for_turn(job.id).await;
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert!(run.finished_at.is_some(), "the fallback settled the run");
}
