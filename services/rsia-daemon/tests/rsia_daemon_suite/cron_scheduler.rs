#![allow(dead_code, unused_imports)]
//! The scheduler tick: claim, lanes, settlement, backoff, and force-run.

use crate::support;

use rsia_daemon::{CronCreate, CronPrincipal, CronRunObserver, TurnEndNotice};
use rsia_protocol::{
    CronDeliveryState, CronExecution, CronJobStatus, CronPayload, CronRule, ErrorCode, Timestamp,
    TurnEndReason, TurnId,
};
use rsia_storage::cron::{CronAdvance, CronClaim};

use support::cron::{CronHarness, FakeDelivery};

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn claimed(run: CronClaim) -> rsia_storage::cron::CronRunRow {
    match run {
        CronClaim::Claimed(run) => run,
        other => panic!("expected a claim, got {other:?}"),
    }
}

#[tokio::test]
async fn one_tick_claims_at_most_max_concurrent_runs() {
    let h = CronHarness::with_config(10, 4, FakeDelivery::blocking());
    for _ in 0..10 {
        let session = h.new_session();
        h.create_every_for(session, 60).await.unwrap();
    }
    let report = h.tick_claim_at(60_000).await;
    assert_eq!(report.claimed, 4);
    assert_eq!(h.delivery.max_in_flight(), 4);

    h.release_all();
    h.cron.wait_for_runs().await;
    h.delivery.rearm();
    let second = h.tick_claim_at(120_000).await;
    assert_eq!(second.claimed, 4);
    assert_eq!(h.delivery.max_in_flight(), 4, "never above the cap");
    h.release_all();
    h.cron.wait_for_runs().await;
}

#[tokio::test]
async fn one_session_never_runs_two_turns_at_once() {
    let h = CronHarness::with_config(4, 4, FakeDelivery::blocking());
    let session = h.session();
    for _ in 0..2 {
        h.create_every_for(session, 60).await.unwrap();
    }
    h.tick_claim_at(60_000).await;
    assert_eq!(h.delivery.in_flight_for(session), 1);
    h.release_one(session);
    h.cron.wait_for_runs().await;
    h.tick_claim_at(61_000).await;
    assert_eq!(h.delivery.max_in_flight_for(session), 1);
    h.release_all();
    h.cron.wait_for_runs().await;
}

#[tokio::test]
async fn lane_serializes_across_a_release_boundary() {
    let h = CronHarness::with_config(4, 4, FakeDelivery::blocking());
    let session = h.session();
    for _ in 0..2 {
        h.create_every_for(session, 60).await.unwrap();
    }
    h.tick_claim_at(60_000).await;
    assert_eq!(h.delivery.in_flight_for(session), 1);
    h.release_one(session);
    h.cron.wait_for_runs().await;
    h.tick_claim_at(61_000).await;
    assert_eq!(h.delivery.in_flight_for(session), 1);
    assert_eq!(h.delivery.max_in_flight_for(session), 1);
    h.release_all();
    h.cron.wait_for_runs().await;
}

#[tokio::test]
async fn a_claimed_occurrence_is_not_claimed_twice() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    h.tick_at(60_000).await;
    h.tick_at(60_000).await;
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
}

#[tokio::test]
async fn a_live_claim_is_not_claimed_by_the_next_tick() {
    let h = CronHarness::with_config(4, 4, FakeDelivery::blocking());
    let job = h.create_every(60).await.unwrap();
    assert_eq!(h.tick_claim_at(60_000).await.claimed, 1);
    assert_eq!(h.tick_claim_at(120_000).await.claimed, 0);
    h.release_all();
    h.cron.wait_for_runs().await;
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
}

#[tokio::test]
async fn settlement_applies_the_failure_backoff() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    h.delivery.fail_next();
    h.tick_at(60_000).await;
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.consecutive_failures, 1);
    assert!(stored.next_run_at >= ts(60_000 + 30_000));
}

#[tokio::test]
async fn a_late_failure_pushes_the_next_run_past_the_backoff() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    let run = claimed(
        h.index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    h.clock.set(110_000);
    h.cron
        .finish_execution(
            run.id,
            TurnEndNotice {
                session_id: h.session(),
                turn_id: TurnId::new(),
                reason: TurnEndReason::Cancelled,
                error_code: None,
                output_message_id: None,
            },
        )
        .await
        .unwrap();
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.consecutive_failures, 1);
    assert_eq!(stored.next_run_at, ts(140_000), "now + 30s wins over 120s");
}

#[tokio::test]
async fn five_failures_pause_the_job() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    for _ in 0..5 {
        let due = h.index.cron_job(job.id).unwrap().unwrap().next_run_at;
        h.delivery.fail_next();
        h.tick_at(due.as_millis()).await;
    }
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.consecutive_failures, 5);
    assert_eq!(stored.status, CronJobStatus::Paused);
    assert_eq!(stored.last_error.as_deref(), Some("boom"));
}

#[tokio::test]
async fn a_success_leaves_the_schedule_advanced_by_the_claim() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    h.tick_at(60_000).await;
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.next_run_at, ts(120_000));
    assert_eq!(stored.run_count, 1);
    assert_eq!(stored.last_run_at, Some(ts(60_000)));
    assert_eq!(stored.consecutive_failures, 0);
    let run = &h.index.cron_runs(job.id, None, 1).unwrap()[0];
    assert_eq!(run.execution, Some(CronExecution::Ok));
    assert_eq!(run.delivery, Some(CronDeliveryState::Delivered));
}

#[tokio::test]
async fn an_at_job_completes_on_its_tick() {
    let h = CronHarness::new();
    let job = h
        .create(CronRule::At {
            at: "2026-10-29T00:00:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(job.next_run_at, ts(1_793_232_000_000));
    assert_eq!(h.tick_at(1_793_232_000_000).await.claimed, 1);
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
    assert_eq!(stored.run_count, 1);
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
    assert_eq!(h.tick_at(1_793_232_060_000).await.claimed, 0);
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
}

#[tokio::test]
async fn force_run_works_on_paused_and_completed_jobs() {
    let h = CronHarness::new();
    let paused = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "paused".into(),
                payload: CronPayload::Agent {
                    prompt: "ping".into(),
                },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: Some(h.session()),
                paused: true,
            },
        )
        .await
        .unwrap();
    let before = h.index.cron_job(paused.id).unwrap().unwrap();
    let run = h
        .cron
        .force_run(&CronPrincipal::Operator, paused.id)
        .await
        .unwrap();
    assert_eq!(run.job_id, paused.id);
    assert!(run.finished_at.is_none());
    h.cron.wait_for_runs().await;
    let after = h.index.cron_job(paused.id).unwrap().unwrap();
    assert_eq!(after.status, CronJobStatus::Paused);
    assert_eq!(after.next_run_at, before.next_run_at);
    assert_eq!(after.run_count, 1);

    let completed = h.create_every(60).await.unwrap();
    let original_next = h.index.cron_job(completed.id).unwrap().unwrap().next_run_at;
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET status = 'completed' WHERE id = ?1",
                [completed.id.to_string()],
            )
        })
        .expect("complete the job");
    h.cron
        .force_run(&CronPrincipal::Operator, completed.id)
        .await
        .unwrap();
    h.cron.wait_for_runs().await;
    let stored = h.index.cron_job(completed.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
    assert_eq!(stored.next_run_at, original_next);
}

#[tokio::test]
async fn a_failed_force_run_keeps_the_schedule_and_status() {
    let h = CronHarness::new();
    let job = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "paused".into(),
                payload: CronPayload::Agent {
                    prompt: "ping".into(),
                },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: Some(h.session()),
                paused: true,
            },
        )
        .await
        .unwrap();
    let before = h.index.cron_job(job.id).unwrap().unwrap();
    h.clock.set(100_000);
    h.delivery.fail_next();
    let run = h
        .cron
        .force_run(&CronPrincipal::Operator, job.id)
        .await
        .unwrap();
    h.cron.wait_for_runs().await;
    assert!(
        !h.cron.force_marker_pending(i64::try_from(run.id).unwrap()),
        "an inline force settlement must clear the marker"
    );
    let after = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(after.status, CronJobStatus::Paused);
    assert_eq!(after.next_run_at, before.next_run_at);
    assert_eq!(after.consecutive_failures, 0);
    assert_eq!(after.last_error, None);
    assert_eq!(after.run_count, 1);
    let stored = h
        .index
        .cron_run(i64::try_from(run.id).unwrap())
        .unwrap()
        .unwrap();
    assert_eq!(stored.execution, Some(CronExecution::Error));
    assert_eq!(stored.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(stored.error.as_deref(), Some("boom"));

    let active = h.create_every(60).await.unwrap();
    let active_before = h.index.cron_job(active.id).unwrap().unwrap();
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET consecutive_failures = 4 WHERE id = ?1",
                [active.id.to_string()],
            )
        })
        .expect("seed four failures");
    h.delivery.fail_next();
    h.cron
        .force_run(&CronPrincipal::Operator, active.id)
        .await
        .unwrap();
    h.cron.wait_for_runs().await;
    let active_after = h.index.cron_job(active.id).unwrap().unwrap();
    assert_eq!(active_after.status, CronJobStatus::Active);
    assert_eq!(active_after.next_run_at, active_before.next_run_at);
    assert_eq!(active_after.consecutive_failures, 4);
    assert_eq!(active_after.last_error, None);
}

#[tokio::test]
async fn force_run_conflicts_with_a_live_claim() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    let run = claimed(
        h.index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    assert_eq!(run.job_id, job.id);
    let error = h
        .cron
        .force_run(&CronPrincipal::Operator, job.id)
        .await
        .expect_err("a live claim blocks the force run");
    assert_eq!(error.code, ErrorCode::VersionConflict);
}

#[tokio::test]
async fn finish_execution_maps_every_turn_reason() {
    for (reason, code, execution, detail) in [
        (TurnEndReason::Completed, None, CronExecution::Ok, None),
        (TurnEndReason::Forked, None, CronExecution::Ok, None),
        (
            TurnEndReason::Cancelled,
            None,
            CronExecution::Error,
            Some("cancelled"),
        ),
        (
            TurnEndReason::Failed,
            Some(ErrorCode::ProviderError),
            CronExecution::Error,
            Some("provider_error"),
        ),
        (
            TurnEndReason::BudgetExceeded,
            None,
            CronExecution::Error,
            Some("budget_exceeded"),
        ),
    ] {
        let h = CronHarness::new();
        let job = h.create_every(60).await.unwrap();
        let run = claimed(
            h.index
                .cron_claim(
                    job.id,
                    job.next_run_at,
                    CronAdvance::Next(ts(120_000)),
                    ts(60_000),
                )
                .unwrap(),
        );
        h.cron
            .finish_execution(
                run.id,
                TurnEndNotice {
                    session_id: h.session(),
                    turn_id: TurnId::new(),
                    reason,
                    error_code: code,
                    output_message_id: None,
                },
            )
            .await
            .unwrap();
        let stored = h.index.cron_run(run.id).unwrap().unwrap();
        assert_eq!(stored.execution, Some(execution), "{reason:?}");
        assert_eq!(stored.error.as_deref(), detail, "{reason:?}");
    }
}

#[tokio::test]
async fn finish_execution_is_idempotent() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    let run = claimed(
        h.index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let notice = TurnEndNotice {
        session_id: h.session(),
        turn_id: TurnId::new(),
        reason: TurnEndReason::Completed,
        error_code: None,
        output_message_id: None,
    };
    h.cron
        .finish_execution(run.id, notice.clone())
        .await
        .unwrap();
    let first = h.index.cron_run(run.id).unwrap().unwrap();
    h.cron.finish_execution(run.id, notice).await.unwrap();
    let second = h.index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(second.finished_at, first.finished_at);
    assert_eq!(second.execution, first.execution);
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.run_count, 1);
    assert_eq!(stored.consecutive_failures, 0);
}

#[tokio::test]
async fn finish_execution_reports_a_missing_run_or_job() {
    let h = CronHarness::new();
    let notice = TurnEndNotice {
        session_id: h.session(),
        turn_id: TurnId::new(),
        reason: TurnEndReason::Completed,
        error_code: None,
        output_message_id: None,
    };
    let missing_run = h
        .cron
        .finish_execution(999_999, notice.clone())
        .await
        .expect_err("no such run");
    assert_eq!(missing_run.code, ErrorCode::NotFound_);

    let job = h.create_every(60).await.unwrap();
    let run = claimed(
        h.index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    h.index
        .with_connection(|conn| {
            conn.execute_batch("PRAGMA foreign_keys = OFF")?;
            conn.execute("DELETE FROM cron_jobs WHERE id = ?1", [job.id.to_string()])
        })
        .expect("remove the job but keep its run");
    let missing_job = h
        .cron
        .finish_execution(run.id, notice)
        .await
        .expect_err("the run has no job");
    assert_eq!(missing_job.code, ErrorCode::NotFound_);
}

#[tokio::test]
async fn the_observer_surface_records_and_unwatches_a_turn() {
    let h = CronHarness::new();
    let session = h.session();
    let turn = TurnId::new();
    let mut wait = h.cron.wait_for_end(session, turn);
    h.cron.watch(session, turn, 7);
    h.cron.unwatch(session, turn);
    assert!(
        wait.try_recv().is_err(),
        "no task-6 pump sends a turn end yet"
    );
}

#[tokio::test]
async fn a_disabled_config_claims_nothing() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    h.apply_config(|cron| cron.enabled = false);
    let report = h.tick_at(60_000).await;
    assert_eq!(report.claimed, 0);
    assert!(h.index.cron_runs(job.id, None, 10).unwrap().is_empty());
}

#[tokio::test]
async fn status_reports_running_while_a_delivery_is_held() {
    let h = CronHarness::with_config(4, 4, FakeDelivery::blocking());
    h.create_every(60).await.unwrap();
    assert_eq!(h.cron.status().await.unwrap().running, 0);
    h.tick_claim_at(60_000).await;
    let held = h.cron.status().await.unwrap();
    assert_eq!(held.running, 1);
    assert_eq!(held.claimed, 1);
    h.release_all();
    h.cron.wait_for_runs().await;
    let settled = h.cron.status().await.unwrap();
    assert_eq!(settled.running, 0);
    assert_eq!(settled.claimed, 0);
}
