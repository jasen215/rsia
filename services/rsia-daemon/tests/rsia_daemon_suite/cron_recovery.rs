#![allow(dead_code, unused_imports)]
//! Startup recovery, misfire classification, and bounded catch-up.

use std::time::Duration;

use crate::support;

use rsia_daemon::{Misfire, classify_misfire};
use rsia_protocol::{CronDeliveryState, CronExecution, CronJobStatus, CronRule, Timestamp};

use support::cron::CronHarness;

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

#[test]
fn misfire_grace_splits_fire_from_skip() {
    let now = ts(1_000_000);
    let at = CronRule::At {
        at: "1970-01-01T00:16:30Z".into(),
    };
    assert_eq!(
        classify_misfire(&at, ts(1_000_000 - 30_000), now),
        Misfire::Fire
    );
    assert_eq!(
        classify_misfire(&at, ts(1_000_000 - 600_000), now),
        Misfire::SkipMissed
    );
    let every = CronRule::Every { every_seconds: 600 };
    assert_eq!(
        classify_misfire(&every, ts(1_000_000 - 200_000), now),
        Misfire::Fire
    );
    assert_eq!(
        classify_misfire(&every, ts(1_000_000 - 400_000), now),
        Misfire::SkipMissed
    );
    assert_eq!(
        classify_misfire(&every, ts(1_000_001), now),
        Misfire::NotDue
    );
}

#[tokio::test]
async fn three_missed_periods_fire_once_and_do_not_accumulate() {
    let h = CronHarness::new();
    let job = h.create_every(60).await.unwrap();
    let report = h.startup_at(240_000).await;
    assert_eq!(report.fired, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert!(stored.next_run_at > ts(240_000));
    assert_eq!(h.delivery.calls(), 1);
}

#[tokio::test]
async fn startup_fires_at_most_five_jobs_and_skips_the_rest() {
    let h = CronHarness::new();
    for _ in 0..7 {
        h.create_every(60).await.unwrap();
    }
    let report = h.startup_at(120_000).await;
    assert_eq!(report.fired, 5);
    assert_eq!(report.skipped, 2);
    assert_eq!(h.delivery.calls(), 5);
}

#[tokio::test]
async fn startup_records_a_missed_period_as_skipped() {
    let h = CronHarness::new();
    let job = h.create_every(600).await.unwrap();
    let report = h.startup_at(1_000_000).await;
    assert_eq!(report.fired, 0);
    assert_eq!(report.skipped, 1);
    assert_eq!(h.delivery.calls(), 0);
    let runs = h.index.cron_runs(job.id, None, 10).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].execution, Some(CronExecution::Skipped));
    assert_eq!(runs[0].delivery, Some(CronDeliveryState::NotRequired));
    assert_eq!(runs[0].error.as_deref(), Some("missed_by_400s"));
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.next_run_at, ts(1_200_000));
}

#[tokio::test]
async fn a_crash_after_claim_interrupts_the_run_and_retries_a_one_shot_once() {
    let h = CronHarness::new();
    let job = h.create_at(60_000).await.unwrap();
    h.claim_without_finish(job.id, 60_000);
    let report = h.recover_at(90_000).await;
    assert_eq!(report.interrupted, 1);
    let runs = h.index.cron_runs(job.id, None, 10).unwrap();
    assert_eq!(runs[0].execution, Some(CronExecution::Interrupted));
    assert_eq!(runs[0].delivery, Some(CronDeliveryState::Unknown));
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Active);
    assert_eq!(stored.next_run_at, ts(90_000));
    h.tick_at(95_000).await;
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 2);
}

#[tokio::test]
async fn an_old_interrupted_one_shot_stays_completed() {
    let h = CronHarness::new();
    let job = h.create_at(60_000).await.unwrap();
    h.claim_without_finish(job.id, 60_000);
    let report = h.recover_at(200_000).await;
    assert_eq!(report.interrupted, 1);
    assert_eq!(
        h.index.cron_job(job.id).unwrap().unwrap().status,
        CronJobStatus::Completed
    );
}

#[tokio::test]
async fn a_restart_does_not_recompute_a_committed_next_run_at() {
    let h = CronHarness::new_at(1_793_232_000_000);
    let job = h
        .create(CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "Asia/Shanghai".into(),
        })
        .await
        .unwrap();
    let before = job.next_run_at;
    h.set_clock(before.as_millis() + 1_000);
    h.recover_at(before.as_millis() + 1_000).await;
    assert_eq!(
        h.index.cron_job(job.id).unwrap().unwrap().next_run_at,
        before
    );
    h.startup_at(before.as_millis() - 1_000).await;
    let stored = h.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.next_run_at, before);
    assert_eq!(stored.run_count, 0);
    assert!(h.index.cron_runs(job.id, None, 10).unwrap().is_empty());
}

#[tokio::test]
async fn a_bad_row_is_skipped_quarantined_and_does_not_block_others() {
    let h = CronHarness::new();
    let good = h.create_every(60).await.unwrap();
    h.corrupt_rule("not-json");
    h.tick_at(60_000).await;
    assert_eq!(h.index.cron_runs(good.id, None, 10).unwrap().len(), 1);
    assert!(
        h.paths
            .quarantine
            .join(format!("cron-{}.json", h.last_created_id()))
            .exists()
    );
    assert_eq!(h.status_at(60_000).await.bad_rows.len(), 1);
}

#[tokio::test]
async fn a_disabled_startup_recovers_but_does_not_fire() {
    let h = CronHarness::new();
    let job = h.create_at(60_000).await.unwrap();
    h.claim_without_finish(job.id, 60_000);
    h.apply_config(|cron| cron.enabled = false);
    let report = h.startup_at(90_000).await;
    assert_eq!(report.interrupted, 1);
    assert_eq!(report.fired, 0);
    assert_eq!(h.delivery.calls(), 0);
    let runs = h.index.cron_runs(job.id, None, 10).unwrap();
    assert_eq!(runs.len(), 1);
    assert_eq!(runs[0].execution, Some(CronExecution::Interrupted));
    assert_eq!(
        h.index.cron_job(job.id).unwrap().unwrap().status,
        CronJobStatus::Active
    );
}

#[tokio::test]
async fn startup_quarantines_a_bad_row_and_fires_the_good_one() {
    let h = CronHarness::new();
    let good = h.create_every(60).await.unwrap();
    h.corrupt_rule("not-json");
    let bad = h.last_created_id();
    let report = h.startup_at(60_000).await;
    assert_eq!(report.fired, 1);
    assert_eq!(report.skipped, 0);
    assert_eq!(h.index.cron_runs(good.id, None, 10).unwrap().len(), 1);
    assert!(h.paths.quarantine.join(format!("cron-{bad}.json")).exists());
}

#[tokio::test]
async fn a_delivered_one_shot_is_not_retried() {
    let h = CronHarness::new();
    let job = h.create_at(60_000).await.unwrap();
    h.claim_without_finish(job.id, 60_000);
    let run = h.index.cron_runs(job.id, None, 10).unwrap()[0].clone();
    h.index
        .cron_set_delivery(run.id, CronDeliveryState::Delivered, None, None)
        .unwrap();
    let report = h.recover_at(90_000).await;
    assert_eq!(report.interrupted, 1);
    assert_eq!(report.retried, 0);
    assert_eq!(
        h.index.cron_job(job.id).unwrap().unwrap().status,
        CronJobStatus::Completed
    );
    h.tick_at(95_000).await;
    assert_eq!(h.index.cron_runs(job.id, None, 10).unwrap().len(), 1);
    assert_eq!(h.delivery.calls(), 0);
}

#[tokio::test]
async fn start_runs_startup_only_once() {
    let h = CronHarness::new();
    h.create_every(60).await.unwrap();
    h.set_clock(60_000);
    h.cron.start().await;
    h.delivery.release_all();
    h.cron.wait_for_runs().await;
    assert_eq!(h.delivery.calls(), 1);
    h.cron.start().await;
    h.cron.wait_for_runs().await;
    assert_eq!(h.delivery.calls(), 1);
}

#[tokio::test]
async fn startup_spaces_fires_and_records_over_limit_runs() {
    let h = CronHarness::new();
    let mut ids = Vec::new();
    for _ in 0..7 {
        ids.push(h.create_every(60).await.unwrap().id);
    }
    let report = h.startup_at(120_000).await;
    assert_eq!(report.fired, 5);
    assert_eq!(report.skipped, 2);
    assert_eq!(h.delivery.calls(), 5);
    assert_eq!(h.sleeper.calls(), vec![Duration::from_secs(5); 4]);

    let mut skipped = 0;
    for id in ids {
        let runs = h.index.cron_runs(id, None, 10).unwrap();
        if runs[0].execution == Some(CronExecution::Skipped) {
            skipped += 1;
            assert_eq!(runs[0].delivery, Some(CronDeliveryState::NotRequired));
            assert_eq!(runs[0].error.as_deref(), Some("missed_by_0s"));
        }
    }
    assert_eq!(skipped, 2);
}
