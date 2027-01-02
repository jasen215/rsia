//! Cron ticker lifecycle, emergency stop, config watch, and shutdown (spec 130
//! §4.2, Task 11).

#![allow(dead_code)]

use crate::support;

use std::time::Duration;

use rsia_core::config::CronConfig;
use rsia_protocol::{CronJobId, CronJobStatus, SessionId, Timestamp};
use rsia_testkit::ScriptedTurn;
use support::cron::{CronHarness, FakeDelivery};

fn done() -> ScriptedTurn {
    ScriptedTurn::Text {
        chunks: vec!["ok".into()],
        delay: None,
    }
}

fn disabled() -> CronConfig {
    CronConfig {
        enabled: false,
        max_concurrent_runs: 4,
        poll_interval_ms: 60_000,
        ..CronConfig::default()
    }
}

#[tokio::test]
async fn estop_stops_claiming() {
    let harness = CronHarness::new();
    let job = harness.create_every(60).await.expect("job");
    let before = harness.next_run_at(job.id);
    harness.engage_estop();

    harness.tick_at(before.as_millis()).await;
    harness.tick_at(before.as_millis() + 60_000).await;

    assert!(harness.runs(job.id).is_empty());
    let stored = harness.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Active);
    assert_eq!(stored.next_run_at, before);
}

#[tokio::test]
async fn resume_does_not_catch_up_the_estop_window() {
    let harness = CronHarness::new();
    let job = harness.create_every(60).await.expect("job");
    harness.engage_estop();
    harness.tick_at(60_000).await;
    harness.tick_at(120_000).await;
    harness.tick_at(180_000).await;
    assert!(harness.runs(job.id).is_empty());

    harness.release_estop();
    harness.tick_at(180_001).await;
    assert!(harness.runs(job.id).is_empty(), "no backfill");
    let next = harness.next_run_at(job.id);
    assert!(
        next.as_millis() > 180_001,
        "the window moved past the release"
    );

    harness.tick_at(next.as_millis()).await;
    assert_eq!(harness.runs(job.id).len(), 1);
}

#[tokio::test]
async fn releasing_estop_completes_an_at_job_whose_occurrence_passed() {
    let harness = CronHarness::new();
    let job = harness.create_at(60_000).await.expect("job");
    harness.engage_estop();
    harness.tick_at(60_000).await;
    harness.release_estop();

    harness.tick_at(60_001).await;

    let stored = harness.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
    assert!(harness.runs(job.id).is_empty());
}

#[tokio::test]
async fn disabling_cron_stops_claims_and_keeps_jobs() {
    let harness = CronHarness::new();
    let job = harness.create_every(60).await.expect("job");
    harness.apply_config(|cron| *cron = disabled());

    harness.tick_at(60_000).await;

    assert!(harness.runs(job.id).is_empty());
    assert!(harness.index.cron_job(job.id).unwrap().is_some());

    harness.apply_config(|cron| *cron = CronConfig::default());
    harness.tick_at(120_000).await;
    assert_eq!(harness.runs(job.id).len(), 1);
}

#[tokio::test]
async fn enabling_cron_runs_the_startup_pass() {
    let harness = CronHarness::with_real_turn_script_and_poll(vec![done(); 16], 60_000).await;
    harness.set_clock(1_000_000);
    harness.apply_config(|cron| *cron = disabled());
    let job = harness.create_at(1_010_000).await.expect("job");
    // Past the two-minute misfire grace: startup records a skipped run, while
    // a plain tick would deliver it.
    harness.set_clock(1_300_000);
    harness.start().await;
    assert!(harness.runs(job.id).is_empty(), "disabled at start");
    tokio::time::sleep(Duration::from_millis(20)).await;

    harness.apply_config(|cron| *cron = CronConfig::default());

    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.runs(job.id).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the false-to-true edge runs startup");
    let run = harness.last_run(job.id);
    assert_eq!(
        run.execution,
        Some(rsia_protocol::CronExecution::Skipped),
        "{run:?}"
    );
    assert_eq!(
        run.delivery,
        Some(rsia_protocol::CronDeliveryState::NotRequired)
    );
}

#[tokio::test]
async fn shutdown_joins_the_background_tasks() {
    let harness = CronHarness::with_real_turn_script_and_poll(vec![done(); 16], 25).await;
    let started = std::time::Instant::now();
    harness.start().await;
    harness.shutdown().await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_secs(1),
        "a clean shutdown joins at once, took {elapsed:?}"
    );
    assert!(
        !harness.log_text().contains("cron.shutdown_aborted"),
        "no task needed the abort path"
    );

    harness.set_clock(1_000_000);
    let job = harness.create_at(1_002_000).await.expect("job");
    harness.set_clock(1_003_000);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(harness.runs(job.id).is_empty(), "no run after shutdown");
}

/// The ticker must not busy-spin while a due row stays unclaimable.
///
/// The first pass claims `first`, whose blocking delivery holds the lane, so
/// `second` stays due in the same session. Without a wake floor the next sleep
/// is 1 ms and the loop runs thousands of passes per second.
#[tokio::test]
async fn a_due_job_that_cannot_be_claimed_does_not_spin() {
    let harness = CronHarness::with_waiting_config(25, 4, FakeDelivery::blocking());
    harness.set_clock(1_000_000);
    let first = harness.create_every(60).await.expect("first job");
    harness.create_every(60).await.expect("second job");
    harness.start().await;
    harness.set_clock(1_060_000);
    harness.cron.wake();

    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.runs(first.id).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first job claims");

    // Let the pass that found the lane busy store its next wake.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let before = harness.sleeper.calls().len();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let calls = harness.sleeper.calls();
    let recent = &calls[before..];

    assert!(recent.len() >= 3, "the ticker stopped looping: {recent:?}");
    let short: Vec<_> = recent
        .iter()
        .filter(|duration| **duration < Duration::from_millis(5))
        .collect();
    assert!(
        short.is_empty(),
        "a lane-busy due row busy-spins: {short:?} among {recent:?}"
    );
    harness.release_all();
}

/// The cap path is a different `break`: five due jobs across five sessions
/// with a cap of four leave one due after every pass.
#[tokio::test]
async fn a_capped_due_job_does_not_spin() {
    let harness = CronHarness::with_waiting_config(25, 4, FakeDelivery::blocking());
    harness.set_clock(1_000_000);
    let first = harness.create_every(60).await.expect("first job");
    let template = harness
        .index
        .cron_job(first.id)
        .expect("read the first job")
        .expect("the first job exists");
    for _ in 0..4 {
        let mut row = template.clone();
        row.id = CronJobId::new();
        row.session_id = SessionId::new();
        harness
            .index
            .cron_insert_job(&row)
            .expect("insert a due job");
    }
    harness.start().await;
    harness.set_clock(1_060_000);
    harness.cron.wake();

    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.runs(first.id).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the first job claims");

    tokio::time::sleep(Duration::from_millis(50)).await;
    let before = harness.sleeper.calls().len();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let calls = harness.sleeper.calls();
    let recent = &calls[before..];

    assert!(recent.len() >= 3, "the ticker stopped looping: {recent:?}");
    let short: Vec<_> = recent
        .iter()
        .filter(|duration| **duration < Duration::from_millis(5))
        .collect();
    assert!(
        short.is_empty(),
        "a cap-blocked due row busy-spins: {short:?} among {recent:?}"
    );
    harness.release_all();
}

#[tokio::test]
async fn estop_does_not_spin_the_ticker() {
    let harness = CronHarness::with_real_turn_script_and_poll(vec![done(); 16], 25).await;
    harness.set_clock(1_000_000);
    let job = harness.create_at(1_060_000).await.expect("job");
    harness.start().await;
    // Let one ticker pass store the job as the next wake.
    tokio::time::sleep(Duration::from_millis(60)).await;

    harness.engage_estop();
    harness.set_clock(1_100_000);
    // The first iteration after the clock jump consumes the stale wake; the
    // engaged branch must set a fresh one before the measurement starts.
    tokio::time::sleep(Duration::from_millis(20)).await;
    let before = harness.sleeper.calls().len();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let recent = harness.sleeper.calls();
    let recent = &recent[before..];

    assert!(!recent.is_empty(), "the ticker kept looping");
    let short: Vec<_> = recent
        .iter()
        .filter(|duration| **duration < Duration::from_millis(5))
        .collect();
    assert!(
        short.is_empty(),
        "the engaged branch busy-spins: {short:?} among {recent:?}"
    );
    assert!(harness.runs(job.id).is_empty(), "estop claimed nothing");
}

#[tokio::test]
async fn start_with_estop_engaged_claims_nothing() {
    let harness = CronHarness::new();
    harness.set_clock(0);
    let job = harness.create_at(60_000).await.expect("job");
    harness.set_clock(100_000);
    let before = harness.next_run_at(job.id);
    harness.engage_estop();

    harness.start().await;

    assert!(harness.runs(job.id).is_empty(), "startup claimed a due job");
    let stored = harness.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Active);
    assert_eq!(stored.next_run_at, before, "the schedule moved");
    assert!(
        !harness.log_text().contains("estop_active"),
        "no run recorded the estop as an execution error"
    );

    harness.release_estop();
    harness.tick_at(100_000).await;

    assert!(harness.runs(job.id).is_empty(), "release wrote a run row");
    let stored = harness.index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
}

#[tokio::test]
async fn an_estop_release_advances_a_cancelled_run_without_waiting_for_the_ttl() {
    let hold = ScriptedTurn::TextThenHang {
        chunks: vec!["holding".into()],
    };
    let mut script = vec![hold];
    script.extend(vec![done(); 15]);
    let harness = CronHarness::with_real_turn_script_and_poll(script, 25).await;
    harness.set_clock(1_000_000);
    let job = harness.create_every(60).await.expect("job");
    // The client turn holds the session, so the claimed run waits for the
    // next boundary and its delivery task stays in `running` for the estop.
    let blocker = harness.start_client_turn_and_hold().await;
    harness.start().await;

    let next = harness.next_run_at(job.id);
    harness.set_clock(next.as_millis());
    tokio::time::timeout(Duration::from_secs(5), async {
        while harness.runs(job.id).is_empty() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the ticker claims the occurrence");
    let cancelled_id = harness.last_run_id(job.id);

    harness.engage_estop();
    harness.wait_for_log_contains("cron.estop_abandoned").await;
    harness.release_estop();
    harness.wait_for_log_contains("cron.estop_released").await;
    harness.finish_client_turn(blocker).await;

    // The cancelled run's claim must be gone, so the next occurrence can fire
    // instead of waiting out the 3660s claim TTL.
    let following = harness.next_run_at(job.id);
    harness.set_clock(following.as_millis());
    tokio::time::timeout(Duration::from_secs(10), async {
        while harness.runs(job.id).len() < 2 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the released ticker fires the fresh occurrence");

    let runs = harness.runs(job.id);
    assert_eq!(runs.len(), 2, "one interrupted run plus one fresh run");
    let cancelled = runs
        .iter()
        .find(|run| run.id == cancelled_id)
        .expect("the cancelled run exists");
    assert_eq!(
        cancelled.execution,
        Some(rsia_protocol::CronExecution::Interrupted)
    );
    assert!(
        runs.iter()
            .all(|run| run.execution != Some(rsia_protocol::CronExecution::Skipped)),
        "release must not record a skipped occurrence"
    );
}

#[tokio::test]
async fn release_records_a_claim_conflict_without_moving_the_occurrence() {
    let harness = CronHarness::with_real_turns().await;
    let job = harness.create_every(60).await.expect("job");
    let next = harness.next_run_at(job.id);
    harness.claim_without_finish(job.id, next.as_millis());

    harness.engage_estop();
    harness.tick_at(next.as_millis()).await;
    harness.release_estop();
    harness.tick_at(next.as_millis() + 1).await;

    harness
        .wait_for_log_contains("cron.estop_skip_conflict")
        .await;
    let status = harness.status_at(next.as_millis() + 1).await;
    let expected = format!("cron estop skip {}: the row moved or is claimed", job.id);
    assert_eq!(status.last_tick_error.as_deref(), Some(expected.as_str()));
    assert_eq!(
        harness.index.cron_job(job.id).unwrap().unwrap().next_run_at,
        next,
        "a claimed occurrence does not move on release"
    );
}

#[tokio::test]
async fn the_ticker_fires_a_due_job_without_an_explicit_tick() {
    let harness = CronHarness::with_real_turn_script_and_poll(vec![done(); 16], 25).await;
    harness.start().await;
    harness.set_clock(1_000_000);
    let job = harness.create_at(1_002_000).await.expect("job");
    harness.set_clock(1_003_000);

    tokio::time::timeout(Duration::from_secs(5), harness.wait_for_turn(job.id))
        .await
        .expect("the ticker loop fires the job");
}

#[tokio::test]
async fn status_reports_a_stale_heartbeat() {
    let harness = CronHarness::new();
    harness.set_heartbeat(60_000);
    let stale = harness.status_at(60_000 + 60_001).await;
    assert!(!stale.ticker_alive);

    harness.tick_at(180_001).await;
    let alive = harness.status_at(180_001).await;
    assert!(alive.ticker_alive);
}

#[tokio::test]
async fn start_records_a_heartbeat_before_the_first_tick() {
    let harness = CronHarness::with_waiting_config(30_000, 4, FakeDelivery::immediate());
    harness.set_clock(1_000);
    harness.start().await;

    let status = harness.status_at(1_000).await;

    assert!(status.ticker_alive, "startup must establish the heartbeat");
    assert_eq!(status.last_tick_at, Some(Timestamp::from_millis(1_000)));
    harness.shutdown().await;
}

#[tokio::test]
async fn start_observer_pump_only_leaves_the_ticker_stopped() {
    let harness = CronHarness::with_real_turns().await;
    harness.set_clock(1_000_000);
    let job = harness.create_at(1_002_000).await.expect("job");
    harness.set_clock(1_003_000);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        harness.runs(job.id).is_empty(),
        "the harness does not start the ticker"
    );
    let _ = Timestamp::from_millis(0);
}
