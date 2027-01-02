#![allow(dead_code, unused_imports)]
//! The cron repository: rule/delivery round-trips, the claim authority, CAS
//! writes, settlement accounting, retention, recovery, and status counters.

use crate::support;

use rsia_core::StorageError;
use rsia_protocol::{
    AgentId, BotId, ChannelId, CronDelivery, CronDeliveryState, CronExecution, CronJobId,
    CronJobStatus, CronPayload, CronPayloadKind, CronRule, CronShellOutputFormat, MessageId,
    SessionId, Timestamp, TurnId, WorkspaceId,
};
use rsia_storage::SqliteIndex;
use rsia_storage::cron::{
    CronAdvance, CronClaim, CronFinish, CronJobFilter, CronJobRow, CronScheduleUpdate,
    CronStatusCounts, CronUpdate,
};

use support::temp_dir;

const HOUR_MS: i64 = 60 * 60 * 1000;

fn ts(millis: i64) -> Timestamp {
    Timestamp::from_millis(millis)
}

fn job_row(rule: CronRule) -> CronJobRow {
    let rule_json = serde_json::to_string(&rule).expect("serialize rule");
    let tz = match &rule {
        CronRule::Cron { time_zone, .. } => Some(time_zone.clone()),
        _ => None,
    };
    CronJobRow {
        id: CronJobId::new(),
        owner: "local".into(),
        agent_id: AgentId::parse("tester").expect("agent id"),
        workspace_id: Some(WorkspaceId::parse("w1").expect("workspace id")),
        title: "reminder".into(),
        prompt: "drink water".into(),
        payload_kind: Some(CronPayloadKind::Agent),
        payload: Some(CronPayload::Agent {
            prompt: "drink water".into(),
        }),
        shell_command: None,
        shell_output_format: CronShellOutputFormat::Wrapped,
        shell_timeout_seconds: 300,
        rule_json,
        rule: Some(rule),
        tz,
        next_run_at: ts(60_000),
        status: CronJobStatus::Active,
        delivery: CronDelivery::Session,
        session_id: SessionId::new(),
        created_at: ts(0),
        updated_at: ts(0),
        revision: 1,
        consecutive_failures: 0,
        run_count: 0,
        last_run_at: None,
        last_error: None,
        claimed_at: None,
    }
}

fn seed_job(rule: CronRule) -> (SqliteIndex, CronJobRow) {
    let index = SqliteIndex::open_in_memory().expect("index");
    let job = job_row(rule);
    index.cron_insert_job(&job).expect("insert job");
    (index, job)
}

fn finish(
    execution: Option<CronExecution>,
    delivery: Option<CronDeliveryState>,
    failure: bool,
    error: Option<&str>,
    now: i64,
) -> CronFinish {
    CronFinish {
        execution,
        delivery,
        turn_id: None,
        message_id: None,
        error: error.map(str::to_owned),
        output_excerpt: None,
        next_run_at: None,
        status: None,
        failure,
        now: ts(now),
    }
}

fn claimed_run(claim: CronClaim) -> rsia_storage::cron::CronRunRow {
    match claim {
        CronClaim::Claimed(run) => run,
        other => panic!("expected a claim, got {other:?}"),
    }
}

fn insert_run(
    index: &SqliteIndex,
    job_id: CronJobId,
    scheduled_at: i64,
    finished_at: Option<i64>,
    execution: Option<&str>,
    delivery: Option<&str>,
) {
    index.with_connection(|conn| {
        conn.execute(
            "INSERT INTO cron_runs \
             (job_id, scheduled_at, claimed_at, finished_at, execution, delivery) \
             VALUES (?1, ?2, ?2, ?3, ?4, ?5)",
            rusqlite::params![
                job_id.to_string(),
                scheduled_at,
                finished_at,
                execution,
                delivery
            ],
        )
        .expect("insert run");
    });
}

#[test]
fn three_rule_kinds_round_trip_with_their_zone() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let rules = [
        CronRule::At {
            at: "2026-11-21T09:00:00+08:00".into(),
        },
        CronRule::Every { every_seconds: 90 },
        CronRule::Cron {
            expression: "0 9 * * 1-5".into(),
            time_zone: "Asia/Shanghai".into(),
        },
    ];
    for rule in rules {
        let job = job_row(rule.clone());
        index.cron_insert_job(&job).expect("insert");
        let read = index.cron_job(job.id).expect("read").expect("row");
        assert_eq!(read, job);
        assert_eq!(read.rule, Some(rule.clone()));
        assert_eq!(
            read.tz,
            match &rule {
                CronRule::Cron { time_zone, .. } => Some(time_zone.clone()),
                _ => None,
            }
        );
    }
    assert_eq!(
        index
            .cron_jobs(&CronJobFilter::default(), None, 10)
            .unwrap()
            .len(),
        3
    );
}

#[test]
fn three_delivery_kinds_round_trip() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let session = SessionId::new();
    let mut base = job_row(CronRule::Every { every_seconds: 60 });
    base.session_id = session;

    let mut isolated = base.clone();
    isolated.id = CronJobId::new();
    isolated.delivery = CronDelivery::Isolated {
        parent_session_id: session,
    };

    let mut channel = base.clone();
    channel.id = CronJobId::new();
    channel.delivery = CronDelivery::Channel {
        channel: ChannelId::new("feishu"),
        bot_id: Some(BotId::new("pa")),
        chat_id: "oc_42".into(),
    };

    let mut unnamed_bot = base.clone();
    unnamed_bot.id = CronJobId::new();
    unnamed_bot.delivery = CronDelivery::Channel {
        channel: ChannelId::new("telegram"),
        bot_id: None,
        chat_id: "-100".into(),
    };

    for job in [&base, &isolated, &channel, &unnamed_bot] {
        index.cron_insert_job(job).expect("insert");
        let read = index.cron_job(job.id).expect("read").expect("row");
        assert_eq!(&read, job);
        assert_eq!(read.session_id, session);
    }
}

#[test]
fn a_corrupt_rule_json_reads_as_none_and_keeps_the_raw_text() {
    let (index, job) = seed_job(CronRule::Cron {
        expression: "0 9 * * *".into(),
        time_zone: "Asia/Shanghai".into(),
    });
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET rule_json = 'not json' WHERE id = ?1",
            rusqlite::params![job.id.to_string()],
        )
        .unwrap();
    });
    let read = index.cron_job(job.id).unwrap().expect("row");
    assert_eq!(read.rule, None);
    assert_eq!(read.rule_json, "not json");
    assert_eq!(read.tz.as_deref(), Some("Asia/Shanghai"));
    let listed = index
        .cron_jobs(&CronJobFilter::default(), None, 10)
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].rule, None);
}

#[test]
fn a_claim_of_a_paused_job_is_not_due() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let mut job = job_row(CronRule::Every { every_seconds: 60 });
    job.status = CronJobStatus::Paused;
    index.cron_insert_job(&job).unwrap();
    assert_eq!(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
        CronClaim::NotDue
    );
    assert!(index.cron_runs(job.id, None, 10).unwrap().is_empty());
}

#[test]
fn a_claim_at_another_occurrence_is_not_due() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    assert_eq!(
        index
            .cron_claim(job.id, ts(120_000), CronAdvance::Complete, ts(1_000))
            .unwrap(),
        CronClaim::NotDue
    );
    assert!(index.cron_runs(job.id, None, 10).unwrap().is_empty());
}

#[test]
fn a_catch_up_claim_accepts_a_later_latest_occurrence() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim_catch_up(
                job.id,
                ts(240_000),
                CronAdvance::Next(ts(300_000)),
                ts(240_000),
            )
            .unwrap(),
    );
    assert_eq!(run.scheduled_at, ts(240_000));
    assert_eq!(run.claimed_at, ts(240_000));
    let stored = index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.next_run_at, ts(300_000));
    assert_eq!(stored.claimed_at, Some(ts(240_000)));
}

#[test]
fn a_catch_up_claim_rejects_an_earlier_occurrence_or_a_duplicate() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    assert_eq!(
        index
            .cron_claim_catch_up(
                job.id,
                ts(30_000),
                CronAdvance::Next(ts(120_000)),
                ts(30_000)
            )
            .unwrap(),
        CronClaim::NotDue
    );
    assert!(index.cron_runs(job.id, None, 10).unwrap().is_empty());

    let first = index
        .cron_claim_catch_up(
            job.id,
            ts(240_000),
            CronAdvance::Next(ts(300_000)),
            ts(240_000),
        )
        .unwrap();
    assert!(matches!(first, CronClaim::Claimed(_)));
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET claimed_at = NULL, next_run_at = ?2 WHERE id = ?1",
            rusqlite::params![job.id.to_string(), job.next_run_at.as_millis()],
        )
        .unwrap();
    });
    assert_eq!(
        index
            .cron_claim_catch_up(
                job.id,
                ts(240_000),
                CronAdvance::Next(ts(300_000)),
                ts(241_000)
            )
            .unwrap(),
        CronClaim::AlreadyClaimed
    );
    assert_eq!(index.cron_runs(job.id, None, 10).unwrap().len(), 1);
}

#[test]
fn a_duplicate_occurrence_is_already_claimed() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let first = index
        .cron_claim(
            job.id,
            job.next_run_at,
            CronAdvance::Next(job.next_run_at.checked_add_millis(60_000).unwrap()),
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert!(matches!(first, CronClaim::Claimed(_)));
    // Simulate a released claim that still points at the fired occurrence: the
    // run row's unique key, not `claimed_at`, is the authority.
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET claimed_at = NULL, next_run_at = ?2 WHERE id = ?1",
            rusqlite::params![job.id.to_string(), job.next_run_at.as_millis()],
        )
        .unwrap();
    });
    assert_eq!(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Complete,
                Timestamp::from_millis(2_000),
            )
            .unwrap(),
        CronClaim::AlreadyClaimed
    );
    assert_eq!(index.cron_runs(job.id, None, 10).unwrap().len(), 1);
}

#[test]
fn a_complete_claim_marks_a_one_shot_job_completed() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let job = job_row(CronRule::At {
        at: "2026-11-21T09:00:00Z".into(),
    });
    index.cron_insert_job(&job).unwrap();
    let run = claimed_run(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
    );
    assert_eq!(run.scheduled_at, job.next_run_at);
    let stored = index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
    // A completed job is no longer claimable.
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET claimed_at = NULL WHERE id = ?1",
            rusqlite::params![job.id.to_string()],
        )
        .unwrap();
    });
    assert_eq!(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(2_000))
            .unwrap(),
        CronClaim::NotDue
    );
}

#[test]
fn a_claim_of_an_unknown_job_is_not_found() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let claim = index
        .cron_claim(
            CronJobId::new(),
            ts(60_000),
            CronAdvance::Complete,
            ts(1_000),
        )
        .unwrap();
    assert_eq!(claim, CronClaim::NotFound);
}

#[test]
fn an_update_with_a_stale_revision_or_a_live_claim_conflicts() {
    let (index, mut job) = seed_job(CronRule::Every { every_seconds: 60 });
    job.title = "changed".into();
    assert!(matches!(
        index.cron_update_job(&job, 0).unwrap(),
        CronUpdate::Conflict
    ));
    let claimed = index
        .cron_claim(
            job.id,
            job.next_run_at,
            CronAdvance::Complete,
            Timestamp::from_millis(1_000),
        )
        .unwrap();
    assert!(matches!(claimed, CronClaim::Claimed(_)));
    assert!(matches!(
        index.cron_update_job(&job, 1).unwrap(),
        CronUpdate::Conflict
    ));
}

#[test]
fn an_update_writes_the_row_and_bumps_the_revision() {
    let (index, mut job) = seed_job(CronRule::Every { every_seconds: 60 });
    job.title = "changed".into();
    job.updated_at = ts(5_000);
    let update = index.cron_update_job(&job, 1).unwrap();
    let CronUpdate::Updated(updated) = update else {
        panic!("expected an update");
    };
    assert_eq!(updated.title, "changed");
    assert_eq!(updated.revision, 2);
    assert_eq!(updated.updated_at, ts(5_000));
    assert_eq!(index.cron_job(job.id).unwrap().unwrap(), updated);
    // The new revision is the CAS token for the next write.
    assert!(matches!(
        index.cron_update_job(&job, 1).unwrap(),
        CronUpdate::Conflict
    ));
}

#[test]
fn a_rule_change_reprojects_the_zone() {
    let (index, job) = seed_job(CronRule::Cron {
        expression: "0 9 * * *".into(),
        time_zone: "Asia/Shanghai".into(),
    });
    assert_eq!(job.tz.as_deref(), Some("Asia/Shanghai"));

    // cron -> every: the rule wins, so a stale `tz` on the caller's copy is
    // cleared rather than persisted.
    let rule = CronRule::Every { every_seconds: 60 };
    let mut updated = job.clone();
    updated.rule = Some(rule.clone());
    updated.rule_json = serde_json::to_string(&rule).unwrap();
    updated.tz = Some("Asia/Shanghai".into());
    let CronUpdate::Updated(stored) = index.cron_update_job(&updated, 1).unwrap() else {
        panic!("expected an update");
    };
    assert_eq!(stored.tz, None);
    assert_eq!(stored.rule, Some(rule));
    assert_eq!(index.cron_job(job.id).unwrap().unwrap().tz, None);

    // every -> cron: the zone comes from the rule even when the caller leaves
    // `tz` unset.
    let rule = CronRule::Cron {
        expression: "*/5 * * * *".into(),
        time_zone: "UTC".into(),
    };
    let mut updated = stored;
    updated.rule = Some(rule.clone());
    updated.rule_json = serde_json::to_string(&rule).unwrap();
    updated.tz = None;
    let CronUpdate::Updated(stored) = index.cron_update_job(&updated, 2).unwrap() else {
        panic!("expected an update");
    };
    assert_eq!(stored.tz.as_deref(), Some("UTC"));
    assert_eq!(stored.rule, Some(rule));
    assert_eq!(
        index.cron_job(job.id).unwrap().unwrap().tz.as_deref(),
        Some("UTC")
    );
}

#[test]
fn an_isolated_delivery_must_be_parented_by_the_creating_session() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let mut job = job_row(CronRule::Every { every_seconds: 60 });
    let parent = SessionId::new();
    job.delivery = CronDelivery::Isolated {
        parent_session_id: parent,
    };
    let error = index.cron_insert_job(&job).unwrap_err();
    let StorageError::Database { detail } = error else {
        panic!("expected a database error");
    };
    assert!(detail.contains(&parent.to_string()), "{detail}");
    assert!(detail.contains(&job.session_id.to_string()), "{detail}");

    let (index, mut job) = seed_job(CronRule::Every { every_seconds: 60 });
    let before = index.cron_job(job.id).unwrap().unwrap();
    let parent = SessionId::new();
    job.delivery = CronDelivery::Isolated {
        parent_session_id: parent,
    };
    let error = index.cron_update_job(&job, 1).unwrap_err();
    let StorageError::Database { detail } = error else {
        panic!("expected a database error");
    };
    assert!(detail.contains(&parent.to_string()), "{detail}");
    assert!(detail.contains(&before.session_id.to_string()), "{detail}");
    assert_eq!(index.cron_job(before.id).unwrap().unwrap(), before);
}

#[test]
fn retention_keeps_the_newest_200_runs_per_job() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    for n in 0..250 {
        index.with_connection(|conn| {
            conn.execute(
                "INSERT INTO cron_runs(job_id, scheduled_at, claimed_at, finished_at, execution) VALUES (?1, ?2, ?2, ?2, 'ok')",
                rusqlite::params![job.id.to_string(), n],
            ).unwrap();
        });
    }
    assert_eq!(index.cron_retain_runs(job.id, 200).unwrap(), 50);
    assert_eq!(index.cron_runs(job.id, None, 500).unwrap().len(), 200);
    let newest = index.cron_runs(job.id, None, 1).unwrap();
    assert_eq!(newest[0].scheduled_at, ts(249));
}

#[test]
fn run_pages_walk_newest_first_by_scheduled_at_then_id() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    for n in 1..=5 {
        insert_run(&index, job.id, n * 100, Some(n * 100), Some("ok"), None);
    }
    let first = index.cron_runs(job.id, None, 2).unwrap();
    assert_eq!(
        first.iter().map(|run| run.scheduled_at).collect::<Vec<_>>(),
        vec![ts(500), ts(400)]
    );
    let second = index.cron_runs(job.id, Some(first[1].id), 2).unwrap();
    assert_eq!(
        second
            .iter()
            .map(|run| run.scheduled_at)
            .collect::<Vec<_>>(),
        vec![ts(300), ts(200)]
    );
    let third = index.cron_runs(job.id, Some(second[1].id), 2).unwrap();
    assert_eq!(third.len(), 1);
    assert_eq!(third[0].scheduled_at, ts(100));
    // A cursor row that no longer exists returns nothing, never the first page.
    assert!(
        index
            .cron_runs(job.id, Some(i64::MAX), 2)
            .unwrap()
            .is_empty()
    );
}

#[test]
fn job_pages_walk_newest_creation_first() {
    let index = SqliteIndex::open_in_memory().expect("index");
    for created_at in [100, 300, 200] {
        let mut job = job_row(CronRule::Every { every_seconds: 60 });
        job.created_at = ts(created_at);
        index.cron_insert_job(&job).unwrap();
    }
    let first = index.cron_jobs(&CronJobFilter::default(), None, 2).unwrap();
    assert_eq!(
        first.iter().map(|job| job.created_at).collect::<Vec<_>>(),
        vec![ts(300), ts(200)]
    );
    let second = index
        .cron_jobs(
            &CronJobFilter::default(),
            Some((first[1].created_at, first[1].id)),
            2,
        )
        .unwrap();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0].created_at, ts(100));
}

#[test]
fn filters_select_by_owner_session_and_status() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let mut mine = job_row(CronRule::Every { every_seconds: 60 });
    mine.status = CronJobStatus::Paused;
    let mut theirs = job_row(CronRule::Every { every_seconds: 60 });
    theirs.owner = "other".into();
    index.cron_insert_job(&mine).unwrap();
    index.cron_insert_job(&theirs).unwrap();

    let paused = CronJobFilter {
        status: Some(CronJobStatus::Paused),
        ..CronJobFilter::default()
    };
    assert_eq!(
        index.cron_jobs(&paused, None, 10).unwrap(),
        vec![mine.clone()]
    );
    let by_owner = CronJobFilter {
        owner: Some("other"),
        ..CronJobFilter::default()
    };
    assert_eq!(index.cron_jobs(&by_owner, None, 10).unwrap(), vec![theirs]);
    let by_session = CronJobFilter {
        session_id: Some(mine.session_id),
        ..CronJobFilter::default()
    };
    assert_eq!(index.cron_jobs(&by_session, None, 10).unwrap(), vec![mine]);
}

#[test]
fn finish_counts_runs_and_drives_the_failure_streak() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let failed = index
        .cron_finish(
            run.id,
            &finish(
                Some(CronExecution::Error),
                Some(CronDeliveryState::Failed),
                true,
                Some("boom"),
                70_000,
            ),
        )
        .unwrap();
    assert_eq!(failed.run_count, 1);
    assert_eq!(failed.last_run_at, Some(ts(60_000)));
    assert_eq!(failed.consecutive_failures, 1);
    assert_eq!(failed.last_error.as_deref(), Some("boom"));
    assert_eq!(failed.claimed_at, None);
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.execution, Some(CronExecution::Error));
    assert_eq!(stored.delivery, Some(CronDeliveryState::Failed));
    assert_eq!(stored.finished_at, Some(ts(70_000)));

    // A skipped occurrence records only the run row: it neither counts a run
    // nor resets the failure streak or clears `last_error`.
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                ts(120_000),
                CronAdvance::Next(ts(180_000)),
                ts(120_000),
            )
            .unwrap(),
    );
    let skipped = index
        .cron_finish(
            run.id,
            &finish(
                Some(CronExecution::Skipped),
                Some(CronDeliveryState::NotRequired),
                false,
                None,
                130_000,
            ),
        )
        .unwrap();
    assert_eq!(skipped.run_count, 1);
    assert_eq!(skipped.consecutive_failures, 1);
    assert_eq!(skipped.last_error.as_deref(), Some("boom"));
    assert_eq!(skipped.last_run_at, Some(ts(60_000)));
    assert_eq!(skipped.claimed_at, None);

    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                ts(180_000),
                CronAdvance::Next(ts(240_000)),
                ts(180_000),
            )
            .unwrap(),
    );
    let ok = index
        .cron_finish(
            run.id,
            &finish(
                Some(CronExecution::Ok),
                Some(CronDeliveryState::Delivered),
                false,
                None,
                190_000,
            ),
        )
        .unwrap();
    assert_eq!(ok.run_count, 2);
    assert_eq!(ok.consecutive_failures, 0);
    assert_eq!(ok.last_error, None);
    assert_eq!(ok.last_run_at, Some(ts(180_000)));
}

#[test]
fn a_not_required_success_clears_the_failure_streak() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let fail = |at: i64| {
        let run = claimed_run(
            index
                .cron_claim(job.id, ts(at), CronAdvance::Next(ts(at + 60_000)), ts(at))
                .unwrap(),
        );
        index
            .cron_finish(
                run.id,
                &finish(
                    Some(CronExecution::Error),
                    Some(CronDeliveryState::Failed),
                    true,
                    Some("boom"),
                    at + 10_000,
                ),
            )
            .unwrap()
    };
    let settle = |at: i64, execution, delivery, failure| {
        let run = claimed_run(
            index
                .cron_claim(job.id, ts(at), CronAdvance::Next(ts(at + 60_000)), ts(at))
                .unwrap(),
        );
        index
            .cron_finish(
                run.id,
                &finish(Some(execution), Some(delivery), failure, None, at + 10_000),
            )
            .unwrap()
    };

    let failed = fail(60_000);
    assert_eq!(failed.consecutive_failures, 1);
    assert_eq!(failed.last_error.as_deref(), Some("boom"));

    let skipped = settle(
        120_000,
        CronExecution::Skipped,
        CronDeliveryState::NotRequired,
        false,
    );
    assert_eq!(skipped.consecutive_failures, 1, "Skipped does not reset");
    assert_eq!(skipped.last_error.as_deref(), Some("boom"));

    let channel = settle(
        180_000,
        CronExecution::NotRequired,
        CronDeliveryState::Delivered,
        false,
    );
    assert_eq!(channel.consecutive_failures, 0);
    assert_eq!(channel.last_error, None);

    let failed_again = fail(240_000);
    assert_eq!(failed_again.consecutive_failures, 1);
    assert_eq!(failed_again.last_error.as_deref(), Some("boom"));

    let ok = settle(
        300_000,
        CronExecution::Ok,
        CronDeliveryState::Delivered,
        false,
    );
    assert_eq!(ok.consecutive_failures, 0, "Ok still resets");
    assert_eq!(ok.last_error, None);
}

#[test]
fn finish_is_idempotent_for_a_settled_run() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let first = index
        .cron_finish(
            run.id,
            &finish(Some(CronExecution::Error), None, true, Some("boom"), 70_000),
        )
        .unwrap();
    let second = index
        .cron_finish(
            run.id,
            &finish(
                Some(CronExecution::Error),
                None,
                true,
                Some("again"),
                80_000,
            ),
        )
        .unwrap();
    assert_eq!(second, first);
    assert_eq!(second.consecutive_failures, 1);
    assert_eq!(second.last_error.as_deref(), Some("boom"));
    assert_eq!(second.run_count, 1);
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.finished_at, Some(ts(70_000)));
}

#[test]
fn force_claim_ignores_status_and_keeps_the_schedule() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let mut job = job_row(CronRule::At {
        at: "2026-11-21T09:00:00Z".into(),
    });
    job.status = CronJobStatus::Completed;
    index.cron_insert_job(&job).unwrap();

    let run = claimed_run(
        index
            .cron_force_claim(job.id, ts(500_000), ts(1_000))
            .unwrap(),
    );
    assert_eq!(run.scheduled_at, ts(500_000));
    let stored = index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.status, CronJobStatus::Completed);
    assert_eq!(stored.next_run_at, job.next_run_at);
    assert_eq!(stored.claimed_at, Some(ts(1_000)));

    // A live claim, and an occurrence that already has a run row, are both
    // refused without touching the schedule.
    assert_eq!(
        index
            .cron_force_claim(job.id, ts(500_000), ts(2_000))
            .unwrap(),
        CronClaim::AlreadyClaimed
    );
    index.with_connection(|conn| {
        conn.execute(
            "UPDATE cron_jobs SET claimed_at = NULL WHERE id = ?1",
            rusqlite::params![job.id.to_string()],
        )
        .unwrap();
    });
    assert_eq!(
        index
            .cron_force_claim(job.id, ts(500_000), ts(3_000))
            .unwrap(),
        CronClaim::AlreadyClaimed
    );
}

#[test]
fn deleting_a_job_cascades_its_runs() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
    );
    assert!(index.cron_delete_job(job.id).unwrap());
    assert!(!index.cron_delete_job(job.id).unwrap());
    assert!(index.cron_job(job.id).unwrap().is_none());
    assert!(index.cron_run(run.id).unwrap().is_none());
    assert!(index.cron_runs(job.id, None, 10).unwrap().is_empty());
}

#[test]
fn expired_claims_are_recovered_as_interrupted() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(1_000),
            )
            .unwrap(),
    );
    assert_eq!(index.cron_expired_claim_count(ts(5_000), 1_000).unwrap(), 1);
    assert_eq!(index.cron_running_count().unwrap(), 1);

    let recovered = index.cron_recover_expired(ts(5_000), 1_000).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].id, run.id);
    assert_eq!(recovered[0].execution, Some(CronExecution::Interrupted));
    assert_eq!(recovered[0].delivery, Some(CronDeliveryState::Unknown));
    assert_eq!(recovered[0].finished_at, Some(ts(5_000)));
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored, recovered[0]);
    assert_eq!(index.cron_job(job.id).unwrap().unwrap().claimed_at, None);
    assert_eq!(index.cron_expired_claim_count(ts(5_000), 1_000).unwrap(), 0);
    assert_eq!(index.cron_running_count().unwrap(), 0);
}

#[test]
fn recovery_preserves_a_delivered_run() {
    let (index, job) = seed_job(CronRule::At {
        at: "2026-11-21T09:00:00Z".into(),
    });
    let run = claimed_run(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
    );
    index
        .cron_set_delivery(run.id, CronDeliveryState::Delivered, None, None)
        .unwrap();

    let recovered = index.cron_recover_expired(ts(5_000), 1_000).unwrap();
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].execution, Some(CronExecution::Interrupted));
    assert_eq!(recovered[0].delivery, Some(CronDeliveryState::Delivered));
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(stored, recovered[0]);
}

#[test]
fn abandoning_a_run_interrupts_it_and_clears_its_claim() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(1_000),
            )
            .unwrap(),
    );
    index
        .cron_set_delivery(run.id, CronDeliveryState::Delivered, None, None)
        .unwrap();

    let abandoned = index
        .cron_abandon_run(run.id, ts(5_000))
        .unwrap()
        .expect("the run's job");
    assert_eq!(abandoned.id, job.id);
    assert_eq!(abandoned.claimed_at, None);
    assert_eq!(abandoned.next_run_at, ts(120_000));

    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.finished_at, Some(ts(5_000)));
    assert_eq!(stored.execution, Some(CronExecution::Interrupted));
    assert_eq!(
        stored.delivery,
        Some(CronDeliveryState::Delivered),
        "a known delivery value is preserved"
    );

    let again = index
        .cron_abandon_run(run.id, ts(9_000))
        .unwrap()
        .expect("the job is still returned");
    assert_eq!(again.id, job.id);
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.finished_at, Some(ts(5_000)), "idempotent by finish");
    assert!(
        index
            .cron_abandon_run(999_999, ts(9_000))
            .unwrap()
            .is_none()
    );
}

#[test]
fn due_jobs_and_counts_exclude_claimed_and_inactive_jobs() {
    let index = SqliteIndex::open_in_memory().expect("index");
    let mut due = job_row(CronRule::Every { every_seconds: 60 });
    due.next_run_at = ts(100);
    let mut later = job_row(CronRule::Every { every_seconds: 60 });
    later.next_run_at = ts(200);
    let mut future = job_row(CronRule::Every { every_seconds: 60 });
    future.next_run_at = ts(1_000);
    let mut paused = job_row(CronRule::Every { every_seconds: 60 });
    paused.next_run_at = ts(100);
    paused.status = CronJobStatus::Paused;
    let mut completed = job_row(CronRule::Every { every_seconds: 60 });
    completed.next_run_at = ts(100);
    completed.status = CronJobStatus::Completed;
    let mut claimed = job_row(CronRule::Every { every_seconds: 60 });
    claimed.next_run_at = ts(100);
    claimed.claimed_at = Some(ts(50));
    for job in [&due, &later, &future, &paused, &completed, &claimed] {
        index.cron_insert_job(job).unwrap();
    }

    let jobs = index.cron_due_jobs(ts(500), 10).unwrap();
    assert_eq!(jobs, vec![due.clone(), later]);
    assert_eq!(index.cron_due_count(ts(500)).unwrap(), 2);
    assert_eq!(index.cron_due_count(ts(150)).unwrap(), 1);
    assert_eq!(index.cron_claimed_count().unwrap(), 1);
    assert_eq!(index.cron_paused_count().unwrap(), 1);
}

#[test]
fn status_counts_only_cover_the_last_24_hours() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let now = 1_793_232_000_000;
    insert_run(
        &index,
        job.id,
        now - 25 * HOUR_MS,
        Some(now - 25 * HOUR_MS),
        Some("ok"),
        Some("delivered"),
    );
    insert_run(
        &index,
        job.id,
        now - 2 * HOUR_MS,
        Some(now - 2 * HOUR_MS),
        Some("ok"),
        Some("delivered"),
    );
    insert_run(
        &index,
        job.id,
        now - 3 * HOUR_MS,
        Some(now - 3 * HOUR_MS),
        Some("error"),
        Some("failed"),
    );
    insert_run(
        &index,
        job.id,
        now - 4 * HOUR_MS,
        Some(now - 4 * HOUR_MS),
        Some("skipped"),
        Some("not_required"),
    );
    insert_run(
        &index,
        job.id,
        now - 5 * HOUR_MS,
        Some(now - 5 * HOUR_MS),
        Some("not_required"),
        Some("delivered"),
    );
    // An unfinished run is in flight, not a result.
    insert_run(&index, job.id, now, None, None, None);

    assert_eq!(
        index.cron_status_counts(ts(now)).unwrap(),
        CronStatusCounts {
            ok: 1,
            error: 1,
            skipped: 1,
            delivered: 2,
            delivery_failed: 1,
        }
    );
}

#[test]
fn rebuild_indexes_leaves_cron_rows_alone() {
    let dir = temp_dir();
    let index = support::index::open_index(dir.path());
    let job = job_row(CronRule::Every { every_seconds: 60 });
    index.cron_insert_job(&job).unwrap();
    let store = support::events::store(dir.path());
    index.rebuild_indexes(&store).unwrap();
    assert_eq!(index.cron_job(job.id).unwrap().as_ref(), Some(&job));
}

#[test]
fn set_delivery_records_the_turn_and_message() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
    );
    let turn = TurnId::new();
    let message = MessageId::new();
    index
        .cron_set_delivery(
            run.id,
            CronDeliveryState::Delivered,
            Some(turn),
            Some(message),
        )
        .unwrap();
    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(stored.turn_id, Some(turn));
    assert_eq!(stored.message_id, Some(message));
    assert_eq!(stored.finished_at, None);
}

#[test]
fn set_delivery_does_not_rewrite_a_settled_run() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
            .unwrap(),
    );
    let turn = TurnId::new();
    let message = MessageId::new();
    let mut settle = finish(
        Some(CronExecution::Ok),
        Some(CronDeliveryState::Delivered),
        false,
        None,
        2_000,
    );
    settle.turn_id = Some(turn);
    settle.message_id = Some(message);
    index.cron_finish(run.id, &settle).unwrap();

    index
        .cron_set_delivery(run.id, CronDeliveryState::Failed, Some(TurnId::new()), None)
        .unwrap();

    let stored = index.cron_run(run.id).unwrap().unwrap();
    assert_eq!(stored.delivery, Some(CronDeliveryState::Delivered));
    assert_eq!(stored.turn_id, Some(turn));
    assert_eq!(stored.message_id, Some(message));
}

#[test]
fn finish_applies_the_next_occurrence_and_status() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    let run = claimed_run(
        index
            .cron_claim(
                job.id,
                job.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let mut settle = finish(Some(CronExecution::Ok), None, false, None, 70_000);
    settle.next_run_at = Some(ts(180_000));
    settle.status = Some(CronJobStatus::Paused);
    let finished = index.cron_finish(run.id, &settle).unwrap();
    assert_eq!(finished.next_run_at, ts(180_000));
    assert_eq!(finished.status, CronJobStatus::Paused);
}

#[test]
fn a_managed_update_keeps_a_settlement_that_landed_after_the_read() {
    let (index, _) = seed_job(CronRule::Every { every_seconds: 60 });
    let stale = index
        .cron_jobs(&CronJobFilter::default(), None, 10)
        .unwrap()
        .remove(0);

    // The claim advances `next_run_at` without touching the revision; the
    // settlement then bumps `run_count` and `last_run_at`, still at revision 1.
    let run = claimed_run(
        index
            .cron_claim(
                stale.id,
                stale.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let mut settle = finish(Some(CronExecution::Error), None, true, Some("boom"), 60_500);
    settle.next_run_at = Some(ts(120_000));
    let settled = index.cron_finish(run.id, &settle).unwrap();
    assert_eq!(settled.revision, 1);
    assert_eq!(settled.next_run_at, ts(120_000));
    assert_eq!(settled.run_count, 1);
    assert_eq!(settled.last_run_at, Some(ts(60_000)));
    assert_eq!(settled.consecutive_failures, 1);
    assert_eq!(settled.last_error.as_deref(), Some("boom"));

    let mut edit = stale.clone();
    edit.title = "renamed".into();
    edit.updated_at = ts(61_000);
    let CronUpdate::Updated(updated) = index
        .cron_update_managed(&edit, stale.revision, CronScheduleUpdate::Keep, false)
        .unwrap()
    else {
        panic!("expected an update");
    };
    assert_eq!(updated.title, "renamed");
    assert_eq!(updated.updated_at, ts(61_000));
    assert_eq!(updated.next_run_at, ts(120_000));
    assert_eq!(updated.run_count, 1);
    assert_eq!(updated.last_run_at, Some(ts(60_000)));
    assert_eq!(updated.consecutive_failures, 1);
    assert_eq!(updated.last_error.as_deref(), Some("boom"));
    assert_eq!(updated.revision, 2);
}

#[test]
fn a_managed_resume_clears_failures_but_keeps_run_accounting() {
    let (index, _) = seed_job(CronRule::Every { every_seconds: 60 });
    let stale = index
        .cron_jobs(&CronJobFilter::default(), None, 10)
        .unwrap()
        .remove(0);

    let run = claimed_run(
        index
            .cron_claim(
                stale.id,
                stale.next_run_at,
                CronAdvance::Next(ts(120_000)),
                ts(60_000),
            )
            .unwrap(),
    );
    let settled = index
        .cron_finish(
            run.id,
            &finish(Some(CronExecution::Error), None, true, Some("boom"), 60_500),
        )
        .unwrap();
    assert_eq!(settled.consecutive_failures, 1);
    assert_eq!(settled.last_error.as_deref(), Some("boom"));
    assert_eq!(settled.run_count, 1);
    assert_eq!(settled.revision, 1);

    let mut resume = stale.clone();
    resume.updated_at = ts(61_000);
    let CronUpdate::Updated(updated) = index
        .cron_update_managed(
            &resume,
            stale.revision,
            CronScheduleUpdate::Set(ts(180_000)),
            true,
        )
        .unwrap()
    else {
        panic!("expected an update");
    };
    assert_eq!(updated.next_run_at, ts(180_000));
    assert_eq!(updated.consecutive_failures, 0);
    assert_eq!(updated.last_error, None);
    assert_eq!(updated.run_count, 1);
    assert_eq!(updated.last_run_at, Some(ts(60_000)));
    assert_eq!(updated.revision, 2);
}

#[test]
fn a_managed_update_conflicts_on_a_stale_revision_or_a_live_claim() {
    let (index, mut job) = seed_job(CronRule::Every { every_seconds: 60 });
    job.title = "changed".into();
    assert!(matches!(
        index
            .cron_update_managed(&job, 0, CronScheduleUpdate::Keep, false,)
            .unwrap(),
        CronUpdate::Conflict
    ));

    let claimed = index
        .cron_claim(job.id, job.next_run_at, CronAdvance::Complete, ts(1_000))
        .unwrap();
    assert!(matches!(claimed, CronClaim::Claimed(_)));
    assert!(matches!(
        index
            .cron_update_managed(&job, 1, CronScheduleUpdate::Keep, false,)
            .unwrap(),
        CronUpdate::Conflict
    ));

    // A row that no longer exists is a conflict too, not a database error.
    index
        .with_connection(|conn| {
            conn.execute("DELETE FROM cron_jobs WHERE id = ?1", [job.id.to_string()])
        })
        .unwrap();
    assert!(matches!(
        index
            .cron_update_managed(&job, 1, CronScheduleUpdate::Keep, false,)
            .unwrap(),
        CronUpdate::Conflict
    ));
}

#[test]
fn a_shell_row_round_trips_with_its_resolved_payload() {
    let (index, _) = seed_job(CronRule::Every { every_seconds: 60 });
    let mut job = job_row(CronRule::Every { every_seconds: 60 });
    job.prompt = String::new();
    job.payload_kind = Some(CronPayloadKind::Shell);
    job.payload = Some(CronPayload::Shell {
        command: "echo ok".into(),
        output_format: Some(CronShellOutputFormat::Raw),
        timeout_seconds: Some(30),
    });
    job.shell_command = Some("echo ok".into());
    job.shell_output_format = CronShellOutputFormat::Raw;
    job.shell_timeout_seconds = 30;
    index.cron_insert_job(&job).unwrap();
    let stored = index.cron_job(job.id).unwrap().unwrap();
    assert_eq!(stored.prompt, "");
    assert_eq!(stored.shell_command.as_deref(), Some("echo ok"));
    assert_eq!(
        stored.payload,
        Some(CronPayload::Shell {
            command: "echo ok".into(),
            output_format: Some(CronShellOutputFormat::Raw),
            timeout_seconds: Some(30),
        })
    );
}

#[test]
fn an_inconsistent_payload_row_reads_back_as_none() {
    let (index, job) = seed_job(CronRule::Every { every_seconds: 60 });
    for sql in [
        "UPDATE cron_jobs SET payload_kind='agent', shell_command='echo x' WHERE id=?1",
        "UPDATE cron_jobs SET payload_kind='shell', shell_command='echo x', \
         shell_timeout_seconds=29 WHERE id=?1",
        "UPDATE cron_jobs SET payload_kind='shell', shell_command='echo x', prompt='p' WHERE id=?1",
        "UPDATE cron_jobs SET payload_kind='nonsense' WHERE id=?1",
    ] {
        index.with_connection(|conn| {
            conn.execute(sql, rusqlite::params![job.id.to_string()])
                .unwrap();
        });
        let stored = index.cron_job(job.id).unwrap().unwrap();
        assert_eq!(stored.payload, None, "{sql}");
    }
}

#[test]
fn the_filter_selects_one_payload_kind() {
    let (index, agent) = seed_job(CronRule::Every { every_seconds: 60 });
    let mut shell = job_row(CronRule::Every { every_seconds: 60 });
    shell.prompt = String::new();
    shell.payload_kind = Some(CronPayloadKind::Shell);
    shell.payload = Some(CronPayload::Shell {
        command: "echo ok".into(),
        output_format: Some(CronShellOutputFormat::Wrapped),
        timeout_seconds: Some(300),
    });
    shell.shell_command = Some("echo ok".into());
    index.cron_insert_job(&shell).unwrap();
    let filter = CronJobFilter {
        owner: None,
        session_id: None,
        status: None,
        payload_kind: Some(CronPayloadKind::Shell),
    };
    let rows = index.cron_jobs(&filter, None, 10).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].id, shell.id);
    assert_ne!(rows[0].id, agent.id);
}
