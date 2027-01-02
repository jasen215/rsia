#![allow(dead_code, unused_imports)]
//! `cron.create/get/list/update/delete/runs/status` (spec 130 §3.2-§3.4).
//!
//! The harness builds the real data root and `CronService`; assertions read the
//! same rows a client would.

use crate::support;

use rsia_core::config::CronConfig;
use rsia_core::turn::Clock;
use rsia_daemon::{CronCreate, CronPrincipal, CronUpdate};
use rsia_protocol::{
    CronJobId, CronJobStatus, CronPayload, CronRule, ErrorCode, Page, SessionId, Timestamp,
};
use rsia_storage::cron::{CronAdvance, CronClaim};
use rsia_storage::registry::Registry;

use support::cron::CronHarness;

/// 2026-10-29T00:00:00Z.
const NOW: i64 = 1_793_232_000_000;

fn millis(text: &str) -> i64 {
    text.parse().expect("milliseconds")
}

fn rule_json(rule: &CronRule) -> String {
    serde_json::to_string(rule).expect("rule json")
}

async fn create_rule(harness: &CronHarness, rule: CronRule) -> rsia_protocol::CronView {
    harness.create(rule).await.expect("create")
}

#[tokio::test]
async fn create_computes_next_run_at_for_all_three_kinds() {
    let h = CronHarness::new_at(NOW);
    let at = h
        .create(CronRule::At {
            at: "2026-10-29T00:01:00Z".into(),
        })
        .await
        .unwrap();
    assert_eq!(at.next_run_at.as_millis(), 1_793_232_060_000);
    let every = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    assert_eq!(every.next_run_at.as_millis(), 1_793_232_060_000);
    let cron = h
        .create(CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "Asia/Shanghai".into(),
        })
        .await
        .unwrap();
    assert_eq!(cron.next_run_at.as_millis(), 1_793_235_600_000);
    assert_eq!(cron.tz_display(), Some("Asia/Shanghai"));
}

trait TzDisplay {
    fn tz_display(&self) -> Option<&str>;
}

impl TzDisplay for rsia_protocol::CronView {
    fn tz_display(&self) -> Option<&str> {
        match &self.rule {
            CronRule::Cron { time_zone, .. } => Some(time_zone),
            _ => None,
        }
    }
}

#[tokio::test]
async fn title_and_prompt_bounds_are_byte_exact() {
    let h = CronHarness::new();
    for (title, prompt, ok) in [
        ("", "x", false),
        ("x", "", false),
        ("x", &"a".repeat(8192), true),
        (&"t".repeat(121), "x", false),
        ("x", &"a".repeat(8193), false),
    ] {
        assert_eq!(
            h.try_create(title, prompt).await.is_ok(),
            ok,
            "{title:?} / {} bytes",
            prompt.len()
        );
    }
}

#[tokio::test]
async fn an_equivalent_rule_is_not_a_write() {
    let h = CronHarness::new();
    let view = h
        .create(CronRule::Cron {
            expression: "0 9 * * 1".into(),
            time_zone: "UTC".into(),
        })
        .await
        .unwrap();
    let same = h
        .update(
            view.id,
            view.revision,
            Some(CronRule::Cron {
                expression: " 0 9 * * 1 ".into(),
                time_zone: "UTC".into(),
            }),
            None,
        )
        .await
        .unwrap();
    assert!(!same.updated);
    assert_eq!(same.cron.revision, view.revision);
    assert_eq!(same.cron.next_run_at, view.next_run_at);
    let different = h
        .update(
            view.id,
            view.revision,
            Some(CronRule::Cron {
                expression: "0 9 * * 1-1".into(),
                time_zone: "UTC".into(),
            }),
            None,
        )
        .await
        .unwrap();
    assert!(different.updated);
    assert_eq!(different.cron.revision, view.revision + 1);
}

#[tokio::test]
async fn pause_and_resume_are_management_writes() {
    let h = CronHarness::new();
    let view = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    let paused = h
        .set_status(view.id, view.revision, CronJobStatus::Paused)
        .await
        .unwrap();
    assert_eq!(paused.cron.status, CronJobStatus::Paused);
    assert_eq!(paused.cron.next_run_at, view.next_run_at);
    let resumed = h
        .set_status(view.id, paused.cron.revision, CronJobStatus::Active)
        .await
        .unwrap();
    assert_eq!(resumed.cron.status, CronJobStatus::Active);
    assert_eq!(resumed.cron.consecutive_failures, 0);
    assert!(resumed.cron.next_run_at > h.clock.now());
}

#[tokio::test]
async fn a_paused_create_still_stores_its_first_occurrence() {
    let h = CronHarness::new();
    let view = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "later".into(),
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
    assert_eq!(view.status, CronJobStatus::Paused);
    assert_eq!(view.next_run_at.as_millis(), 60_000);
}

#[tokio::test]
async fn ownership_is_creator_scoped_and_operator_is_global() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let other = SessionId::new();

    let error = h
        .cron
        .get(&CronPrincipal::Session(other), view.id)
        .await
        .expect_err("another session may not read the job");
    assert_eq!(error.code, ErrorCode::Forbidden);

    let error = h
        .cron
        .create(
            &CronPrincipal::Session(other),
            CronCreate {
                title: "x".into(),
                payload: CronPayload::Agent { prompt: "y".into() },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: Some(h.session()),
                paused: false,
            },
        )
        .await
        .expect_err("a session may not create for another");
    assert_eq!(error.code, ErrorCode::Forbidden);

    let error = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "x".into(),
                payload: CronPayload::Agent { prompt: "y".into() },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: None,
                paused: false,
            },
        )
        .await
        .expect_err("an operator must name the session");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["field"], "session_id");

    let own = h
        .cron
        .create(
            &CronPrincipal::Session(h.session()),
            CronCreate {
                title: "own".into(),
                payload: CronPayload::Agent { prompt: "y".into() },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: None,
                paused: false,
            },
        )
        .await
        .unwrap();
    assert_eq!(own.session_id, h.session());
    assert_eq!(
        h.registry.get_session(h.session()).unwrap().status,
        rsia_core::domain::SessionStatus::Active
    );

    let error = h
        .cron
        .list(
            &CronPrincipal::Session(other),
            None,
            None,
            Some(h.session()),
            None,
            10,
        )
        .await
        .expect_err("a session may not list another session");
    assert_eq!(error.code, ErrorCode::Forbidden);
}

#[tokio::test]
async fn a_management_write_emits_cron_changed() {
    let h = CronHarness::new();
    let (queue, mut inbox) = rsia_daemon::NotificationQueue::channel();
    h.connections.register(1, queue);
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let notification = inbox.try_recv().expect("one cron.changed");
    assert_eq!(notification.method, "cron.changed");
    assert_eq!(
        notification.params["payload"]["job_id"],
        view.id.to_string()
    );
    assert_eq!(notification.params["payload"]["revision"], 1);
    assert_eq!(notification.params["payload"]["display"], false);
}

#[tokio::test]
async fn a_stale_revision_or_a_live_claim_is_a_version_conflict() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let paused = h
        .set_status(view.id, view.revision, CronJobStatus::Paused)
        .await
        .unwrap();
    let error = h
        .set_status(view.id, view.revision, CronJobStatus::Active)
        .await
        .expect_err("the old revision is stale");
    assert_eq!(error.code, ErrorCode::VersionConflict);

    let resumed = h
        .set_status(view.id, paused.cron.revision, CronJobStatus::Active)
        .await
        .unwrap();
    let claim = h
        .index
        .cron_claim(
            view.id,
            resumed.cron.next_run_at,
            CronAdvance::Next(Timestamp::from_millis(
                resumed.cron.next_run_at.as_millis() + 60_000,
            )),
            Timestamp::from_millis(0),
        )
        .unwrap();
    assert!(matches!(claim, CronClaim::Claimed(_)));
    let error = h
        .set_status(view.id, resumed.cron.revision, CronJobStatus::Paused)
        .await
        .expect_err("a live claim blocks the write");
    assert_eq!(error.code, ErrorCode::VersionConflict);
}

#[tokio::test]
async fn a_no_op_update_is_unchanged() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let same = h.update(view.id, view.revision, None, None).await.unwrap();
    assert!(!same.updated);
    assert_eq!(same.cron.revision, view.revision);
    assert_eq!(same.cron.next_run_at, view.next_run_at);
}

#[tokio::test]
async fn list_pages_by_created_at_and_id() {
    let h = CronHarness::new();
    for title in ["a", "b", "c"] {
        h.try_create(title, "ping").await.unwrap();
    }
    let first = h
        .cron
        .list(&CronPrincipal::Operator, None, None, None, None, 2)
        .await
        .unwrap();
    assert_eq!(first.items.len(), 2);
    assert!(first.has_more);
    let cursor = first.next_cursor.clone().expect("a next cursor");
    let second = h
        .cron
        .list(
            &CronPrincipal::Operator,
            None,
            None,
            None,
            Some(cursor.as_str().to_owned()),
            2,
        )
        .await
        .unwrap();
    assert_eq!(second.items.len(), 1);
    assert!(!second.has_more);
    let all: Vec<_> = first
        .items
        .iter()
        .chain(second.items.iter())
        .map(|summary| summary.title.clone())
        .collect();
    assert_eq!(all, vec!["c".to_string(), "b".to_string(), "a".to_string()]);
}

#[tokio::test]
async fn a_bad_row_is_skipped_by_list_errors_in_get_and_is_quarantined() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET rule_json = '{not json', tz = NULL WHERE id = ?1",
                [view.id.to_string()],
            )
        })
        .expect("corrupt the rule");

    let error = h
        .cron
        .get(&CronPrincipal::Operator, view.id)
        .await
        .expect_err("a bad row cannot produce a view");
    assert_eq!(error.code, ErrorCode::CronInvalidRule);
    assert_eq!(error.details.unwrap()["field"], "rule");

    let listed = h
        .cron
        .list(&CronPrincipal::Operator, None, None, None, None, 10)
        .await
        .unwrap();
    assert!(listed.items.is_empty());

    let status = h.status_at(60_000).await;
    assert_eq!(status.bad_rows.len(), 1);
    assert_eq!(status.bad_rows[0].job_id, view.id);
    let path = h
        .paths
        .root
        .join("quarantine")
        .join(format!("cron-{}.json", view.id));
    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&path).expect("quarantine report"))
            .expect("json report");
    assert_eq!(report["job_id"], view.id.to_string());
    assert_eq!(report["rule_json"], "{not json");
    assert!(report["next_run_at"].is_number());
    assert!(report.get("prompt").is_none());

    // Repairing the row makes it schedulable and listable again.
    h.index
        .with_connection(|conn| {
            conn.execute(
                // A real write bumps `updated_at`; the repair must do the same
                // so the bad-row scan's signature notices it.
                "UPDATE cron_jobs SET rule_json = ?2, updated_at = updated_at + 1 WHERE id = ?1",
                rusqlite::params![
                    view.id.to_string(),
                    rule_json(&CronRule::Every { every_seconds: 60 })
                ],
            )
        })
        .expect("repair the rule");
    let listed = h
        .cron
        .list(&CronPrincipal::Operator, None, None, None, None, 10)
        .await
        .unwrap();
    assert_eq!(listed.items.len(), 1);
    assert!(h.status_at(60_000).await.bad_rows.is_empty());
}

#[tokio::test]
async fn status_reports_the_heartbeat_claims_and_both_axes() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    h.set_heartbeat(0);
    let alive = h.status_at(30_000).await;
    assert!(alive.ticker_alive);
    assert_eq!(alive.last_tick_at, Some(Timestamp::from_millis(0)));
    assert!(!h.status_at(60_001).await.ticker_alive);

    assert_eq!(h.status_at(0).await.due, 0);
    let due = h.status_at(60_000).await;
    assert_eq!(due.due, 1);
    assert_eq!(due.claimed, 0);

    let _run = match h
        .index
        .cron_claim(
            view.id,
            Timestamp::from_millis(60_000),
            CronAdvance::Next(Timestamp::from_millis(120_000)),
            Timestamp::from_millis(60_000),
        )
        .unwrap()
    {
        CronClaim::Claimed(run) => run,
        other => panic!("expected a claim, got {other:?}"),
    };
    let claimed = h.status_at(60_000).await;
    assert_eq!(claimed.claimed, 1);
    assert_eq!(claimed.due, 0);
    assert_eq!(claimed.running, 0);
    assert_eq!(claimed.expired_claims, 0);
    assert_eq!(h.status_at(60_000 + 3_660_001).await.expired_claims, 1);

    // Two independent axes: one ok/failed, one error/delivered.
    let now = 60_000;
    h.index.with_connection(|conn| {
        for (index, (execution, delivery)) in [("ok", "failed"), ("error", "delivered")]
            .into_iter()
            .enumerate()
        {
            conn.execute(
                "INSERT INTO cron_runs \
                     (job_id, scheduled_at, claimed_at, finished_at, execution, delivery) \
                     VALUES (?1, ?2, ?2, ?3, ?4, ?5)",
                rusqlite::params![
                    view.id.to_string(),
                    now + 1_000 + i64::try_from(index).unwrap(),
                    now,
                    execution,
                    delivery
                ],
            )
            .expect("insert run");
        }
    });
    let axes = h.status_at(now).await;
    assert_eq!(axes.ok_24h, 1);
    assert_eq!(axes.error_24h, 1);
    assert_eq!(axes.skipped_24h, 0);
    assert_eq!(axes.delivered_24h, 1);
    assert_eq!(axes.delivery_failed_24h, 1);

    h.apply_config(|cron| cron.enabled = false);
    assert!(!h.status_at(now).await.enabled);
}

#[tokio::test]
async fn run_pages_reject_an_unknown_cursor() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    h.index
        .with_connection(|conn| {
            conn.execute(
                "INSERT INTO cron_runs (job_id, scheduled_at, claimed_at) VALUES (?1, 0, 0)",
                [view.id.to_string()],
            )
        })
        .expect("insert run");
    let page: Page<rsia_protocol::CronRunView> = h
        .cron
        .runs(&CronPrincipal::Operator, view.id, None, 10)
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    let cursor = page.items[0].id.to_string();
    let empty = h
        .cron
        .runs(&CronPrincipal::Operator, view.id, Some(cursor), 10)
        .await
        .unwrap();
    assert!(empty.items.is_empty());
    let error = h
        .cron
        .runs(&CronPrincipal::Operator, view.id, Some("999".into()), 10)
        .await
        .expect_err("an unknown run id needs a resync");
    assert_eq!(error.code, ErrorCode::ResyncRequired);
}

#[tokio::test]
async fn delete_is_owner_scoped_and_not_found_after_the_first_delete() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let error = h
        .cron
        .delete(&CronPrincipal::Session(SessionId::new()), view.id)
        .await
        .expect_err("another session may not delete");
    assert_eq!(error.code, ErrorCode::Forbidden);
    let ack = h
        .cron
        .delete(&CronPrincipal::Operator, view.id)
        .await
        .unwrap();
    assert!(ack.accepted);
    assert!(!ack.idempotent_replay);
    let error = h
        .cron
        .delete(&CronPrincipal::Operator, view.id)
        .await
        .expect_err("a second delete is not found");
    assert_eq!(error.code, ErrorCode::NotFound_);
}

#[tokio::test]
async fn invalid_rules_and_updates_name_their_field() {
    let h = CronHarness::new();
    let error = h
        .create(CronRule::Every { every_seconds: 59 })
        .await
        .expect_err("the floor is 60 seconds");
    assert_eq!(error.code, ErrorCode::CronInvalidRule);
    assert_eq!(error.details.unwrap()["field"], "every_seconds");

    let view = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    let error = h
        .cron
        .update(
            &CronPrincipal::Operator,
            CronUpdate {
                id: view.id,
                expected_revision: view.revision,
                title: None,
                payload: None,
                rule: None,
                delivery: None,
                status: Some(CronJobStatus::Completed),
            },
        )
        .await
        .expect_err("completed is not a settable status");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["field"], "status");
}

// Keep the conversion helpers referenced so an unused warning cannot hide a
// broken numeric expectation.
#[test]
fn harness_constants_are_millis() {
    assert_eq!(millis("60000"), 60_000);
    let _: CronJobId = CronJobId::new();
    let _: CronConfig = CronConfig::default();
}

#[tokio::test]
async fn an_isolated_delivery_must_name_the_creating_session() {
    let h = CronHarness::new();
    let error = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "x".into(),
                payload: CronPayload::Agent { prompt: "y".into() },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: Some(rsia_protocol::CronDelivery::Isolated {
                    parent_session_id: SessionId::new(),
                }),
                session_id: Some(h.session()),
                paused: false,
            },
        )
        .await
        .expect_err("the parent must be the creating session");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(
        error.details.unwrap()["field"],
        "delivery.parent_session_id"
    );
}

#[tokio::test]
async fn create_rejects_an_unknown_or_inactive_session() {
    let h = CronHarness::new();
    let error = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "x".into(),
                payload: CronPayload::Agent { prompt: "y".into() },
                rule: CronRule::Every { every_seconds: 60 },
                delivery: None,
                session_id: Some(SessionId::new()),
                paused: false,
            },
        )
        .await
        .expect_err("the session does not exist");
    assert_eq!(error.code, ErrorCode::NotFound_);

    h.registry
        .archive_session(h.session())
        .expect("archive the session");
    let error = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .expect_err("an archived session cannot create");
    assert_eq!(error.code, ErrorCode::InvalidParams);
    assert_eq!(error.details.unwrap()["field"], "session_id");
}

#[tokio::test]
async fn a_title_only_update_keeps_the_schedule_and_bumps_the_revision() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    h.clock.set(1_000);
    let edited = h
        .cron
        .update(
            &CronPrincipal::Operator,
            CronUpdate {
                id: view.id,
                expected_revision: view.revision,
                title: Some("renamed".into()),
                payload: None,
                rule: None,
                delivery: None,
                status: None,
            },
        )
        .await
        .unwrap();
    assert!(edited.updated);
    assert_eq!(edited.cron.title, "renamed");
    assert_eq!(edited.cron.next_run_at, view.next_run_at);
    assert_eq!(edited.cron.revision, view.revision + 1);
    assert_eq!(edited.cron.updated_at, Timestamp::from_millis(1_000));
}

#[tokio::test]
async fn an_unchanged_update_emits_no_cron_changed() {
    let h = CronHarness::new();
    let (queue, mut inbox) = rsia_daemon::NotificationQueue::channel();
    h.connections.register(1, queue);
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    assert!(inbox.try_recv().is_ok(), "create emits one");

    let same = h.update(view.id, view.revision, None, None).await.unwrap();
    assert!(!same.updated);
    assert!(
        inbox.try_recv().is_err(),
        "a no-op update must not broadcast"
    );

    let edited = h
        .cron
        .update(
            &CronPrincipal::Operator,
            CronUpdate {
                id: view.id,
                expected_revision: view.revision,
                title: Some("renamed".into()),
                payload: None,
                rule: None,
                delivery: None,
                status: None,
            },
        )
        .await
        .unwrap();
    assert!(edited.updated);
    let notification = inbox.try_recv().expect("a real update emits one");
    assert_eq!(notification.method, "cron.changed");
}

#[tokio::test]
async fn resuming_a_past_at_or_a_corrupt_rule_names_the_field() {
    let h = CronHarness::new_at(NOW);
    let past = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "past".into(),
                payload: CronPayload::Agent {
                    prompt: "ping".into(),
                },
                rule: CronRule::At {
                    at: "2026-10-29T00:01:00Z".into(),
                },
                delivery: None,
                session_id: Some(h.session()),
                paused: true,
            },
        )
        .await
        .unwrap();
    h.clock.set(NOW + 120_000);
    let error = h
        .set_status(past.id, past.revision, CronJobStatus::Active)
        .await
        .expect_err("a past at cannot resume");
    assert_eq!(error.code, ErrorCode::CronInvalidRule);
    assert_eq!(error.details.unwrap()["field"], "at");

    let broken = h
        .cron
        .create(
            &CronPrincipal::Operator,
            CronCreate {
                title: "broken".into(),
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
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET rule_json = '{not json' WHERE id = ?1",
                [broken.id.to_string()],
            )
        })
        .expect("corrupt the rule");
    let error = h
        .set_status(broken.id, broken.revision, CronJobStatus::Active)
        .await
        .expect_err("a corrupt rule cannot resume");
    assert_eq!(error.code, ErrorCode::CronInvalidRule);
    assert_eq!(error.details.unwrap()["field"], "rule");
}

#[tokio::test]
async fn malformed_cursors_are_invalid() {
    let h = CronHarness::new();
    let view = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    let error = h
        .cron
        .list(
            &CronPrincipal::Operator,
            None,
            None,
            None,
            Some("not-a-cursor".into()),
            10,
        )
        .await
        .expect_err("the list cursor is malformed");
    assert_eq!(error.code, ErrorCode::CursorInvalid);

    let error = h
        .cron
        .runs(&CronPrincipal::Operator, view.id, Some("abc".into()), 10)
        .await
        .expect_err("the run cursor is not numeric");
    assert_eq!(error.code, ErrorCode::CursorInvalid);
}

#[tokio::test]
async fn exact_and_over_limit_pages_set_has_more_correctly() {
    let h = CronHarness::new();
    for title in ["a", "b"] {
        h.try_create(title, "ping").await.unwrap();
    }
    let exact = h
        .cron
        .list(&CronPrincipal::Operator, None, None, None, None, 2)
        .await
        .unwrap();
    assert_eq!(exact.items.len(), 2);
    assert!(!exact.has_more);
    assert!(exact.next_cursor.is_none());

    h.try_create("c", "ping").await.unwrap();
    let over = h
        .cron
        .list(&CronPrincipal::Operator, None, None, None, None, 2)
        .await
        .unwrap();
    assert_eq!(over.items.len(), 2);
    assert!(over.has_more);
    assert!(over.next_cursor.is_some());

    let first = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    let second = h
        .create(CronRule::Every { every_seconds: 60 })
        .await
        .unwrap();
    h.index.with_connection(|conn| {
        for (job, count) in [(first.id, 2), (second.id, 3)] {
            for n in 0..count {
                conn.execute(
                    "INSERT INTO cron_runs (job_id, scheduled_at, claimed_at) VALUES (?1, ?2, ?2)",
                    rusqlite::params![job.to_string(), n],
                )
                .expect("insert run");
            }
        }
    });
    let exact_runs = h
        .cron
        .runs(&CronPrincipal::Operator, first.id, None, 2)
        .await
        .unwrap();
    assert_eq!(exact_runs.items.len(), 2);
    assert!(!exact_runs.has_more);
    assert!(exact_runs.next_cursor.is_none());
    let over_runs = h
        .cron
        .runs(&CronPrincipal::Operator, second.id, None, 2)
        .await
        .unwrap();
    assert_eq!(over_runs.items.len(), 2);
    assert!(over_runs.has_more);
    assert!(over_runs.next_cursor.is_some());
}

#[tokio::test]
async fn a_second_status_call_reuses_the_bad_row_scan() {
    let h = CronHarness::new();
    let bad = create_rule(&h, CronRule::Every { every_seconds: 60 }).await;
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET rule_json = '{not json', tz = NULL WHERE id = ?1",
                [bad.id.to_string()],
            )
        })
        .expect("corrupt the rule");

    let first = h.status_at(60_000).await;
    assert_eq!(first.bad_rows.len(), 1);
    let scans = h.cron.bad_row_scans();
    assert_eq!(scans, 1, "the first status scans");

    let second = h.status_at(60_001).await;
    assert_eq!(second.bad_rows, first.bad_rows);
    assert_eq!(
        h.cron.bad_row_scans(),
        scans,
        "an unchanged job table must not be rescanned"
    );

    // Any job write changes the signature, so the next status rescans even
    // when the newly written job is not the bad one.
    let healthy = create_rule(&h, CronRule::Every { every_seconds: 120 }).await;
    h.cron
        .update(
            &CronPrincipal::Operator,
            CronUpdate {
                id: healthy.id,
                expected_revision: healthy.revision,
                title: Some("renamed".into()),
                payload: None,
                rule: None,
                delivery: None,
                status: None,
            },
        )
        .await
        .expect("rename the healthy job");
    let third = h.status_at(60_002).await;
    assert_eq!(third.bad_rows.len(), 1);
    assert_eq!(third.bad_rows[0].job_id, bad.id);
    assert_eq!(
        h.cron.bad_row_scans(),
        scans + 1,
        "a job write must force a rescan"
    );
}

#[tokio::test]
async fn a_corrupt_paused_row_is_still_reported_by_status() {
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
    h.index
        .with_connection(|conn| {
            conn.execute(
                "UPDATE cron_jobs SET rule_json = '{not json' WHERE id = ?1",
                [paused.id.to_string()],
            )
        })
        .expect("corrupt the rule");
    let status = h.status_at(60_000).await;
    assert_eq!(status.bad_rows.len(), 1);
    assert_eq!(status.bad_rows[0].job_id, paused.id);
    assert!(
        h.paths
            .root
            .join("quarantine")
            .join(format!("cron-{}.json", paused.id))
            .exists()
    );
}
