#![allow(dead_code, unused_imports)]
//! The eight `cron.*` protocol methods (spec 130 §3.3).
//!
//! Every case drives the production router, so a method that is missing from
//! `Router::from_catalog` fails here with `NotImplemented` rather than passing
//! against a direct service call.

use crate::support;

use std::sync::Arc;
use std::time::Duration;

use rsia_daemon::{
    ConnectionContext, CronListHandler, CronRunsHandler, Handler, NotificationQueue, RequestMeta,
};
use rsia_protocol::{
    Ack, CronJobId, CronJobStatus, CronPayload, CronRule, CronRunView, CronStatusView, CronSummary,
    CronUpdateResult, CronView, ErrorCode, Page,
};
use serde_json::{Value, json};
use support::cron::CronHarness;

fn every_minute() -> Value {
    json!({ "kind": "every", "every_seconds": 60 })
}

fn cron_rule(expression: &str) -> Value {
    json!({ "kind": "cron", "expression": expression, "time_zone": "UTC" })
}

async fn create_job_with_rule(h: &CronHarness, title: &str, rule: Value) -> CronView {
    let value = h
        .dispatch(
            "cron.create",
            json!({
                "title": title,
                "payload": { "kind": "agent", "prompt": "ping" },
                "rule": rule,
                "session_id": h.session(),
            }),
        )
        .await
        .expect("the create succeeds");
    serde_json::from_value(value).expect("the create view decodes")
}

async fn create_job(h: &CronHarness, title: &str) -> CronView {
    create_job_with_rule(h, title, every_minute()).await
}

async fn force_run(h: &CronHarness, id: &str) -> CronRunView {
    serde_json::from_value(
        h.dispatch("cron.run", json!({ "id": id, "mode": "force" }))
            .await
            .expect("the force run succeeds"),
    )
    .expect("the run view decodes")
}

async fn wait_for_finished_runs(h: &CronHarness, id: CronJobId, count: usize) {
    for _ in 0..100 {
        let page: Page<CronRunView> = serde_json::from_value(
            h.dispatch("cron.runs", json!({ "id": id, "limit": 100 }))
                .await
                .expect("the runs page"),
        )
        .expect("the run page decodes");
        let job = h
            .index
            .cron_job(id)
            .expect("the job read succeeds")
            .expect("the job exists");
        if job.claimed_at.is_none()
            && page.items.len() >= count
            && page.items.iter().all(|run| run.finished_at.is_some())
        {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    panic!("the forced runs never finished");
}

#[tokio::test]
async fn all_eight_methods_are_registered_and_reachable() {
    let h = CronHarness::routed().await;

    let created = create_job(&h, "round trip").await;
    assert_eq!(created.title, "round trip");
    assert_eq!(created.revision, 1);
    let id = created.id.to_string();

    let fetched: CronView = serde_json::from_value(
        h.dispatch("cron.get", json!({ "id": id }))
            .await
            .expect("the get succeeds"),
    )
    .expect("the get view decodes");
    assert_eq!(fetched, created);

    let page: Page<CronSummary> = serde_json::from_value(
        h.dispatch("cron.list", json!({ "limit": 10 }))
            .await
            .expect("the list succeeds"),
    )
    .expect("the list page decodes");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, created.id);

    let updated: CronUpdateResult = serde_json::from_value(
        h.dispatch(
            "cron.update",
            json!({ "id": id, "expected_revision": 1, "title": "renamed" }),
        )
        .await
        .expect("the update succeeds"),
    )
    .expect("the update result decodes");
    assert!(updated.updated);
    assert_eq!(updated.cron.title, "renamed");
    assert_eq!(updated.cron.revision, 2);

    let run = force_run(&h, &id).await;
    assert_eq!(run.job_id, created.id);
    assert_eq!(run.claimed_at.as_millis(), 0);
    wait_for_finished_runs(&h, created.id, 1).await;

    let runs: Page<CronRunView> = serde_json::from_value(
        h.dispatch("cron.runs", json!({ "id": id, "limit": 10 }))
            .await
            .expect("the runs succeeds"),
    )
    .expect("the runs page decodes");
    assert_eq!(runs.items.len(), 1);
    assert_eq!(runs.items[0].id, run.id);

    let status: CronStatusView = serde_json::from_value(
        h.dispatch("cron.status", json!({}))
            .await
            .expect("the status succeeds"),
    )
    .expect("the status view decodes");
    assert_eq!(status.due, 0, "the rule is not due yet");

    let deleted: Ack = serde_json::from_value(
        h.dispatch("cron.delete", json!({ "id": id }))
            .await
            .expect("the delete succeeds"),
    )
    .expect("the delete acknowledgement decodes");
    assert!(deleted.accepted);

    let missing = h
        .dispatch("cron.get", json!({ "id": id }))
        .await
        .expect_err("the deleted job is gone");
    assert_eq!(missing.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn cron_create_returns_the_stored_view() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "stored").await;

    assert_eq!(
        created.payload,
        CronPayload::Agent {
            prompt: "ping".into()
        }
    );
    assert_eq!(created.session_id, h.session());
    assert_eq!(created.revision, 1);
    assert_eq!(
        created.status,
        CronJobStatus::Active,
        "create is never paused"
    );
    let expected_rule: CronRule = serde_json::from_value(every_minute()).expect("the rule decodes");
    assert_eq!(created.rule, expected_rule);

    let row = h
        .index
        .cron_job(created.id)
        .expect("the storage read succeeds")
        .expect("the created row exists");
    assert_eq!(row.title, "stored");
    assert_eq!(row.status, CronJobStatus::Active);
    assert_eq!(row.session_id, h.session());
}

#[tokio::test]
async fn cron_list_defaults_to_fifty_and_rejects_an_out_of_range_limit() {
    let h = CronHarness::routed().await;
    for index in 0..51 {
        create_job(&h, &format!("job {index}")).await;
    }

    let default: Page<CronSummary> = serde_json::from_value(
        h.dispatch("cron.list", json!({}))
            .await
            .expect("the default list succeeds"),
    )
    .expect("the default page decodes");
    assert_eq!(default.items.len(), 50, "the omitted limit is fifty");
    assert!(default.has_more);
    assert!(default.next_cursor.is_some());

    let all: Page<CronSummary> = serde_json::from_value(
        h.dispatch("cron.list", json!({ "limit": 100 }))
            .await
            .expect("the explicit list succeeds"),
    )
    .expect("the full page decodes");
    assert_eq!(all.items.len(), 51);
    assert!(!all.has_more);

    let narrow: Page<CronSummary> = serde_json::from_value(
        h.dispatch("cron.list", json!({ "limit": 2 }))
            .await
            .expect("the narrow list succeeds"),
    )
    .expect("the narrow page decodes");
    assert_eq!(narrow.items.len(), 2);
    assert!(narrow.has_more);
    assert!(narrow.next_cursor.is_some());

    for limit in [0, 101] {
        let error = h
            .dispatch("cron.list", json!({ "limit": limit }))
            .await
            .expect_err("the limit is out of range");
        assert_eq!(
            error.code_enum(),
            ErrorCode::InvalidParams,
            "limit {limit} is refused before the service"
        );
    }
}

#[tokio::test]
async fn cron_runs_pages_by_run_id_and_resyncs_a_stale_cursor() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "paged runs").await;
    let id = created.id.to_string();
    let first = force_run(&h, &id).await;
    wait_for_finished_runs(&h, created.id, 1).await;
    // The force claim needs a distinct scheduled_at; the harness clock is frozen.
    h.clock.set(1_000);
    let second = force_run(&h, &id).await;
    wait_for_finished_runs(&h, created.id, 2).await;

    let page: Page<CronRunView> = serde_json::from_value(
        h.dispatch("cron.runs", json!({ "id": id, "limit": 1 }))
            .await
            .expect("the first runs page"),
    )
    .expect("the runs page decodes");
    assert_eq!(page.items.len(), 1);
    assert!(page.has_more);
    let cursor = page
        .next_cursor
        .expect("two runs leave a next cursor")
        .to_string();

    let next: Page<CronRunView> = serde_json::from_value(
        h.dispatch(
            "cron.runs",
            json!({ "id": id, "cursor": cursor, "limit": 1 }),
        )
        .await
        .expect("the second runs page"),
    )
    .expect("the second page decodes");
    assert_eq!(next.items.len(), 1);
    assert!(!next.has_more, "the second page is the last");
    assert_eq!(
        page.items[0].id, second.id,
        "the newest scheduled run comes first"
    );
    assert_eq!(
        next.items[0].id, first.id,
        "the older run is on the second page"
    );

    let error = h
        .dispatch("cron.runs", json!({ "id": id, "cursor": "999999" }))
        .await
        .expect_err("an unknown run id needs a resync");
    assert_eq!(error.code_enum(), ErrorCode::ResyncRequired);

    let error = h
        .dispatch("cron.runs", json!({ "id": id, "cursor": "not-a-cursor" }))
        .await
        .expect_err("a non-numeric run cursor is malformed");
    assert_eq!(error.code_enum(), ErrorCode::CursorInvalid);
}

#[tokio::test]
async fn cron_update_reports_updated_false_for_an_equivalent_rule() {
    let h = CronHarness::routed().await;
    let created = create_job_with_rule(&h, "same rule", cron_rule("0 9 * * 1")).await;

    let result: CronUpdateResult = serde_json::from_value(
        h.dispatch(
            "cron.update",
            json!({
                "id": created.id.to_string(),
                "expected_revision": 1,
                "rule": cron_rule(" 0 9 * * 1 "),
            }),
        )
        .await
        .expect("the equivalent update succeeds"),
    )
    .expect("the update result decodes");

    assert!(!result.updated, "the trimmed equivalent is not a change");
    assert_eq!(result.cron.revision, 1, "the revision did not move");
    assert_eq!(result.cron.rule, created.rule);
}

#[tokio::test]
async fn cron_update_rejects_a_stale_revision() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "stale").await;
    let error = h
        .dispatch(
            "cron.update",
            json!({
                "id": created.id.to_string(),
                "expected_revision": 0,
                "title": "too late",
            }),
        )
        .await
        .expect_err("revision zero is stale");
    assert_eq!(error.code_enum(), ErrorCode::VersionConflict);
}

#[tokio::test]
async fn cron_force_run_returns_a_run_view_and_keeps_next_run_at() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "unstuck").await;
    assert_eq!(created.next_run_at.as_millis(), 60_000);

    let run = force_run(&h, &created.id.to_string()).await;
    assert_eq!(run.job_id, created.id);
    assert_eq!(run.scheduled_at.as_millis(), 0);

    let after: CronView = serde_json::from_value(
        h.dispatch("cron.get", json!({ "id": created.id.to_string() }))
            .await
            .expect("the get succeeds"),
    )
    .expect("the get view decodes");
    assert_eq!(
        after.next_run_at, created.next_run_at,
        "a forced run executes early without rescheduling"
    );
}

#[tokio::test]
async fn cron_delete_returns_an_ack_and_a_later_get_is_not_found() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "deleted").await;
    let id = created.id.to_string();

    let deleted: Ack = serde_json::from_value(
        h.dispatch("cron.delete", json!({ "id": id }))
            .await
            .expect("the delete succeeds"),
    )
    .expect("the delete acknowledgement decodes");
    assert!(deleted.accepted);

    let error = h
        .dispatch("cron.get", json!({ "id": id }))
        .await
        .expect_err("the deleted job is gone");
    assert_eq!(error.code_enum(), ErrorCode::NotFound_);
}

#[tokio::test]
async fn a_management_write_emits_cron_changed() {
    let h = CronHarness::routed_with_notifications().await;
    let created = create_job(&h, "announced").await;

    let notification = h.next_notification().await;
    assert_eq!(notification.method, "cron.changed");
    assert_eq!(
        notification.params["payload"]["job_id"],
        created.id.to_string()
    );
    assert_eq!(notification.params["payload"]["revision"], 1);
    assert_eq!(notification.params["payload"]["display"], false);

    let second = tokio::time::timeout(Duration::from_millis(100), h.next_notification()).await;
    assert!(second.is_err(), "one create emits exactly one cron.changed");
}

#[tokio::test]
async fn a_direct_handler_call_rejects_an_out_of_range_limit() {
    let h = CronHarness::routed().await;
    let created = create_job(&h, "direct").await;
    let (queue, _inbox) = NotificationQueue::channel();
    let conn = ConnectionContext::new(1, queue);

    let list = CronListHandler::new(Arc::clone(&h.cron));
    let error = list
        .handle(json!({ "limit": 0 }), &RequestMeta::default(), &conn)
        .await
        .expect_err("the list handler validates its own params");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);

    let runs = CronRunsHandler::new(Arc::clone(&h.cron));
    let error = runs
        .handle(
            json!({ "id": created.id.to_string(), "limit": 101 }),
            &RequestMeta::default(),
            &conn,
        )
        .await
        .expect_err("the runs handler validates its own params");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}

#[tokio::test]
async fn cron_status_is_reachable_with_empty_params() {
    let h = CronHarness::routed().await;
    let status: CronStatusView = serde_json::from_value(
        h.dispatch("cron.status", json!({}))
            .await
            .expect("empty status params decode"),
    )
    .expect("the status view decodes");
    assert!(!status.ticker_alive, "the routed harness runs no ticker");

    let error = h
        .dispatch("cron.status", json!({ "extra": true }))
        .await
        .expect_err("status takes no params");
    assert_eq!(error.code_enum(), ErrorCode::InvalidParams);
}
