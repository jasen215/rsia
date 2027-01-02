#![allow(dead_code, unused_imports)]
//! The five cron model tools (p130 §3.4).

use crate::support;

use rsia_core::cron::{CRON_TOOL_IDS, CRON_TOOL_NAMES};
use rsia_core::tools::builtin_tool_specs;
use rsia_extension::ToolSource;
use rsia_protocol::{CronJobStatus, CronPayload, CronRule, CronSummary, CronView, Page};
use serde_json::{Value, json};
use support::cron::CronHarness;

fn body(result: &rsia_extension::ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("the tool output is JSON")
}

fn view(result: &rsia_extension::ToolResult) -> CronView {
    assert!(!result.is_error, "{}", result.output);
    serde_json::from_value(body(result)).expect("the cron view decodes")
}

#[test]
fn the_five_cron_tools_are_builtin_and_visible() {
    let specs = builtin_tool_specs();
    assert_eq!(
        specs.len(),
        23,
        "eighteen former builtins plus five cron tools"
    );
    let cron: Vec<_> = specs
        .iter()
        .filter(|spec| spec.id.as_str().starts_with("cron."))
        .collect();
    assert_eq!(cron.len(), 5);
    let ids: Vec<&str> = cron.iter().map(|spec| spec.id.as_str()).collect();
    assert_eq!(ids, CRON_TOOL_IDS);
    let names: Vec<&str> = cron.iter().map(|spec| spec.name.as_str()).collect();
    assert_eq!(names, CRON_TOOL_NAMES);
    for spec in cron {
        assert_eq!(spec.source, ToolSource::Builtin);
        assert!(!spec.description.is_empty());
        assert_eq!(spec.schema["additionalProperties"], false);
    }
}

#[tokio::test]
async fn cron_create_degrades_after_seconds_to_an_absolute_at() {
    let harness = CronHarness::routed().await;
    harness.set_clock(1_000_000);

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "later",
                "prompt": "ping",
                "rule": { "after_seconds": 3600 },
            }),
        )
        .await;
    let created = view(&result);
    assert_eq!(
        created.rule,
        CronRule::At {
            at: "1970-01-01T01:16:40Z".into()
        }
    );
    assert_eq!(created.next_run_at.as_millis(), 4_600_000);
}

#[tokio::test]
async fn cron_create_rejects_a_forbidden_session_and_an_unknown_field() {
    let harness = CronHarness::routed().await;
    let other = harness.new_session();

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "mine",
                "prompt": "ping",
                "rule": { "every_seconds": 60 },
                "session_id": other,
            }),
        )
        .await;
    assert!(result.is_error);
    let error = body(&result);
    assert_eq!(error["code"], "invalid_params");
    assert_eq!(error["field"], "session_id");

    let created = view(
        &harness
            .call_tool(
                "cron_create",
                json!({ "title": "mine", "prompt": "ping", "rule": { "every_seconds": 60 } }),
            )
            .await,
    );
    assert_eq!(created.session_id, harness.session());

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "mine",
                "prompt": "ping",
                "rule": { "every_seconds": 60 },
                "nonsense": true,
            }),
        )
        .await;
    assert!(result.is_error);
    assert_eq!(body(&result)["code"], "invalid_params");
}

#[tokio::test]
async fn cron_create_honours_every_and_cron_rules() {
    let harness = CronHarness::routed().await;
    harness.set_clock(1_000_000);

    let every = view(
        &harness
            .call_tool(
                "cron_create",
                json!({ "title": "every", "prompt": "ping", "rule": { "every_seconds": 60 } }),
            )
            .await,
    );
    assert_eq!(every.rule, CronRule::Every { every_seconds: 60 });
    assert_eq!(every.next_run_at.as_millis(), 1_060_000);

    let cron = view(
        &harness
            .call_tool(
                "cron_create",
                json!({
                    "title": "weekly",
                    "prompt": "ping",
                    "rule": { "cron": "0 9 * * 1", "time_zone": "Asia/Shanghai" },
                }),
            )
            .await,
    );
    assert_eq!(
        cron.rule,
        CronRule::Cron {
            expression: "0 9 * * 1".into(),
            time_zone: "Asia/Shanghai".into(),
        }
    );

    for args in [
        json!({ "title": "fast", "prompt": "ping", "rule": { "every_seconds": 30 } }),
        json!({ "title": "bad", "prompt": "ping", "rule": { "cron": "0 9 * *", "time_zone": "UTC" } }),
        json!({
            "title": "zone",
            "prompt": "ping",
            "rule": { "cron": "0 9 * * 1", "time_zone": "Mars/Base" },
        }),
    ] {
        let result = harness.call_tool("cron_create", args).await;
        assert!(result.is_error, "{}", result.output);
        assert_eq!(body(&result)["code"], "cron_invalid_rule");
    }
}

#[tokio::test]
async fn a_flat_rule_at_the_root_is_rejected() {
    let harness = CronHarness::routed().await;
    let result = harness
        .call_tool(
            "cron_create",
            json!({ "title": "flat", "prompt": "ping", "after_seconds": 3600 }),
        )
        .await;
    assert!(result.is_error, "{}", result.output);
    assert_eq!(body(&result)["code"], "invalid_params");
}

#[tokio::test]
async fn a_tool_cannot_read_or_delete_another_sessions_job() {
    let harness = CronHarness::routed().await;
    let other = harness.new_session();
    let job = harness
        .create_job_for(other, "theirs")
        .await
        .expect("the other session's job");
    let id = job.id.to_string();

    for (name, args) in [
        ("cron_get", json!({ "id": id })),
        (
            "cron_update",
            json!({ "id": id, "expected_revision": 1, "title": "stolen" }),
        ),
        ("cron_delete", json!({ "id": id })),
    ] {
        let result = harness.call_tool(name, args).await;
        assert!(result.is_error, "{name} must be refused");
        assert_eq!(body(&result)["code"], "forbidden", "{name}");
    }
    assert!(
        harness
            .index
            .cron_job(job.id)
            .expect("the job reads")
            .is_some(),
        "the row still exists"
    );
}

#[tokio::test]
async fn cron_get_returns_the_full_prompt_and_revision() {
    let harness = CronHarness::routed().await;
    let prompt = "remember to water the plants and open the window";
    let created = harness
        .create_session_job_with_prompt(prompt)
        .await
        .expect("the job");
    let result = harness
        .call_tool("cron_get", json!({ "id": created.id.to_string() }))
        .await;
    let fetched = view(&result);
    assert_eq!(
        fetched.payload,
        CronPayload::Agent {
            prompt: prompt.into()
        }
    );
    assert_eq!(fetched.revision, created.revision);
}

#[tokio::test]
async fn cron_update_and_delete_round_trip() {
    let harness = CronHarness::routed().await;
    let created = harness.create_session_job("ping").await.expect("the job");
    let id = created.id.to_string();

    let updated = body(
        &harness
            .call_tool(
                "cron_update",
                json!({ "id": id, "expected_revision": 1, "title": "renamed" }),
            )
            .await,
    );
    assert_eq!(updated["updated"], true);
    assert_eq!(updated["cron"]["title"], "renamed");

    let stale = harness
        .call_tool(
            "cron_update",
            json!({ "id": id, "expected_revision": 1, "title": "again" }),
        )
        .await;
    assert!(stale.is_error);
    assert_eq!(body(&stale)["code"], "version_conflict");

    for field in ["delivery", "status"] {
        let result = harness
            .call_tool(
                "cron_update",
                json!({ "id": id, "expected_revision": 2, field: "session" }),
            )
            .await;
        assert!(result.is_error, "{field} is not exposed");
        assert_eq!(body(&result)["code"], "invalid_params", "{field}");
    }

    let deleted = harness.call_tool("cron_delete", json!({ "id": id })).await;
    assert!(!deleted.is_error, "{}", deleted.output);
    let again = harness.call_tool("cron_get", json!({ "id": id })).await;
    assert!(again.is_error);
    assert_eq!(body(&again)["code"], "not_found");
}

#[tokio::test]
async fn cron_list_only_returns_the_callers_jobs() {
    let harness = CronHarness::routed().await;
    let own = harness.create_session_job("mine").await.expect("own job");
    let other = harness.new_session();
    harness
        .create_job_for(other, "theirs")
        .await
        .expect("other job");

    let page: Page<CronSummary> =
        serde_json::from_value(body(&harness.call_tool("cron_list", json!({})).await))
            .expect("the list page decodes");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].id, own.id);
    assert!(
        page.items
            .iter()
            .all(|item| item.session_id == harness.session())
    );
    assert_eq!(page.items[0].status, CronJobStatus::Active);
}

#[tokio::test]
async fn cron_create_injects_the_default_zone_and_explicit_wins() {
    let harness = CronHarness::routed().await;
    harness.apply_config(|cron| cron.time_zone = Some("Asia/Shanghai".into()));

    let defaulted = view(
        &harness
            .call_tool(
                "cron_create",
                json!({
                    "title": "daily",
                    "prompt": "ping",
                    "rule": { "cron": "0 9 * * *" },
                }),
            )
            .await,
    );
    assert_eq!(
        defaulted.rule,
        CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "Asia/Shanghai".into(),
        }
    );

    let explicit = view(
        &harness
            .call_tool(
                "cron_create",
                json!({
                    "title": "ny",
                    "prompt": "ping",
                    "rule": { "cron": "0 9 * * *", "time_zone": "America/New_York" },
                }),
            )
            .await,
    );
    assert_eq!(
        explicit.rule,
        CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "America/New_York".into(),
        }
    );

    let empty = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "empty",
                "prompt": "ping",
                "rule": { "cron": "0 9 * * *", "time_zone": "" },
            }),
        )
        .await;
    assert!(empty.is_error);
    assert_eq!(body(&empty)["code"], "cron_invalid_rule");
}

#[tokio::test]
async fn cron_update_never_injects_and_explicit_change_is_applied() {
    let harness = CronHarness::routed().await;
    harness.apply_config(|cron| cron.time_zone = Some("Asia/Shanghai".into()));
    let created = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "daily",
                "prompt": "ping",
                "rule": { "cron": "0 9 * * *" },
            }),
        )
        .await;
    let created = view(&created);
    let id = created.id.to_string();

    let missing = harness
        .call_tool(
            "cron_update",
            json!({
                "id": id,
                "expected_revision": 1,
                "rule": { "cron": "0 10 * * *" },
            }),
        )
        .await;
    assert!(missing.is_error);
    assert_eq!(body(&missing)["code"], "cron_invalid_rule");

    let changed = harness
        .call_tool(
            "cron_update",
            json!({
                "id": id,
                "expected_revision": 1,
                "rule": { "cron": "0 9 * * *", "time_zone": "America/New_York" },
            }),
        )
        .await;
    let changed = body(&changed);
    assert_eq!(changed["cron"]["rule"]["time_zone"], "America/New_York");
    assert_eq!(changed["cron"]["rule"]["expression"], "0 9 * * *");
    assert_ne!(
        changed["cron"]["next_run_at"].as_i64(),
        Some(created.next_run_at.as_millis()),
        "a zone-only change recalculates next_run_at"
    );
}

#[tokio::test]
async fn strict_mode_without_the_key_still_requires_a_zone() {
    let harness = CronHarness::routed().await;
    let missing = harness
        .call_tool(
            "cron_create",
            json!({ "title": "strict", "prompt": "ping", "rule": { "cron": "0 9 * * *" } }),
        )
        .await;
    assert!(missing.is_error);
    assert_eq!(body(&missing)["code"], "cron_invalid_rule");

    let explicit = view(
        &harness
            .call_tool(
                "cron_create",
                json!({
                    "title": "strict",
                    "prompt": "ping",
                    "rule": { "cron": "0 9 * * *", "time_zone": "Asia/Shanghai" },
                }),
            )
            .await,
    );
    assert_eq!(
        explicit.rule,
        CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "Asia/Shanghai".into(),
        }
    );
}

#[tokio::test]
async fn changing_the_default_leaves_an_existing_job_untouched() {
    let harness = CronHarness::routed().await;
    harness.apply_config(|cron| cron.time_zone = Some("Asia/Shanghai".into()));
    let created = view(
        &harness
            .call_tool(
                "cron_create",
                json!({ "title": "fixed", "prompt": "ping", "rule": { "cron": "0 9 * * *" } }),
            )
            .await,
    );

    harness.apply_config(|cron| cron.time_zone = Some("America/New_York".into()));

    let stored = harness
        .index
        .cron_job(created.id)
        .expect("the job reads")
        .expect("the job exists");
    assert_eq!(
        stored.rule,
        Some(CronRule::Cron {
            expression: "0 9 * * *".into(),
            time_zone: "Asia/Shanghai".into(),
        })
    );
    assert_eq!(stored.tz.as_deref(), Some("Asia/Shanghai"));
    assert_eq!(stored.next_run_at, created.next_run_at);
}
