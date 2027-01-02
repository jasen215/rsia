//! The model tool boundary for shell payloads (spec 130.1 §5).
//!
//! A model may name `kind: "agent"` but never `kind: "shell"`, and the schema
//! exposes no shell field. Every rejection leaves the job table unchanged.

#![allow(dead_code)]

use crate::support;

use rsia_core::tools::cron::cron_tool_specs;
use rsia_storage::cron::CronJobFilter;
use serde_json::{Value, json};
use support::cron::CronHarness;

fn body(result: &rsia_extension::ToolResult) -> Value {
    serde_json::from_str(&result.output).expect("the tool output is JSON")
}

#[tokio::test]
async fn a_model_cannot_create_a_shell_payload() {
    let harness = CronHarness::with_real_turns().await;

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "t",
                "prompt": "p",
                "rule": { "after_seconds": 60 },
                "kind": "shell"
            }),
        )
        .await;

    assert!(result.is_error);
    assert_eq!(body(&result)["code"], "forbidden");
    let jobs = harness
        .index
        .cron_jobs(&CronJobFilter::default(), None, 10)
        .expect("the job table reads");
    assert!(jobs.is_empty());
}

#[tokio::test]
async fn a_model_cannot_create_a_raw_command_field() {
    let harness = CronHarness::with_real_turns().await;

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "t",
                "prompt": "p",
                "rule": { "after_seconds": 60 },
                "command": "echo hi"
            }),
        )
        .await;

    assert!(result.is_error);
    assert_eq!(body(&result)["code"], "forbidden");
    assert_eq!(body(&result)["field"], "command");
}

#[tokio::test]
async fn a_model_cannot_update_into_a_shell_payload() {
    let harness = CronHarness::with_real_turns().await;
    let job = harness
        .create_session_job("ping")
        .await
        .expect("the agent job exists");

    let result = harness
        .call_tool(
            "cron_update",
            json!({
                "id": job.id,
                "expected_revision": job.revision,
                "kind": "shell"
            }),
        )
        .await;

    assert!(result.is_error);
    assert_eq!(body(&result)["code"], "forbidden");
    let stored = harness
        .index
        .cron_job(job.id)
        .expect("the job table reads")
        .expect("the job exists");
    assert_eq!(stored.revision, job.revision);
    assert_eq!(stored.prompt, "ping");
}

#[tokio::test]
async fn an_unknown_kind_is_an_argument_error_not_a_forbidden_shell() {
    let harness = CronHarness::with_real_turns().await;

    let result = harness
        .call_tool(
            "cron_create",
            json!({
                "title": "t",
                "prompt": "p",
                "rule": { "after_seconds": 60 },
                "kind": "robot"
            }),
        )
        .await;

    assert!(result.is_error);
    assert_eq!(body(&result)["code"], "invalid_params");
    assert_eq!(body(&result)["field"], "kind");
}

#[test]
fn the_cron_tool_schema_exposes_kind_but_no_shell_field() {
    let specs = cron_tool_specs();
    for name in ["cron_create", "cron_update"] {
        let spec = specs
            .iter()
            .find(|spec| spec.name == name)
            .expect("the tool exists");
        let properties = spec.schema["properties"]
            .as_object()
            .expect("the schema has properties");
        let kind = properties.get("kind").expect("kind is declared");
        assert_eq!(kind["enum"], json!(["agent"]), "{name}");
        for absent in ["command", "script", "output_format", "timeout_seconds"] {
            assert!(!properties.contains_key(absent), "{name}: {absent}");
        }
    }
}
